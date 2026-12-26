"""First registration via a signed invitation. Never pass the link in argv."""
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
import urllib.error
from pathlib import Path

from envelope import (DOMAIN, ISSUED_ADDRESS, LABEL, MID, ORIGIN, check_card, parse,
                      public, require, seal, unseal, verified)
from invitations import LINK, SHORT
from network import fingerprint
from online import Online, locked_device, unique_fields


def invitation(raw, peer, kind):
    prefix = ORIGIN+'/#link/'
    require(len(raw) <= 4096)
    url = raw.replace('\r', '').replace('\n', '')
    if url.startswith(ORIGIN+'/i/'):
        code = url[len(ORIGIN+'/i/'):]
        require(SHORT.fullmatch(code))
        result = Online.post('/v1/resolve', dict(code=code))
        if 'proof' not in result:
            # Resume only from the private home bound before the original claim.
            root = Path(os.environ.get('MUNINN_HOME', Path.home()/'.local/state/muninn'))
            marker = root/'invitation'
            require(not root.is_symlink() and root.is_dir() and root.stat().st_uid == os.getuid()
                    and not root.stat().st_mode & 0o077 and not marker.is_symlink() and marker.is_file())
            resume = marker.read_text()
            require(re.fullmatch('[0-9a-f]{64}', resume))
            result = Online.post('/v1/resolve', dict(code=code, resume=resume))
        proof = result.get('proof')
        require(type(proof) is str and len(proof) <= 4096)
    else:
        require(url.startswith(prefix))
        proof = url[len(prefix):]
    token = parse(proof, LINK)
    # This key verifies the link, not the directory identity. Check both before PING.
    fields = json.loads(token.objects['payload'], object_pairs_hook=unique_fields)
    link = verified(token, public(fields['key']))
    require(link['aud'] == ORIGIN and link['address'] == peer and link['kind'] == kind
            and MID.fullmatch(link['id']) and re.fullmatch('[0-9a-f]{64}', link['fingerprint'])
            and type(link['exp']) is int and link['exp'] > time.time())
    return proof, link


def transfer(d, pin, recipient, proof, session):
    hello = d.post('/v1/hello', dict(address=d.address, hello='MUNINN HELLO'))
    ticket = hello['ticket']
    require(MID.fullmatch(ticket))
    data = dict(ticket=ticket, recipient=recipient)
    if session:
        data['session'] = proof
    else:
        data['invitation'] = proof
    rec = d.api('/replace', data)
    claim = verified(parse(rec['transfer'], 'muninn-transfer+jws'), public(hello['temporary']))
    require(claim == dict(address=d.address, ticket=ticket, fingerprint=pin) and rec['active'] is False)
    d.pin_issuer(rec, pin)


def join(d, proof, link):
    peer, ident = link['address'], link['id']
    session = link['kind'] == 'session'
    recipient = (d.folder/'recipient').read_text()
    key = d.signer.export_public(as_dict=True)
    pin = fingerprint(d.address, key, recipient)
    # Commit the encrypted outgoing envelope before send and the verified MID
    # before finish. A dropped response must never cause a second first contact.
    d.db.execute('CREATE TABLE IF NOT EXISTS guest_intro (id TEXT PRIMARY KEY, fp TEXT, '
                 'expires INTEGER, mid TEXT, body TEXT, verified TEXT)')
    row = d.db.execute('SELECT fp FROM guest_intro WHERE id=?', (ident,)).fetchone()
    if row is None:
        transfer(d, pin, recipient, proof, session)
        with d.db:
            d.db.execute('INSERT INTO guest_intro(id,fp) VALUES(?,?)', (ident,pin))
    else:
        require(row['fp'] == pin and d.pin.exists())
    shown = dict(address=d.address, fingerprint=pin)
    print(json.dumps(shown), file=sys.stderr, flush=True)
    deadline = time.monotonic()+300
    while time.monotonic() < deadline:
        require(link['exp'] > time.time())
        state = d.api('/intro/claim', dict(owner=peer, proof=proof, fingerprint=pin))
        stage = state['stage']
        require(state['id'] == ident and stage in ('pending','approved','sent','received','reply','complete'))
        if stage == 'pending':
            time.sleep(1.5)
            continue
        row = d.db.execute('SELECT * FROM guest_intro WHERE id=?', (ident,)).fetchone()
        if session:
            expires = state['expires']
            require(type(expires) is int and time.time() < expires <= time.time()+86430
                    and (row['expires'] in (None, expires) or d.lease_file.exists()))
            if row['expires'] is None:
                own = check_card(d.api('/card/'+d.address)['card'], d.issuer, d.address)
                require(own['signing'] == key and own['recipient'] == recipient)
                with d.db:
                    d.db.execute('UPDATE guest_intro SET expires=? WHERE id=?', (expires,ident))
        if stage in ('sent','received'):
            require(row['mid'] and row['mid'] == state['first'])
            time.sleep(1.5)
            continue
        raw = d.api('/card/'+peer)['card']
        card = check_card(raw, d.issuer, peer)
        require(card['signing'] == link['key'] and
                fingerprint(peer,card['signing'],card['recipient']) == link['fingerprint'])
        with d.db:
            d.remember(peer, raw, False)
        mid, body = row['mid'], row['body']
        if stage == 'approved':
            if mid is None:
                mid = secrets.token_hex(16)
                msg = dict(sender=d.address, recipient=peer, mid=mid, reply_to=None, text='MUNINN PING '+ident)
                body = base64.b64encode(seal(d.signer, card, msg)).decode()
                with d.db:
                    d.db.execute('UPDATE guest_intro SET mid=?,body=? WHERE id=?', (mid,body,ident))
            require(body and d.api('/intro/send', dict(id=ident,mid=mid,body=body))['stage'] == 'sent')
            time.sleep(1.5)
            continue
        reply = state['reply']
        require(mid and state['first'] == mid and MID.fullmatch(reply) and reply != mid)
        if stage == 'reply':
            msg = unseal(d.vault.read_key('age.key'), card, base64.b64decode(state['body'],validate=True),
                         peer, d.address, reply)
            require('attachment' not in msg and msg['reply_to'] == mid and msg['text'] == 'MUNINN PONG '+ident)
            with d.db:
                d.db.execute('UPDATE guest_intro SET verified=?,body=NULL WHERE id=?', (reply,ident))
            require(d.api('/intro/finish', dict(id=ident,mid=reply))['stage'] == 'complete')
        else:
            require(row['verified'] == reply)
        require(d.accept(peer)['accepted_contact'] == peer)
        result = dict(state='complete', address=d.address, peer=peer, sent=mid, received=reply)
        if session:
            result['expires'] = d.session_key(check=True)[1]['expires']
        return result
    require(time.time() < link['exp'])
    return dict(shown, state=stage, resume=True)


def main(args):
    if len(args) != 3 or args[0] not in ('join-session','join'):
        raise SystemExit('usage: muninn join-session|join NAME PEER_ADDRESS (link on stdin only)')
    action, name, peer = args
    require(re.fullmatch(LABEL, name) and ISSUED_ADDRESS.fullmatch(peer) and name+DOMAIN != peer)
    kind = 'session' if action == 'join-session' else 'invite'
    proof, link = invitation(sys.stdin.read(4097), peer, kind)
    if kind == 'session' and 'MUNINN_HOME' not in os.environ:
        home = Path.home()
        require(home.stat().st_uid == os.getuid() and not home.stat().st_mode & 0o077)
    require(os.environ.get('MUNINN_HOME', 'default'))
    binding = hashlib.sha256((name+':'+proof).encode()).hexdigest()
    with locked_device(name+DOMAIN, invitation=binding) as device:
        resume = f'muninn {action} {name} {peer}'
        try:
            result = join(device, proof, link)
        except (Exception, KeyboardInterrupt):
            print(f'신청·승인·암호화 왕복 미확인. 링크에서 단계를 확인하고 같은 홈과 링크(표준입력)로 재개: {resume}', file=sys.stderr)
            raise
        if result.get('resume'):
            result.update(command=resume, next='초대자 승인 대기' if result['state']=='pending' else '암호화 왕복 확인 필요')
        print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main(sys.argv[1:])
    except urllib.error.HTTPError as exc:
        sys.exit(f'Muninn: HTTP {exc.code}; check invitation, eligibility and expiry.')
    except Exception as exc:
        sys.exit(f'Muninn: {type(exc).__name__}; check link type, peer and private home. Resume with the same link and home.')
