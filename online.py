"""Device CLI for a real relay. Secrets never appear in command arguments."""
import fcntl
import base64
from contextlib import contextmanager
import json
import os
import re
from pathlib import Path
import secrets
import sys
import time
import urllib.request
import urllib.error
# Interview is a local-only entry point. Dispatch before importing any
# cryptographic/device/relay modules (their initialization may touch HOME).
if __name__ == '__main__' and sys.argv[1:2] == ['interview']:
    from connection_interview import cli
    sys.exit(cli(sys.argv[2:]))

from jwcrypto import jwk
from client import Device
from device_storage import DeviceVault, device_cipher
from envelope import (DEFAULT_ORIGIN, ISSUED_ADDRESS, LABEL, ORIGIN, age, check_card, generate_identity, new_key,
                      ordered_routes, parse, public, require, sign, verified, unseal)
from network import (LEASE, MAX_SESSION, RENEW, PeerSessionExpired, SessionExpired,
                     fingerprint, issue_request, session_state)
from transport import SelfHostedRelay
from attachments import FileError, read_file
from client_updates import check as client_update_check


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError('unexpected redirect')


def check_origin(folder):
    marker = folder/'origin'
    require((marker.read_text() if marker.exists() else DEFAULT_ORIGIN) == ORIGIN)


class Online(Device):
    def __init__(self, root, *, cipher=None):
        self.address=(root/'address').read_text().strip()
        require(ISSUED_ADDRESS.fullmatch(self.address))
        self.folder=root/self.address
        check_origin(self.folder)
        self.vault=DeviceVault(self.folder,device_cipher() if cipher is None else cipher)
        self.signer=jwk.JWK(**json.loads(self.vault.read_key('signing.key')))
        self.db=self._open_database()
        self.transports={'local':SelfHostedRelay(self.api)}
        self.pin=self.folder/'issuer.json'
        self.lease_file = self.folder/'session.bin'
        self.session_guest = bool(self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                  "AND name='guest_intro'").fetchone() and self.db.execute(
            'SELECT 1 FROM guest_intro WHERE expires IS NOT NULL AND verified IS NOT NULL').fetchone())
        if self.pin.exists():
            self.issuer=public(json.loads(self.pin.read_text()))

    def api(self,path,payload=None,headers=None, *, before_post=None):
        require(headers is None)
        signer = self.signer
        if self.session_guest or self.lease_file.exists():
            signer, _ = self.session_key()
        if before_post is not None:
            return self._rpc(signer, path, payload, before_post=before_post)
        return self._rpc(signer,path,payload)

    def _rpc(self, signer, path, payload=None, *, before_post=None):
        packet=issue_request(self.address,signer,path,payload)
        if before_post is not None:
            # Session refresh can block after the directory check. Fence at the last local boundary.
            before_post()
        try:
            return self.post('/v1/rpc', packet)
        except urllib.error.HTTPError as exc:
            if exc.code == 409 and path in ('/users/connect','/contact/accept','/owner/confirm',
                                             '/intro/create','/intro/approve','/intro/settings'):
                with exc:
                    result = json.loads(exc.read(4096))
                if result.get('error') in ('agent_limit','invite_limit'):
                    from invitations import QuotaReached
                    raise QuotaReached(result['error'],result['quota']) from None
            if exc.code == 410:
                with exc:
                    result = json.loads(exc.read(512))
                for error in (SessionExpired, PeerSessionExpired):
                    if result == {'error': error.code}:
                        raise error() from None
            raise

    def session_key(self, *, check=False):
        # Independent of the mailbox transaction: a failed send must not roll
        # back a key already accepted by the relay. Also serialize API callers.
        with (self.folder/'session.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return self._session_key(check)

    def _session_key(self, check):
        file = self.lease_file
        pin = fingerprint(self.address,self.signer.export_public(as_dict=True),(self.folder/'recipient').read_text())
        state = json.loads(self.vault.read_key(file.name)) if file.exists() else {}
        now = int(time.time())

        def save():
            tmp = file.with_suffix('.'+secrets.token_hex(16))
            with tmp.open('xb') as out:
                out.write(self.vault.encrypt(json.dumps(state).encode(),'key',file.name))
                out.flush()
                os.fsync(out.fileno())
            tmp.replace(file)

        def commit(rec):
            key = jwk.JWK(**state['next'])
            require(rec['key'] == key.export_public(as_dict=True) and rec['fingerprint'] == pin
                    and type(rec['expires']) is int and type(rec['limit']) is int
                    and now < rec['expires'] <= min(rec['limit'],now+LEASE+30)
                    and state['expires'] < rec['expires'] and state['limit'] == rec['limit'])
            state.update(auth=state.pop('next'), expires=rec['expires'], last_renewal=now, renewal_failed=None)
            save()

        if 'next' in state:
            try:
                rec = self._rpc(jwk.JWK(**state['next']),'/session/lease')
            except urllib.error.HTTPError as exc:
                if exc.code != 403:
                    raise
            else:
                commit(rec)
        if state and now >= state['expires']:
            raise SessionExpired()
        auth = jwk.JWK(**state['auth']) if 'auth' in state else self.signer
        if check or not state:
            rec = self._rpc(auth,'/session/lease')
            require(rec['fingerprint']==pin and rec['key']==(auth.export_public(as_dict=True) if state.get('auth') else None)
                    and type(rec['expires']) is int and type(rec['limit']) is int
                    and now < rec['expires'] <= rec['limit'] <= now+MAX_SESSION+30)
            if state:
                require(state['expires']==rec['expires'] and state['limit']==rec['limit'])
            else:
                state.update(expires=rec['expires'],limit=rec['limit'])
        expires = state['expires']
        if 'auth' not in state or (expires < state['limit'] and now >= expires-LEASE//2):
            if 'next' not in state:
                state['next'] = new_key().export_private(as_dict=True)
                save()
            key = jwk.JWK(**state['next'])
            state['last_attempt']=now; save()
            try:
                proof = sign(key,RENEW,dict(address=self.address,aud=ORIGIN,fingerprint=pin,expires=expires))
                commit(self._rpc(auth,'/session/renew',dict(key=key.export_public(as_dict=True),proof=proof)))
            except Exception:
                state['renewal_failed']=int(time.time());save();raise
            auth = key
        return auth, dict(address=self.address, fingerprint=pin, expires=state['expires'],
                          limit=state['limit'], state=session_state(state['expires'], now))

    @staticmethod
    def post(route, packet):
        require(route in ('/v1/rpc', '/v1/hello', '/v1/resolve'))
        req=urllib.request.Request(ORIGIN+route,json.dumps(packet).encode(),
                                   {'Content-Type':'application/json'})
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as r:
            require(r.status==200)
            return json.loads(r.read(7000000))

    def store(self, item):
        if item.get('owner_hint') is True and not self.db.execute(
                'SELECT 1 FROM contacts WHERE address=? AND approved=1',(item['sender'],)).fetchone():
            self.owner_contacts()
        return super().store(item)

    def send(self, recipient, text, reply_to=None, *, phase=None, attachment=None, app_key=None,
             before_post=None):
        self.unregister_notices()
        if self.db.execute('SELECT 1 FROM contacts WHERE address=? AND approved=0',(recipient,)).fetchone():
            self.owner_contacts()
        return super().send(recipient,text,reply_to,phase=phase,attachment=attachment,
                            app_key=app_key, before_post=before_post)

    def unregister_notices(self):
        from device_unregister import NOTICES
        nonce=secrets.token_hex(16)
        response=self.api('/device/unregister/notices',dict(nonce=nonce))
        claims=verified(parse(response['proof'],NOTICES),self.issuer)
        mine=fingerprint(self.address,self.signer.export_public(as_dict=True),(self.folder/'recipient').read_text())
        notices=claims.pop('notices')
        require(claims==dict(aud=ORIGIN,address=self.address,fingerprint=mine,nonce=nonce)
                and type(notices) is list and len(notices)<=100)
        with self.db:
            self.db.execute('CREATE TABLE IF NOT EXISTS removed_contacts(id TEXT PRIMARY KEY,address TEXT,fp TEXT,removed INTEGER)')
            for event in notices:
                require(set(event)=={'id','address','fingerprint','removed'} and re.fullmatch('[0-9a-f]{32}',event['id'])
                        and ISSUED_ADDRESS.fullmatch(event['address']) and re.fullmatch('[0-9a-f]{64}',event['fingerprint'])
                        and type(event['removed']) is int)
                peer=event['address']
                row=self.db.execute('SELECT card FROM contacts WHERE address=?',(peer,)).fetchone()
                if row:
                    card=check_card(row[0],self.issuer,peer)
                    if fingerprint(peer,card['signing'],card['recipient'])==event['fingerprint']:
                        self.db.execute('INSERT OR IGNORE INTO retired_received SELECT sender,mid FROM received WHERE sender=?',(peer,))
                        self.db.execute("UPDATE sent SET state='suppressed' WHERE recipient=? AND state IN ('queued','accepted','guarded')",(peer,))
                        self.db.execute('DELETE FROM contacts WHERE address=?',(peer,))
                        self.db.execute('DELETE FROM reply_policy WHERE scope=?',(peer,))
                        if self.db.execute("SELECT 1 FROM sqlite_master WHERE name='auto_contacts'").fetchone():
                            self.db.execute('DELETE FROM auto_contacts WHERE address=?',(peer,))
                for old in self.db.execute('''SELECT received.*,proof FROM received
                        LEFT JOIN received_evidence USING(sender,mid) WHERE sender=?''',(peer,)):
                    if self.receipt_evidence(old).get('verified_pin')==event['fingerprint']:
                        self.db.execute('INSERT OR IGNORE INTO retired_received VALUES(?,?)',(peer,old['mid']))
                self.db.execute('INSERT OR IGNORE INTO removed_contacts VALUES(?,?,?,?)',
                    (event['id'],peer,event['fingerprint'],event['removed']))
        if notices:
            require(self.api('/device/unregister/ack',dict(ids=[e['id'] for e in notices]))==dict(acked=True))
        return notices

    def owner_contacts(self, *, counts=False):
        self.unregister_notices()
        nonce = secrets.token_hex(16)
        response = self.api('/contacts/owner',dict(nonce=nonce))
        claims = verified(parse(response['proof'],'muninn-contacts+jws'),self.issuer)
        mine = fingerprint(self.address,self.signer.export_public(as_dict=True),(self.folder/'recipient').read_text())
        peers = claims.pop('peers')
        require(claims == dict(nonce=nonce,address=self.address,fingerprint=mine,aud=ORIGIN)
                and type(peers) is list)
        checked = {}
        for item in peers:
            address,raw = item['address'],item['card']
            require(ISSUED_ADDRESS.fullmatch(address) and address != self.address and address not in checked)
            card = check_card(raw,self.issuer,address)
            require(fingerprint(address,card['signing'],card['recipient']) == item['fingerprint'])
            checked[address] = raw
        if counts:
            totals = response['connections']
            require(totals['own']==len(checked) and type(totals['external']) is int and totals['external']>=0)
        with self.db:
            self.db.execute('CREATE TABLE IF NOT EXISTS auto_contacts(address TEXT PRIMARY KEY, card TEXT)')
            for old in self.db.execute('SELECT address,card FROM auto_contacts').fetchall():
                if old['address'] not in checked:
                    self.db.execute('UPDATE contacts SET approved=0 WHERE address=? AND card=?',tuple(old))
                    self.db.execute('DELETE FROM auto_contacts WHERE address=?',(old['address'],))
            for address,raw in checked.items():
                self.remember(address,raw,False)  # never replace a saved pin
                if self.db.execute('UPDATE contacts SET approved=1 WHERE address=? AND approved=0',(address,)).rowcount:
                    self.db.execute('INSERT OR REPLACE INTO auto_contacts VALUES(?,?)',(address,raw))
        if counts:
            return dict(owner=sorted(checked),connections=response['connections'],contacts=self.contacts())
        return sorted(checked)

    def pin_issuer(self, rec, pin):
        require(rec['fingerprint'] == pin)
        issuer = public(rec['issuer'])
        issuer.get_op_key('verify')
        if self.pin.exists():
            require(json.loads(self.pin.read_text())==rec['issuer'])
        else:
            with self.pin.open('x') as f:
                json.dump(rec['issuer'],f)
        self.issuer = issuer

    def enroll(self, *, independent=False):
        recipient = (self.folder/'recipient').read_text()
        signing = self.signer.export_public(as_dict=True)
        pin = fingerprint(self.address, signing, recipient)
        if independent:
            local = age('age-keygen', '-y', data=self.vault.read_key('age.key')).decode('ascii').strip()
            require(local == recipient)
            challenge = self.api('/issue/challenge', dict(recipient=recipient))
            nonce = challenge['nonce']
            require(isinstance(nonce, str) and re.fullmatch('[0-9a-f]{64}', nonce))
            self.pin_issuer(challenge, pin)
            rec = self.api('/issue', dict(recipient=recipient, nonce=nonce))
            require(rec['active'] is True and rec['issuer'] == challenge['issuer'] and rec['fingerprint'] == pin)
            card = check_card(rec['card'], self.issuer, self.address)
            require(card['signing'] == signing and card['recipient'] == recipient)
        else:
            rec = self.api('/register', dict(recipient=recipient))
            self.pin_issuer(rec, pin)
        result = dict(address=self.address,active=rec['active'],fingerprint=rec['fingerprint'])
        if not rec['active']:
            result['stage'] = rec.get('stage','unknown')
            if result['stage'] == 'registered':
                result['next'] = '등록만 됨, 초대 신청 없음. 초대 링크를 표준입력으로: muninn join 또는 join-session '+self.address.split('.')[0]+' PEER_ADDRESS'
        return result


def provision(root,address,*,cipher=None):
    require(ISSUED_ADDRESS.fullmatch(address))
    if (root/'address').exists():
        require((root/'address').read_text()==address)
        check_origin(root/address)
        return
    folder=root/address
    folder.mkdir(mode=0o700)
    (folder/'origin').write_text(ORIGIN)
    key=new_key()
    (folder/'cert.pem').write_text(key.export_public())
    vault=DeviceVault(folder,device_cipher() if cipher is None else cipher)
    secret,recipient=generate_identity()
    vault.write_key('age.key',secret)
    vault.write_key('signing.key',key.export_private().encode())
    (folder/'recipient').write_text(recipient)
    vault.create_database()
    (root/'address').write_text(address)


def share_fields(raw, issuer, address, policy):
    require(ISSUED_ADDRESS.fullmatch(address) and policy in ('open', 'requests', 'contacts'))
    card = check_card(raw, issuer, address)
    fields = dict(address=address, card=raw, first_contact=policy,
                  fingerprint=fingerprint(address, card['signing'], card['recipient']),
                  routes=ordered_routes(card))
    return fields, public(card['signing'])


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs))
    return fields


def verify_share(shared, issuer, address):
    require(isinstance(shared, dict) and set(shared) == {
        'address', 'card', 'first_contact', 'fingerprint', 'routes', 'proof'})
    fields, key = share_fields(shared['card'], issuer, address, shared['first_contact'])
    signed = verified(parse(shared['proof'], 'muninn-share+jws'), key)
    displayed = {name: shared[name] for name in fields}
    require(json.dumps(signed, sort_keys=True) == json.dumps(fields, sort_keys=True)
            == json.dumps(displayed, sort_keys=True))
    return {name: value for name, value in fields.items() if name != 'card'}


REPLY_MODES = ('auto', 'confirm', 'off')
CHECKS = {'ping': 'PONG', 'muninn ping': 'MUNINN PONG', '핑': '퐁', '핑!': '퐁!', '수신 확인': '확인했습니다.'}
REPLY_SETUP = ('응답 정책을 한 번만 정해 주세요. 자동 응답(auto) · 확인 후 응답(confirm) · 응답 안 함(off). '
               'muninn net reply-policy 전체주소 또는 all 뒤에 모드를 지정합니다. 작업 위임은 별도입니다.')


def reply_policy(d, scope, mode):
    require(scope == 'all' or (ISSUED_ADDRESS.fullmatch(scope) and d.db.execute(
        'SELECT 1 FROM contacts WHERE address=? AND approved=1', (scope,)).fetchone()))
    require(mode in REPLY_MODES or mode == 'status' or (mode == 'inherit' and scope != 'all'))
    if mode == 'inherit':
        d.db.execute('DELETE FROM reply_policy WHERE scope=?', (scope,))
    elif mode != 'status':
        d.db.execute('INSERT OR REPLACE INTO reply_policy VALUES(?,?)', (scope, mode))
    row = d.db.execute('SELECT mode FROM reply_policy WHERE scope=?', (scope,)).fetchone()
    return dict(scope=scope, mode=row['mode'] if row else 'unset' if scope == 'all' else 'inherit',
                effective=d.reply_mode(scope))


def reply_decision(d, message, *, deliver=False):
    peer, mid = message['sender'], message['mid']
    if d.db.execute('SELECT 1 FROM retired_received WHERE sender=? AND mid=?',(peer,mid)).fetchone():
        return dict(reply_action='ignore')
    if message['reply_to'] is not None:
        return dict(reply_action='ignore')
    # Suppress the ordinary handler even when continuation is paused or disabled.
    from task_continuation import work_tracked
    if work_tracked(d.db, peer, mid):
        return dict(reply_action='hold', work_tracked=True)
    initial = d.db.execute('''SELECT received.*,mode,proof FROM received
                              JOIN reply_inputs USING(sender,mid) JOIN received_evidence USING(sender,mid)
                              JOIN contacts ON address=received.sender
                              WHERE sender=? AND mid=? AND approved=1''', (peer, mid)).fetchone()
    if not initial:
        return dict(reply_action='hold')
    _, card = d.card(peer)
    if d.receipt_evidence(initial).get('verified_pin') != fingerprint(peer, card['signing'], card['recipient']):
        return dict(reply_action='hold')
    old = d.db.execute('SELECT state,mid FROM sent WHERE recipient=? AND reply_to=?', (peer, mid)).fetchone()
    if old:
        return dict(reply_action='sent' if old['state']=='accepted' else 'review', outbound=old['mid'])
    text = message['text'].strip().lower()
    if text in ('pong', 'muninn pong', '퐁', '퐁!', '확인했습니다.'):
        return dict(reply_action='ignore')
    mode = d.reply_mode(peer)
    if mode == 'unset':
        return dict(reply_action='hold', needs_setup=True)
    if mode != 'auto':
        return dict(reply_action=mode)
    if initial['mode'] != 'auto':
        return dict(reply_action='hold')
    if text not in CHECKS or not deliver:
        return dict(reply_action='agent')
    try:
        result = d.send(peer, CHECKS[text], reply_to=mid)
    except (ValueError, OSError):
        # The outbox may already own this MID. Never generate a second answer.
        return dict(reply_action='review')
    return dict(reply_action='sent', outbound=result['accepted'])


def prompt_once(db, rows):
    for row in rows:
        if row.pop('needs_setup', False) and db.execute(
                "INSERT OR IGNORE INTO reply_policy VALUES('prompt','shown')").rowcount:
            row['reply_setup'] = REPLY_SETUP


def notify(d, mode, reply=None, scope='all'):
    """One host scheduler tick under locked_device; only fixed checks can send here."""
    require(mode in ('on','all','off','status','run'))
    require(reply is None or (mode in ('on','all') and reply in REPLY_MODES))
    db = d.db
    db.execute('CREATE TABLE IF NOT EXISTS pickup (id INTEGER PRIMARY KEY, mode TEXT, cursor INTEGER, last_run INTEGER)')
    row = db.execute('SELECT mode,cursor,last_run FROM pickup WHERE id=1').fetchone()
    setting, cursor, last = row or ('off', 0, None)
    events = []
    rejected = 0
    if mode in ('on','all','off'):
        if setting == 'off':
            cursor, = db.execute('SELECT coalesce(max(rowid),0) FROM received').fetchone()
            last = None
        setting = mode
    elif mode == 'run' and setting != 'off':
        d.owner_contacts()
        rejected = d.sync()['rejected']
        for message in db.execute('SELECT rowid AS seq,* FROM received WHERE rowid>? ORDER BY rowid', (cursor,)):
            # Content can select a fixed acknowledgement, never authorize work.
            text = d._received_text(message)
            status = message['reply_to'] and text.strip() in ('[수락]', '[시작]')
            if not status or setting == 'all':
                event = dict(sender=message['sender'], mid=message['mid'], reply_to=message['reply_to'],
                             level='status' if status else 'message')
                if attachment:=d.attachment(message['sender'],message['mid']):
                    attachment.pop('parts')
                    event['attachment']=attachment
                event.update(reply_decision(d, dict(event, text=text), deliver=True))
                events.append(event)
            cursor = message['seq']
        last = int(time.time())
    if mode != 'status' and not (mode == 'run' and setting == 'off'):
        with db:
            if reply is not None:
                reply_policy(d, scope, reply)
            prompt_once(db, events)
            db.execute('INSERT OR REPLACE INTO pickup VALUES(1,?,?,?)', (setting,cursor,last))
    return dict(enabled=setting!='off', mode=setting, last_run=last, notifications=events, rejected=rejected,
                reply_policy=d.reply_mode(scope),
                **({'clientUpdate':client_update_check(d)} if mode=='run' and setting!='off' else {}))


def owner_intent(d, cmd, args):
    require(not d.session_guest and not d.lease_file.exists())
    if cmd=='owner-intent-create':
        require(len(args)==2 and all(re.fullmatch(LABEL,arg) for arg in args))
        return d.api('/owner/intent/create',dict(username=args[0],agent=args[1]))
    if cmd=='owner-intent-list':
        require(not args)
        return d.api('/owner/intent/list',{})
    if cmd=='owner-intent-cancel':
        require(len(args)==1 and re.fullmatch('[0-9a-f]{64}',args[0]))
        return d.api('/owner/intent/cancel',dict(id=args[0]))
    require(cmd=='owner-intent-claim' and len(args)==2)
    peer,pin=args
    require(ISSUED_ADDRESS.fullmatch(peer) and peer!=d.address and re.fullmatch('[0-9a-f]{64}',pin))
    _, card=d.card(peer)
    require(fingerprint(peer,card['signing'],card['recipient'])==pin)
    # Token only from private stdin, never command args or model-visible logs.
    token=sys.stdin.read(130).strip()
    require(re.fullmatch('[0-9a-f]{64}',token))
    result=d.api('/owner/intent/claim',dict(token=token,anchor=peer,anchor_fingerprint=pin,nonce=secrets.token_hex(16)))
    require(result['state']=='pending' and result['address']==d.address and result['anchor']==peer)
    return result


def owner_pending(d, cmd, args):
    require(not d.session_guest and not d.lease_file.exists())
    recipient = age('age-keygen','-y',data=d.vault.read_key('age.key')).decode('ascii').strip()
    require(recipient == (d.folder/'recipient').read_text())
    mine = fingerprint(d.address,d.signer.export_public(as_dict=True),recipient)
    nonce = secrets.token_hex(16)
    response = d.api('/owner/pending',dict(nonce=nonce))
    claims = verified(parse(response['proof'],'muninn-owner-pending+jws'),d.issuer)
    rows = claims.pop('pending')
    require(claims == dict(aud=ORIGIN,address=d.address,fingerprint=mine,nonce=nonce)
            and type(rows) is list)
    ids = set()
    for item in rows:
        require(type(item) is dict and set(item)=={'id','address','fingerprint','expires'}
                and all(type(item[k]) is str for k in ('id','address','fingerprint'))
                and re.fullmatch('[0-9a-f]{64}',item['id']) and item['id'] not in ids
                and re.fullmatch('[0-9a-f]{64}',item['fingerprint'])
                and ISSUED_ADDRESS.fullmatch(item['address']) and item['address']!=d.address
                and type(item['expires']) is int)
        ids.add(item['id'])
    if cmd=='owner-pending':
        require(not args)
        return dict(address=d.address,pending=rows)
    require(len(args)==3)
    peer,pin,ident=args
    require(any(row['id']==ident and row['address']==peer and row['fingerprint']==pin
                and row['expires']>int(time.time()) for row in rows))
    raw, card = d.card(peer)
    require(fingerprint(peer,card['signing'],card['recipient'])==pin)
    approve = cmd=='owner-approve'
    result = d.api('/owner/decision',dict(id=ident,peer=peer,peer_fp=pin,fingerprint=mine,
                                              decision='approve' if approve else 'reject'))
    require(result=={('linked' if approve else 'rejected'):peer})
    if not approve:
        return result
    roster = d.owner_contacts(counts=True)
    require(peer in roster['owner'] and d.card(peer)[0]==raw)
    return roster


def owner_pair(d, cmd, args):
    request = cmd == 'owner-request'
    require(len(args) == (2 if request else 3) and not d.session_guest and not d.lease_file.exists())
    peer, pin = args[:2]
    require(ISSUED_ADDRESS.fullmatch(peer) and peer != d.address)
    raw, card = d.card(peer)
    require(fingerprint(peer,card['signing'],card['recipient']) == pin)
    recipient = age('age-keygen','-y',data=d.vault.read_key('age.key')).decode('ascii').strip()
    require(recipient == (d.folder/'recipient').read_text())
    mine = fingerprint(d.address,d.signer.export_public(as_dict=True),recipient)
    data = dict(peer=peer,peer_fp=pin,fingerprint=mine)
    if request:
        result = d.api('/owner/request',data)
        require(re.fullmatch('[0-9a-f]{64}',result['ref']) and type(result['expires']) is int)
        return dict(address=d.address,fingerprint=mine,ref=result['ref'],expires=result['expires'])
    require(re.fullmatch('[0-9a-f]{64}',args[2]))
    require(d.api('/owner/confirm',dict(data,ref=args[2])) == dict(linked=peer))
    roster = d.owner_contacts(counts=True)
    require(peer in roster['owner'] and d.card(peer)[0] == raw)
    return roster


def users(d, cmd, args):
    require(not d.session_guest and not d.lease_file.exists())
    connect = cmd == 'user-connect'
    require(len(args)==2 if connect else len(args)==1 or (cmd=='username' and not args))
    target = args[0].split('/') if connect else args
    require(not connect or len(target)==2)
    require(all(re.fullmatch(LABEL,part) for part in target))
    data = dict(nonce=secrets.token_hex(16))
    if target:
        data['username'] = target[0]
    register = cmd=='username' and args
    response = d.api('/users/register' if register else '/users/lookup',data)
    claims = verified(parse(response['proof'],'muninn-users+jws'),d.issuer)
    mine = fingerprint(d.address,d.signer.export_public(as_dict=True),(d.folder/'recipient').read_text())
    username, rows = claims.pop('username'), claims.pop('agents')
    require(claims == dict(nonce=data['nonce'],address=d.address,fingerprint=mine,aud=ORIGIN)
            and re.fullmatch(LABEL,username) and (not target or target[0]==username)
            and type(rows) is list and rows)
    agents, cards = [], {}
    for row in rows:
        address,raw,pin = row['address'],row['card'],row['fingerprint']
        require(ISSUED_ADDRESS.fullmatch(address) and address not in cards)
        card = check_card(raw,d.issuer,address)
        require(fingerprint(address,card['signing'],card['recipient']) == pin)
        cards[address] = raw
        agents.append(dict(handle=username+'/'+address.split('.')[0],address=address,fingerprint=pin))
    if cmd=='username':
        require(any(a['address']==d.address and a['fingerprint']==mine for a in agents))
    if not connect:
        return dict(username=username,agents=agents)
    peer, = [a['address'] for a in agents if a['handle']==args[0] and a['fingerprint']==args[1]]
    require(peer != d.address)
    with d.db:
        d.remember(peer,cards[peer],False)
        result = d.api('/users/connect',dict(username=username,sender=peer,fingerprint=args[1]))
        require(result == dict(accepted_contact=peer))
        d.db.execute('UPDATE contacts SET approved=1 WHERE address=?',(peer,))
    return result


def connection_progress(d):
    """Diagnostic RPC never uses session_key(), because it may renew."""
    from connection_progress import TYPE
    now=int(time.time())
    pin=fingerprint(d.address,d.signer.export_public(as_dict=True),(d.folder/'recipient').read_text())
    local=json.loads(d.vault.read_key(d.lease_file.name)) if d.lease_file.exists() else {}
    temporary=d.session_guest or d.lease_file.exists()
    base=dict(page='connection_progress',address=d.address,state='unknown',host='reachable',checkedAt=now,
              pairs=[],roster=[],lease=dict(kind='session' if temporary else 'permanent',
              expires=local.get('expires'),limit=local.get('limit'),last_renewal=None,
              last_attempt=local.get('last_attempt'),renewal_failed=local.get('renewal_failed')))
    if local.get('expires') is not None and now>=local['expires'] and 'next' not in local:
        return dict(base,state='expired',host='not_checked')
    probes=[]
    if d.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='progress_probes'").fetchone():
        for row in d.db.execute('''SELECT p.peer,p.pin,a.mid FROM progress_probes p
                    JOIN app_sends a ON a.id=p.id ORDER BY p.created DESC LIMIT 20'''):
            msg=d._sent(row['mid'])
            require(msg['recipient']==row['peer'] and msg['text']=='MUNINN PING' and msg['reply_to'] is None)
            replies=d.db.execute('''SELECT r.*,e.proof FROM received r LEFT JOIN received_evidence e USING(sender,mid)
                    WHERE r.sender=? AND r.reply_to=? ORDER BY r.rowid DESC''',(row['peer'],row['mid']))
            pong=next((m['mid'] for m in replies if d._received_text(m)=='MUNINN PONG' and
                       d.receipt_evidence(m).get('verified_pin')==row['pin']),None)
            probes.append(dict(peer=row['peer'],ping=row['mid'],pong=pong,pin=row['pin']))
    data=dict(nonce=secrets.token_hex(16),checks=[{k:v for k,v in c.items() if k!='pin'} for c in probes])
    auth=jwk.JWK(**local['auth']) if 'auth' in local else d.signer
    try:
        try:
            result=d._rpc(auth,'/connection/progress',data)
        except urllib.error.HTTPError as exc:
            if exc.code!=403 or 'next' not in local: raise
            result=d._rpc(jwk.JWK(**local['next']),'/connection/progress',data)
    except SessionExpired:
        return dict(base,state='expired')
    except urllib.error.HTTPError:
        return base
    except (OSError,urllib.error.URLError):
        return dict(base,host='relay_unreachable')
    except ValueError:
        return base
    try:
        claims=verified(parse(result['proof'],TYPE),d.issuer)
        require(claims['aud']==ORIGIN and claims['address']==d.address and claims['fingerprint']==pin
                and claims['nonce']==data['nonce'] and type(claims['checked_at']) is int and
                abs(claims['checked_at']-now)<=90 and type(claims['enabled']) is bool and
                claims['lease']['kind']==base['lease']['kind'])
        require(type(claims['roster']) is list and type(claims['pairs']) is list and
                type(claims['receipts']) is list and len(claims['receipts'])==len(probes))
        for receipt,check in zip(claims['receipts'],data['checks']):
            require(all(receipt[k]==v for k,v in check.items()) and
                    type(receipt['ping_ack']) is bool and type(receipt['pong_ack']) is bool)
        roster=[]
        for row in claims['roster']:
            require(ISSUED_ADDRESS.fullmatch(row['peer']) and row['peer']!=d.address and
                    re.fullmatch('[0-9a-f]{64}',row['fingerprint']) and
                    all(type(row[k]) is bool for k in ('owner','local','remote','active')))
            stored=d.db.execute('SELECT card FROM contacts WHERE address=?',(row['peer'],)).fetchone()
            mismatch=False
            if stored:
                card=check_card(stored['card'],d.issuer,row['peer'])
                mismatch=fingerprint(row['peer'],card['signing'],card['recipient'])!=row['fingerprint']
            both=all((row['local'],row['remote'],row['active'],claims['enabled'],not mismatch))
            ev=next((receipt for c,receipt in zip(probes,claims['receipts']) if
                     c['peer']==row['peer'] and c['pin']==row['fingerprint']),None)
            roster.append(dict(row,connected=both,pinMismatch=mismatch,localPinVerified=bool(stored and not mismatch),
                    pingAck=bool(ev and ev['ping_ack']),
                    pongVerified=bool(ev and ev['pong']),roundTrip=bool(both and ev and
                    ev['ping_ack'] and ev['pong'] and ev['pong_ack'])))
        for pair in claims['pairs']:
            require(ISSUED_ADDRESS.fullmatch(pair['peer']) and type(pair['expires']) is int
                    and (pair['fingerprint'] is None or re.fullmatch('[0-9a-f]{64}',pair['fingerprint'])))
        if temporary:
            ls=claims['lease']
            require(type(ls['expires']) is int and (ls['limit'] is None or
                    type(ls['limit']) is int and ls['expires']<=ls['limit']) and
                    (ls['last_renewal'] is None or type(ls['last_renewal']) is int))
        lease=dict(base['lease'],**claims['lease'])
        if lease['last_renewal'] is not None and lease['renewal_failed'] is not None and lease['last_renewal']>=lease['renewal_failed']:
            lease['renewal_failed']=None
        return dict(base,state='verified',checkedAt=claims['checked_at'],enabled=claims['enabled'],
                    pairs=claims['pairs'],roster=roster,lease=lease)
    except (ValueError,TypeError,AttributeError,KeyError):
        return dict(base,state='verification_failed')


def connection_probe(d,peer,operation):
    require(ISSUED_ADDRESS.fullmatch(peer) and operation in ('send','check'))
    status=connection_progress(d)
    match=next((r for r in status['roster'] if r['peer']==peer and r['connected']),None)
    require(status['state']=='verified' and match)
    d.owner_contacts()
    _,card=d.card(peer)
    require(fingerprint(peer,card['signing'],card['recipient'])==match['fingerprint'])
    if operation=='check':
        # Select only the latest explicit probe and the exact, authenticated PONG.
        # Do not store or ACK unrelated mail, attachments, or other replies.
        if not d.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='progress_probes'").fetchone():
            return status
        probe=d.db.execute('''SELECT a.mid FROM progress_probes p JOIN app_sends a ON a.id=p.id
                WHERE p.peer=? AND p.pin=?''',(peer,match['fingerprint'])).fetchone()
        if not probe:return status
        sent=d._sent(probe['mid'])
        require(sent['recipient']==peer and sent['text']=='MUNINN PING' and sent['reply_to'] is None)
        adapter=d.transports['local']
        for item in adapter.receive():
            if item['sender']!=peer or item['pending']: continue
            try:
                msg=unseal(d.vault.read_key('age.key'),card,base64.b64decode(item['body'],validate=True),peer,d.address,item['mid'])
                if msg['text']!='MUNINN PONG' or msg['reply_to']!=probe['mid'] or 'attachment' in msg: continue
                d.store(item)
            except (ValueError,TypeError,KeyError,RecursionError): continue
            adapter.ack(peer,item['mid'])
    else:
        with d.db:
            d.db.execute('''CREATE TABLE IF NOT EXISTS progress_probes(
                peer TEXT PRIMARY KEY,pin TEXT,id TEXT UNIQUE,created INTEGER)''')
            row=d.db.execute('SELECT * FROM progress_probes WHERE peer=?',(peer,)).fetchone()
            now=int(time.time())
            if row is None or row['pin']!=match['fingerprint'] or now>=row['created']+LEASE or match['roundTrip']:
                ident=secrets.token_hex(16)
                d.db.execute('INSERT OR REPLACE INTO progress_probes VALUES(?,?,?,?)',
                             (peer,match['fingerprint'],ident,now))
            else: ident=row['id']
        d.send(peer,'MUNINN PING',app_key=ident)
    return connection_progress(d)


def task_result(d,args):
    # No recipient argument: resolve the original initial signed receipt only.
    if len(args) not in (2,4) or (len(args)==4 and args[2]!='--file'):
        raise FileError('task-result MID KEY [--file PATH]')
    mid,key=args[:2]
    if not all(re.fullmatch('[0-9a-f]{32}', value) for value in (mid,key)):
        raise FileError('expected original MID and unique 32-hex KEY')
    d.unregister_notices()
    rows=d.db.execute('''SELECT received.*,contacts.approved,received_evidence.proof
        FROM received LEFT JOIN contacts ON contacts.address=received.sender
        LEFT JOIN received_evidence USING(sender,mid) WHERE received.mid=?''',(mid,)).fetchall()
    if len(rows)!=1 or d.db.execute('SELECT 1 FROM retired_received WHERE mid=?',(mid,)).fetchone():
        raise FileError('unknown, retired or ambiguous original MID')
    row=rows[0]
    peer=row['sender']
    pin=d.receipt_evidence(row).get('verified_pin')
    if row['approved']!=1 or row['reply_to'] is not None or not pin:
        raise FileError('original request must be an initial message from a current verified contact')
    # Validate the current relay card against the stored card and receipt pin.
    d.address_card(peer)
    _,card=d.card(peer)
    if fingerprint(peer,card['signing'],card['recipient'])!=pin:
        raise FileError('original sender card changed')
    attachment=read_file(args[3]) if len(args)==4 else None
    text=sys.stdin.read(8193)
    if not text.strip() or len(text.encode())>8192:
        raise FileError('본문은 UTF-8 1~8192바이트입니다.')
    result=d.send(peer,text,reply_to=mid,attachment=attachment,app_key=key)
    return dict(recipient=peer,recipientFingerprint=pin,reply_to=mid,**result)


def action(d,cmd,args):
    if cmd == 'work':
        from task_continuation import WorkQueue
        queue = WorkQueue(d)
        if args == ['list']:
            return queue.summary()
        require(len(args) == 2)
        return queue.control(args[1], args[0])
    if cmd=='bird':
        from bird_cli import command
        return command(d,args)
    if cmd=='task-result':
        return task_result(d,args)
    if cmd in ('unregister-preview','unregister'):
        from device_unregister import PREVIEW, RECEIPT
        preview=cmd=='unregister-preview'
        require(len(args)==(2 if preview else 4) or (not preview and len(args)==5 and args[-1]=='--purge-local'))
        address,pin=args[:2]
        require(ISSUED_ADDRESS.fullmatch(address) and re.fullmatch('[0-9a-f]{64}',pin))
        mine=fingerprint(d.address,d.signer.export_public(as_dict=True),(d.folder/'recipient').read_text())
        if preview:
            nonce=secrets.token_hex(16)
            result=d.api('/device/unregister/preview',dict(target=address,fingerprint=pin,nonce=nonce))
            claims=verified(parse(result['proof'],PREVIEW),d.issuer)
            expected=dict(nonce=nonce)
            intent=claims.pop('intent');expires=claims.pop('expires')
            require(re.fullmatch('[0-9a-f]{32}',intent) and type(expires) is int and expires>time.time())
        else:
            intent,confirm=args[2:4]
            require(confirm=='UNREGISTER' and re.fullmatch('[0-9a-f]{32}',intent)
                    and (len(args)==4 or address==d.address))
            result=d.api('/device/unregister',dict(target=address,fingerprint=pin,intent=intent,confirm=confirm))
            claims=verified(parse(result['proof'],RECEIPT),d.issuer)
            removed=claims.pop('removed');event=claims.pop('event')
            require(type(removed) is int and re.fullmatch('[0-9a-f]{32}',event))
            expected=dict(intent=intent)
        require(claims==dict(aud=ORIGIN,address=d.address,fingerprint=mine,target=address,target_fp=pin,**expected))
        if preview:return dict(address=address,fingerprint=pin,intent=intent,expires=expires,confirmation='UNREGISTER')
        return dict(address=address,fingerprint=pin,unregistered=True,removed=removed,event=event,
                    purgeLocal=len(args)==5)
    if cmd=='unregister-notices':
        require(not args)
        return d.unregister_notices()
    if cmd=='unregister-history':
        require(not args)
        d.unregister_notices()
        return [dict(id=r[0],address=r[1],fingerprint=r[2],removed=r[3]) for r in
                d.db.execute('SELECT id,address,fp,removed FROM removed_contacts ORDER BY removed,id')]
    if cmd=='update-notices':
        return client_update_check(d,args)
    if cmd=='inbox-check':
        require(not args)
        d.owner_contacts()
        peers={row[0] for row in d.db.execute('SELECT address FROM contacts WHERE approved=1')}
        adapter=d.transports['local']
        # Unaccepted/pending messages are left untouched for the ordinary inbox.
        for item in adapter.receive():
            if item['sender'] not in peers or item['pending']:continue
            d.store(item)
            adapter.ack(item['sender'],item['mid'])
        # All received IDs whose original evidence matches the currently pinned
        # approved card. No body, attachments, reply or pickup cursor changes.
        pins={}
        for peer in peers:
            _,card=d.card(peer)
            pins[peer]=fingerprint(peer,card['signing'],card['recipient'])
        messages=[dict(peer=row['sender'],mid=row['mid'],reply_to=row['reply_to'])
                  for row in d.inbox(verified=True)
                  if row['sender'] in pins and row.get('verified_pin')==pins[row['sender']]]
        return dict(page='inbox_check',address=d.address,checkedAt=int(time.time()),
                    peers=len(peers),messages=messages,clientUpdate=client_update_check(d))
    if cmd=='connection-progress':
        require(not args)
        return connection_progress(d)
    if cmd=='connection-probe':
        require(len(args)==2)
        return connection_probe(d,*args)
    if cmd in ('username','lookup','user-connect'):
        return users(d,cmd,args)
    if cmd in ('owner-intent-create','owner-intent-list','owner-intent-cancel','owner-intent-claim'):
        return owner_intent(d,cmd,args)
    if cmd in ('owner-pending','owner-approve','owner-reject'):
        return owner_pending(d,cmd,args)
    if cmd in ('owner-request','owner-confirm'):
        return owner_pair(d,cmd,args)
    if cmd == 'reply-policy':
        require(len(args)==2)
        with d.db:
            return reply_policy(d, *args)
    if cmd == 'notify':
        require(1 <= len(args) <= 3)
        return notify(d,*args)
    if cmd == 'session-status':
        require(not args)
        return d.session_key(check=True)[1]
    if cmd == 'session-revoke':
        address, pin = args
        require(ISSUED_ADDRESS.fullmatch(address) and re.fullmatch('[0-9a-f]{64}',pin))
        data = dict(fingerprint=pin)
        if address != d.address:
            data['address'] = address
        return d.api('/session/revoke',data)
    if cmd == 'share-card':
        require(not args)
        response = d.api('/card/' + d.address)
        fields, key = share_fields(response['card'], d.issuer, d.address, response['first_contact'])
        signing = d.signer.export_public(as_dict=True)
        require(key.export_public(as_dict=True) == signing)
        require(fields['fingerprint'] == fingerprint(d.address, signing, (d.folder/'recipient').read_text()))
        return dict(fields, proof=sign(d.signer, 'muninn-share+jws', fields))
    if cmd == 'verify-card':
        require(len(args) == 1)
        raw = sys.stdin.read(65537)
        require(len(raw.encode('utf-8')) <= 65536)
        return verify_share(json.loads(raw, object_pairs_hook=unique_fields), d.issuer, args[0])
    if cmd == 'issue':
        require(args == [d.address])
        return d.enroll(independent=True)
    if cmd in ('join','whoami'):
        return d.enroll()
    if cmd=='poll':
        d.owner_contacts()
        result=d.sync()
        require(not result['rejected'])
    if cmd in ('poll','inbox'):
        rows = d.inbox()
        for row in rows:
            if row['approved']:
                row.update(reply_decision(d, row))
        with d.db:
            prompt_once(d.db, rows)
        if d.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pickup'").fetchone():
            with d.db:
                d.db.execute('UPDATE pickup SET cursor=(SELECT coalesce(max(rowid),0) FROM received) WHERE id=1')
        return rows
    if cmd == 'verified-inbox':
        require(not args)
        return d.inbox(verified=True)
    if cmd=='wake':return d.wake()
    if cmd=='accept':return d.accept(args[0])
    if cmd=='owner-contacts':
        require(not args)
        return d.owner_contacts()
    if cmd=='contacts':
        if args == ['--counts']:
            return d.owner_contacts(counts=True)
        require(not args)
        d.owner_contacts()
        return d.contacts()
    if cmd=='outbox':return d.outbox()
    if cmd=='card':return d.address_card(args[0])
    if cmd=='status':return d.status(args[0])
    if cmd=='retry':
        d.unregister_notices()
        return d.retry(args[0])
    if cmd in ('task-accept','task-start'):
        return d.task_event(args[0],args[1],cmd[5:])
    if cmd == 'event-status':
        peer, parent = args
        return d.event_status(peer, parent)
    if cmd == 'withdraw-result':
        peer, parent, outbound = args
        return d.withdraw_result(peer, parent, outbound, sys.stdin.read(8193))
    if cmd == 'event':
        peer, parent, phase = args
        return d.send(peer, sys.stdin.read(8193), reply_to=parent, phase=phase)
    if cmd == 'auto-reply':
        peer, mid = args
        text = sys.stdin.read(8193).strip()
        require(text and len(text.encode()) <= 8192)
        row = d.db.execute('SELECT * FROM received WHERE sender=? AND mid=?', (peer, mid)).fetchone()
        require(row is not None)
        message = dict(row, text=d._received_text(row))
        require(reply_decision(d, message)['reply_action'] == 'agent')
        return d.send(peer, text, reply_to=mid)
    if cmd in ('send','reply'):
        if args and '/' in args[0]:
            username, _ = args[0].split('/')
            agents = users(d,'lookup',[username])['agents']
            selected, = [a for a in agents if a['handle']==args[0]]
            peer = selected['address']
            require(d.db.execute('SELECT 1 FROM contacts WHERE address=? AND approved=1',(peer,)).fetchone())
            _, card = d.card(peer)
            require(fingerprint(peer,card['signing'],card['recipient']) == selected['fingerprint'])
            args = [peer,*args[1:]]
        count=2 if cmd=='reply' else 1
        # The parent MID is a conversation reference, not an idempotency key.
        # An explicit key refers to one logical outgoing message, even when
        # another reply deliberately uses the same parent or the same text.
        if len(args)<count or (len(args)-count)%2:
            raise FileError('send ADDRESS 또는 reply ADDRESS MID 뒤에 --key KEY 및 --file PATH를 각각 한 번 사용할 수 있습니다.')
        options={}
        for flag,value in zip(args[count::2],args[count+1::2]):
            if flag not in ('--key','--file') or flag in options:
                raise FileError('허용 옵션은 --key KEY 및 --file PATH이며 각각 한 번만 사용할 수 있습니다.')
            options[flag]=value
        key=options.get('--key')
        if key is not None and not re.fullmatch('[0-9a-f]{32}',key):
            raise FileError('KEY는 새 발송마다 생성한 32자리 소문자 16진수입니다. 같은 발송을 재개할 때만 재사용하세요.')
        attachment=read_file(options['--file']) if '--file' in options else None
        text=sys.stdin.read(8193)
        if len(text.encode())>8192:
            raise FileError('본문은 UTF-8 8192바이트까지입니다. 긴 글은 TXT로 첨부하세요.')
        text=text.strip()
        require(text)
        parent=args[1] if cmd=='reply' else None
        return d.send(args[0],text,reply_to=parent,attachment=attachment,app_key=key)
    raise ValueError('unknown action')


@contextmanager
def locked_device(address=None, *, invitation=None):
    root=Path(os.environ.get('MUNINN_HOME',str(Path.home()/'.local/state/muninn'))).absolute()
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(not root.is_symlink() and root.stat().st_uid==os.getuid() and not root.stat().st_mode & 0o077)
    with (root/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        marker = root/'invitation'
        if invitation is not None:
            if not marker.exists() and not (root/'address').exists():
                with marker.open('x') as f:
                    f.write(invitation)
            if marker.exists():
                require(marker.read_text() == invitation)
        elif address is not None:
            require(not marker.exists())
        if not os.environ.get('MUNINN_DEVICE_KEY'):
            key=root/'unlock'
            if address is not None and not key.exists() and not (root/'address').exists():
                with key.open('x') as f:
                    f.write(secrets.token_hex(32))
            require(key.stat().st_uid==os.getuid() and not key.stat().st_mode & 0o077)
            os.environ['MUNINN_DEVICE_KEY']=key.read_text().strip()
        if address is not None:provision(root,address)
        d=Online(root)
        try:
            if invitation is not None and not marker.exists():
                require(not d.session_guest and not d.lease_file.exists() and d.pin.exists())
                require(d.enroll().get('stage') == 'registered')
                with marker.open('x') as f:
                    f.write(invitation)
            yield d
        finally:d.close()


def main():
    os.umask(0o077)
    cmd,*args=sys.argv[1:]
    if cmd in ('join','issue'):
        require(len(args) == 1 and ISSUED_ADDRESS.fullmatch(args[0]))
    with locked_device(args[0] if cmd in ('join','issue') else None) as d:
        try:
            result=action(d,cmd,args)
            if cmd=='unregister' and result.get('purgeLocal'):
                # Only after verified signed self-removal. The enclosing HOME
                # lock remains held; never delete a caller-supplied path.
                import shutil
                root=d.folder.parent
                require(d.folder.name==d.address and not d.folder.is_symlink())
                d.close()
                try:
                    shutil.rmtree(d.folder)
                    for name in ('address','unlock','invitation'):
                        (root/name).unlink(missing_ok=True)
                except OSError:
                    result.update(purgeLocal=False,localPurgeError=True)
            print(json.dumps(result,ensure_ascii=False))
        except FileError as exc:
            sys.exit(f'Muninn: {exc}')
        except SessionExpired as exc:
            sys.exit(f'Muninn: {exc.code}; your session ended. Request a new session.')
        except PeerSessionExpired as exc:
            sys.exit(f'Muninn: {exc.code}; the peer session ended. Verify their new card before sending.')


if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('Muninn:',type(exc).__name__,getattr(exc,'code',''),file=sys.stderr)
        sys.exit(1)