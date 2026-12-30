"""Explicit Python permanent-peer Bird workflow, under Online's existing HOME lock.

The separate authenticated vault file is not an ordinary mailbox, task log or
relay queue. No browser credentials or automatic sponsorship are stored.
"""
import base64
import json
import os
import re
import secrets
import sys
import time

from bird_client import TextSession, sign_approval, verify_status
from bird_delegation import CAPS, MAX_TTL, PIN, STATUS, exact, shortid
from device_storage import StorageError, memory_fd
from envelope import ADDRESS, MID, ORIGIN, age, check_card, parse, require, seal, verified
from network import fingerprint

NAME = 'bird-state.bin'
MAX_QUEUE = 32


def ttl(value):
    require(isinstance(value, str) and re.fullmatch('[1-9][0-9]*', value))
    n = int(value)
    require(0 < n <= MAX_TTL)
    return n


def now():
    return int(time.time())


def read_text():
    text = sys.stdin.read(16001)
    require(0 < len(text.encode()) <= 16000 and text.strip())
    return text


def read_state(d):
    path = d.folder / NAME
    if not path.exists():
        return dict(ver=1, bindings={}, queue=[])
    require(not path.is_symlink())
    result = json.loads(d.vault.read_key(NAME))
    exact(result, ('ver', 'bindings', 'queue'))
    require(result['ver'] == 1 and type(result['bindings']) is dict and type(result['queue']) is list)
    return result


def save_state(d, state):
    # Existing CLI lock covers all calls. Atomically persist attempts before RPC.
    path = d.folder / NAME
    tmp = path.with_name(NAME + '.' + secrets.token_hex(16))
    try:
        with tmp.open('xb') as f:
            f.write(d.vault.encrypt(json.dumps(state,separators=(',', ':')).encode(), 'key', NAME))
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(path)
        fd = os.open(d.folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def local_pin(d):
    return fingerprint(d.address, d.signer.export_public(as_dict=True), (d.folder/'recipient').read_text())


def target(b):
    c = b['challenge']
    return dict(origin=c['aud'], owner=c['owner_id'], sponsor=c['sponsor'], sponsor_pin=c['sponsor_pin'],
                epoch=c['epoch'], peer=b['peer'], peer_pin=b['peer_pin'], scope=c['scope'])


class BoundSession(TextSession):
    def __init__(self, d, b):
        c = b['challenge']
        require(b['peer'] == d.address and b['peer_pin'] == local_pin(d)
                and c['aud'] == ORIGIN and c['issuer'] == d.issuer.export_public(as_dict=True))
        self.bound = b
        super().__init__(rpc=d.api, authority=d.issuer, origin=ORIGIN, sponsor_card=c['sponsor_card'],
                         sponsor_address=c['sponsor'], sponsor_pin=c['sponsor_pin'], owner_id=c['owner_id'],
                         id=c['id'], address=d.address, pin=b['peer_pin'], signer=d.signer,
                         identity=d.vault.read_key('age.key'))

    def status(self, require_active=True):
        cert, status = super().status(require_active)
        c = self.bound['challenge']
        require(cert['sid'] == c['sid'] and cert['challenge_nonce'] == c['nonce']
                and cert['issuer_epoch'] == c['epoch'] and cert['subject_address'] == c['address']
                and cert['scope'] == c['scope'] and cert['exp'] - cert['iat'] <= c['ttl']
                and cert['subject_fp'] == self.bound['subject_pin'])
        return cert,status

    def prepare(self, peer, text, reply_to=None):
        cert,_ = self.status()
        card = self.card(peer,cert)
        mid = shortid()
        message = dict(sender=self.address,recipient=peer,mid=mid,reply_to=reply_to,text=text)
        return dict(id=self.id,peer=peer,mid=mid,body=base64.b64encode(seal(self.signer,card,message)).decode('ascii'))

    def retry_packet(self, packet, expires=None):
        cert,_ = self.status()
        require(packet['id'] == self.id and packet['peer'] == cert['subject_address'] and MID.fullmatch(packet['mid']))
        # Signed status may take time; never begin send after local queue TTL.
        require(expires is None or now() < expires)
        require(self.rpc('/delegation/send',packet) == dict(accepted=packet['mid']))
        return packet['mid']


def binding(d,c,sponsor_pin,subject_pin,id):
    exact(c,('address','aud','epoch','expires','id','issuer','nonce','owner_id','scope','sid',
             'sponsor','sponsor_card','sponsor_pin','ttl'))
    require(c['id']==id and c['aud']==ORIGIN and c['issuer']==d.issuer.export_public(as_dict=True)
            and c['sponsor_pin']==sponsor_pin and PIN.fullmatch(sponsor_pin) and PIN.fullmatch(subject_pin)
            and PIN.fullmatch(c['owner_id']) and MID.fullmatch(c['sid']) and MID.fullmatch(c['nonce'])
            and type(c['ttl']) is int and 0<c['ttl']<=MAX_TTL and type(c['epoch']) is int and c['epoch']>=0)
    mine = local_pin(d)
    card = check_card(c['sponsor_card'],d.issuer,c['sponsor'])
    require(fingerprint(c['sponsor'],card['signing'],card['recipient'])==sponsor_pin)
    exact(c['scope'],('capabilities','peers'))
    require(c['scope']['capabilities']==CAPS and dict(address=d.address,pin=mine) in c['scope']['peers'])
    return dict(challenge=c,peer=d.address,peer_pin=mine,subject_pin=subject_pin)


def meta(e):
    result = dict(queue_id=e['id'],created=e['created'],expires=e['expires'],
                  state='awaiting_ack' if e['attempt'] else 'queued')
    if e['attempt']:
        result.update(session=e['attempt']['id'],mid=e['attempt']['packet']['mid'])
    return result


def acknowledged(r, mid):
    return r == dict(mid=mid,status='acknowledged')


def queue_command(d,state,ss,op,args,text,save):
    def selected():
        return [e for e in state['queue'] if e['target'] == target(ss.bound)]
    def remove(e):
        state['queue'].remove(e)
        save()
    def get_session(id):
        return BoundSession(d,state['bindings'][id]['binding'])
    if op=='queue':
        require(len(args) in (1,2))
        duration=ttl(args[1]) if len(args)==2 else 3600
        require(0<len(text.encode())<=8192 and len(state['queue'])<MAX_QUEUE)
        t=now()
        e=dict(id=shortid(),target=target(ss.bound),created=t,expires=t+duration)
        raw=json.dumps(dict(e,text=text),ensure_ascii=False).encode()
        encrypted=age('age','-r',(d.folder/'recipient').read_text(),data=raw)
        e.update(body=base64.b64encode(encrypted).decode('ascii'),attempt=None)
        state['queue'].append(e)
        save()
        return meta(e)
    if op=='queue-list':
        require(len(args)==1)
        return dict(messages=[meta(e) for e in selected()])
    if op=='queue-drop':
        require(len(args)==3 and MID.fullmatch(args[1]) and args[2]=='DROP')
        e=next((e for e in selected() if e['id']==args[1]),None)
        require(e is not None)
        remove(e)
        return dict(dropped=args[1])
    retry=op=='queue-retry'
    require((op=='queue-flush' and len(args)==3 and args[2]=='FLUSH') or
            (retry and len(args)==4 and MID.fullmatch(args[1]) and args[3]=='RETRY_UNCONFIRMED'))
    pin=args[2] if retry else args[1]
    require(PIN.fullmatch(pin) and pin==ss.bound['subject_pin'])
    cert,_=ss.status()
    require(cert['subject_fp']==pin and cert['subject_address']!=d.address)
    ss.card(cert['subject_address'],cert)  # Requires exact current, accepted peer.
    items=selected()
    if retry:
        e=next((e for e in items if e['id']==args[1]),None)
        require(e and e['attempt'] and e['attempt']['id']!=ss.id)
        old=get_session(e['attempt']['id'])
        require(e['target']==target(old.bound))
        require(old.status(False)[1]['state'] in ('expired','revoked'))
        items=[e] # Preserve old attempt until replacement is prepared and saved.
    results=[]
    for e in items:
        if e['expires']<=now():
            remove(e)
            continue
        attempt=e['attempt']
        if not retry and attempt and attempt['id']!=ss.id:
            try:
                old=get_session(attempt['id'])
                require(e['target']==target(old.bound))
                packet=attempt['packet']
                if acknowledged(old.receipt(packet['peer'],packet['mid']),packet['mid']):
                    remove(e)
                    results.append(dict(queue_id=e['id'],state='acknowledged'))
                    continue
            except StorageError:
                raise
            except Exception:
                pass # Cannot prove receipt: hold, never silently send under a new key.
            results.append(dict(meta(e),state='previous_session_unconfirmed'))
            continue
        try:
            if attempt is None or retry:
                with memory_fd(d.vault.read_key('age.key')) as fd:
                    raw=age('age','-d','-i',f'/proc/self/fd/{fd}',data=base64.b64decode(e['body'],validate=True),pass_fds=(fd,))
                value=json.loads(raw)
                text=value.pop('text')
                require(value=={k:e[k] for k in ('id','target','created','expires')} and
                        isinstance(text,str) and 0<len(text.encode())<=8192)
                if e['expires']<=now():
                    remove(e)
                    continue
                packet=ss.prepare(cert['subject_address'],text)
                e['attempt']=dict(id=ss.id,packet=packet)
                save()
            packet=e['attempt']['packet']
            require(packet['id']==ss.id and packet['peer']==cert['subject_address'] and MID.fullmatch(packet['mid']))
            if e['expires']<=now():
                remove(e)
                continue
            try:
                receipt=ss.receipt(packet['peer'],packet['mid'])
            except Exception:
                receipt=None
            if not acknowledged(receipt,packet['mid']):
                ss.retry_packet(packet,e['expires'])
                receipt=ss.receipt(packet['peer'],packet['mid'])
            require(receipt in (dict(mid=packet['mid'],status='acknowledged'),dict(mid=packet['mid'],status='sent')))
            if acknowledged(receipt,packet['mid']):
                remove(e)
                results.append(dict(queue_id=e['id'],state='acknowledged'))
            else:
                results.append(meta(e))
        except StorageError:
            raise
        except Exception:
            results.append(dict(meta(e),state='retry_same_session'))
    return dict(messages=results)


def command(d,args,text=None):
    require(not d.session_guest and not d.lease_file.exists() and d.pin.exists() and args)
    op,*args=args
    if text is None and op in ('challenge','bind','send','queue'):
        text=read_text()
    state=read_state(d)
    def save():
        try:
            save_state(d,state)
        except OSError as exc:
            raise StorageError("Bird queue persistence failed") from exc
    remaining=[e for e in state['queue'] if e['expires']>now()]
    if remaining!=state['queue']:
        state['queue']=remaining
        save()
    mine=local_pin(d)
    if op=='challenge':
        require(not args)
        data=json.loads(text)
        require(set(data) in ({'peers'},{'peers','ttl'}))
        r=d.api('/delegation/challenge',data)
        require(r['sponsor']==d.address and r['sponsor_pin']==mine and r['aud']==ORIGIN
                and r['issuer']==d.issuer.export_public(as_dict=True))
        return r
    if op=='revoke-issuer':
        require(len(args)==3 and PIN.fullmatch(args[1]) and args[2]=='REVOKE')
        return d.api('/delegation/revoke-issuer',dict(sponsor=args[0],pin=args[1],decision='REVOKE_ISSUER'))
    require(args and MID.fullmatch(args[0]))
    id=args[0]
    if op=='pending':
        require(len(args)==1)
        return d.api('/delegation/pending',dict(id=id))
    if op=='approve':
        require(len(args)==4 and args[3]=='APPROVE' and PIN.fullmatch(args[1]))
        p=d.api('/delegation/pending',dict(id=id))
        claims=p['claims']
        require(claims['challenge_id']==id and claims['iss']==d.address and claims['issuer_fp']==mine
                and claims['aud']==ORIGIN and claims['subject_fp']==args[1] and ttl(args[2])<=p['max_ttl'])
        return d.api('/delegation/approve',sign_approval(claims=claims,signer=d.signer,
                    independently_verified_fingerprint=args[1],ttl=ttl(args[2])))
    if op=='revoke':
        require(len(args)==3 and PIN.fullmatch(args[1]) and args[2]=='REVOKE')
        return d.api('/delegation/revoke',dict(id=id,fingerprint=args[1],decision='REVOKE_SESSION'))
    records=state['bindings']
    if op=='bind':
        require(len(args)==4 and args[3]=='ACCEPT')
        b=binding(d,json.loads(text),args[1],args[2],id)
        require(id not in records or records[id]['binding']==b)
        ss=BoundSession(d,b)
        result=ss.accept(args[2])
        require(result==dict(accepted=True))
        if id not in records:
            records[id]=dict(binding=b,outbox={},verified=[])
            save()
        return result
    if op=='status' and id not in records:
        require(len(args)==1)
        nonce=shortid()
        r=d.api('/delegation/status',dict(id=id,nonce=nonce))
        claims=verified(parse(r['proof'],STATUS),d.issuer)
        require(claims['sponsor']==d.address and claims['sponsor_pin']==mine)
        card=d.api('/card/'+d.address)['card']
        cert,status=verify_status(r,authority=d.issuer,origin=ORIGIN,sponsor_card=card,sponsor_address=d.address,
            sponsor_pin=mine,requester=d.address,requester_pin=mine,owner_id=claims['owner_id'],id=id,nonce=nonce,require_active=False)
        return dict(state=status['state'],subject=cert['subject_address'],fingerprint=cert['subject_fp'],expires=cert['exp'],delegated=True,task_authority=False)
    require(id in records)
    record=records[id]
    ss=BoundSession(d,record['binding'])
    if op.startswith('queue'):
        return queue_command(d,state,ss,op,args,text,save)
    if op=='status':
        require(len(args)==1)
        cert,status=ss.status(False)
        return dict(state=status['state'],subject=cert['subject_address'],fingerprint=cert['subject_fp'],expires=cert['exp'],
                    scope=cert['scope'],delegated=True,task_authority=False)
    if op=='send':
        require(len(args) in (2,3) and len(record['outbox'])<256)
        packet=ss.prepare(args[1],text,args[2] if len(args)==3 else None)
        record['outbox'][packet['mid']]=packet
        save()
        return dict(mid=ss.retry_packet(packet),state='sent',received=False)
    if op=='outbox':
        require(len(args)==1)
        return dict(messages=[dict(mid=p['mid'],peer=p['peer']) for p in record['outbox'].values()])
    if op=='retry':
        require(len(args)==2 and MID.fullmatch(args[1]) and args[1] in record['outbox'])
        return dict(mid=ss.retry_packet(record['outbox'][args[1]]),state='sent')
    if op=='inbox':
        require(len(args)==1)
        messages=ss.inbox()
        record['verified']=list(dict.fromkeys(record['verified']+[m['sender']+'|'+m['mid'] for m in messages]))[-256:]
        save()
        return dict(messages=messages,delegated=True,task_authority=False)
    if op in ('ack','receipt'):
        require(len(args)==3 and MID.fullmatch(args[2]))
        if op=='ack':
            require(args[1]+'|'+args[2] in record['verified'])
            return ss.ack(args[1],args[2])
        return ss.receipt(args[1],args[2])
    raise ValueError('unknown bird command')
