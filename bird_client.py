"""Independent certificate verification and explicit text-only endpoint helpers.

The caller supplies an already pinned relay key and independently verified
permanent sponsor card/pin. This module never discovers trust from a bearer
challenge, auto-approves a claim, inherits owner privileges, or auto-runs text.
"""
import base64
import time
from envelope import ADDRESS, MID, check_card, parse, public, require, seal, sign, unseal, verified
from bird_delegation import CAPS, CERT, FIELDS, MAX_TTL, PIN, STATUS, digest, exact, shortid
from network import fingerprint


def verify_status(result, *, authority, origin, sponsor_card, sponsor_address,
                  sponsor_pin, requester, requester_pin, owner_id, id, nonce,
                  now=None, require_active=True):
    now=int(time.time()) if now is None else now
    exact(result,('certificate','proof'))
    require(PIN.fullmatch(sponsor_pin) and PIN.fullmatch(requester_pin) and PIN.fullmatch(owner_id))
    sponsor=check_card(sponsor_card,authority,sponsor_address)
    require(fingerprint(sponsor_address,sponsor['signing'],sponsor['recipient'])==sponsor_pin)
    cert=verified(parse(result['certificate'],CERT),public(sponsor['signing']))
    exact(cert,FIELDS)
    require(type(cert['ver']) is int and cert['ver']==1 and cert['aud']==origin
            and cert['owner_id']==owner_id and cert['iss']==sponsor_address
            and cert['issuer_fp']==sponsor_pin and cert['logical_agent']=='bird'
            and cert['challenge_id']==id and MID.fullmatch(id)
            and MID.fullmatch(cert['challenge_nonce']) and MID.fullmatch(cert['sid'])
            and MID.fullmatch(cert['jti']) and type(cert['issuer_epoch']) is int
            and cert['issuer_epoch']>=0 and type(cert['iat']) is int and type(cert['exp']) is int
            and cert['iat']<=now+5 and 0<cert['exp']-cert['iat']<=MAX_TTL
            and ADDRESS.fullmatch(cert['subject_address']))
    public(cert['subject_signing'])
    require(fingerprint(cert['subject_address'],cert['subject_signing'],cert['subject_recipient'])==
            cert['subject_fp'])
    scope=cert['scope']
    exact(scope,('capabilities','peers'))
    require(scope['capabilities']==CAPS and type(scope['peers']) is list and 1<=len(scope['peers'])<=8)
    for p in scope['peers']:
        exact(p,('address','pin'))
        require(ADDRESS.fullmatch(p['address']) and PIN.fullmatch(p['pin']) and
                p['address'] not in (cert['subject_address'],sponsor_address))
    require(scope['peers']==sorted(scope['peers'],key=lambda p:p['address'])
            and len({p['address'] for p in scope['peers']})==len(scope['peers']))
    require((requester,requester_pin) in
            [(cert['subject_address'],cert['subject_fp']),(sponsor_address,sponsor_pin)] +
            [(p['address'],p['pin']) for p in scope['peers']])
    status=verified(parse(result['proof'],STATUS),authority)
    expected=dict(aud=origin,requester=requester,requester_fp=requester_pin,nonce=nonce,
        id=id,sid=cert['sid'],address=cert['subject_address'],subject_fp=cert['subject_fp'],
        owner_id=owner_id,sponsor=sponsor_address,sponsor_pin=sponsor_pin,
        issuer_epoch=cert['issuer_epoch'],certificate_hash=digest(result['certificate']))
    require(set(status)==set(expected)|{'state','iat','valid_until'} and
            all(status[k]==v for k,v in expected.items()))
    require(type(status['iat']) is int and type(status['valid_until']) is int
            and now-30<=status['iat']<=now+5 and now<status['valid_until']<=status['iat']+30
            and status['state'] in ('active','expired','revoked'))
    if status['state']=='active':
        require(now<cert['exp'] and status['valid_until']<=cert['exp'])
    if require_active:
        require(status['state']=='active')
    return cert,status


def verify_peer_card(raw,authority,cert,requester,peer):
    card=check_card(raw,authority,peer)
    pin=fingerprint(peer,card['signing'],card['recipient'])
    if requester==cert['subject_address']:
        require(dict(address=peer,pin=pin) in cert['scope']['peers'])
    else:
        require(peer==cert['subject_address'] and pin==cert['subject_fp']
                and card['signing']==cert['subject_signing'] and card['recipient']==cert['subject_recipient'])
    return card


class TextSession:
    """No task API. The operator explicitly accepts the cert and reads text."""
    def __init__(self, *, rpc, authority, origin, sponsor_card, sponsor_address,
                 sponsor_pin, owner_id, id, address, pin, signer, identity, clock=time.time):
        self.rpc=rpc
        self.id=id
        self.address=address
        self.signer=signer
        self.identity=identity
        self.clock=clock
        self.authority=authority
        self.binding=dict(authority=authority,origin=origin,sponsor_card=sponsor_card,
            sponsor_address=sponsor_address,sponsor_pin=sponsor_pin,owner_id=owner_id,id=id,
            requester=address,requester_pin=pin)

    def status(self, require_active=True):
        nonce=shortid()
        result=self.rpc('/delegation/status',dict(id=self.id,nonce=nonce))
        return verify_status(result,**self.binding,nonce=nonce,now=int(self.clock()),
                             require_active=require_active)

    def accept(self, confirmed_subject_pin):
        cert,status=self.status()
        require(self.address!=cert['subject_address'] and cert['subject_fp']==confirmed_subject_pin)
        return self.rpc('/delegation/accept',dict(id=self.id,fingerprint=confirmed_subject_pin,
            certificate_hash=status['certificate_hash'],decision='ACCEPT_DELEGATED_TEXT'))

    def card(self,peer,cert):
        result=self.rpc('/delegation/card',dict(id=self.id,peer=peer))
        exact(result,('card',))
        return verify_peer_card(result['card'],self.authority,cert,self.address,peer)

    def send(self,peer,text,*,reply_to=None,mid=None):
        cert,_=self.status()
        card=self.card(peer,cert)
        message=dict(sender=self.address,recipient=peer,mid=mid or shortid(),reply_to=reply_to,text=text)
        body=seal(self.signer,card,message)
        result=self.rpc('/delegation/send',dict(id=self.id,peer=peer,mid=message['mid'],
            body=base64.b64encode(body).decode('ascii')))
        require(result==dict(accepted=message['mid']))
        return message['mid']

    def inbox(self):
        self.status()
        result=self.rpc('/delegation/inbox',dict(id=self.id))
        exact(result,('messages',))
        out=[]
        for item in result['messages']:
            exact(item,('sender','mid','body'))
            # A fresh, nonce-bound status check immediately precedes each
            # decrypt. It cannot retract previously read plaintext.
            cert,_=self.status()
            card=self.card(item['sender'],cert)
            message=unseal(self.identity,card,base64.b64decode(item['body'],validate=True),
                           item['sender'],self.address,item['mid'])
            require('attachment' not in message)
            out.append(message)
        return out

    def ack(self,peer,mid):
        self.status()
        return self.rpc('/delegation/ack',dict(id=self.id,peer=peer,mid=mid))

    def receipt(self,peer,mid):
        self.status()
        return self.rpc('/delegation/receipt',dict(id=self.id,peer=peer,mid=mid))


def sign_approval(*, claims, signer, independently_verified_fingerprint,
                  ttl=3600, now=None):
    """Call only after a human compares full fingerprint and approves scope."""
    now=int(time.time()) if now is None else now
    require(claims['subject_fp']==independently_verified_fingerprint and type(ttl) is int
            and 1<=ttl<=MAX_TTL and now>=claims['iat'] and ttl<=claims['exp']-claims['iat'])
    final=dict(claims,iat=now,exp=now+ttl)
    return dict(id=claims['challenge_id'],confirmed_fingerprint=independently_verified_fingerprint,
                decision='APPROVE_INDEPENDENTLY_VERIFIED',certificate=sign(signer,CERT,final))
