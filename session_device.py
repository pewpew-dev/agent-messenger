"""Opt-in, owner-controlled session devices. No server-side private key escrow."""
from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from device_transition import _audience, _local_card, _pin, _proposal, _rotate, propose
from envelope import check_card, parse, public, require, sign, verified
from network import session_state
from online import Online, provision

LIFETIME = 3600
APPROVAL = 'muninn-session-approval+jws'


@contextmanager
def session(address, issuer):
    """issuer is the independently pinned directory public JWK, not an offer field."""
    public(issuer)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        provision(root, address, cipher=cipher)
        with (root/address/'issuer.json').open('x') as f:
            json.dump(issuer, f)
        device = Online(root, cipher=cipher)
        device.session_guest = True
        try:
            yield device
        finally:
            device.close()
            # Do not keep a usable signing object in an out-of-scope device handle.
            del device.signer, device.vault


def pin(device):
    return _pin(_local_card(device))


def offer(device, current_pin):
    return propose(device, current_pin, session=True)


def verify(device):
    raw = device.api('/card/'+device.address)['card']
    active = _pin(check_card(raw,device.issuer,device.address))
    require(active == pin(device))
    return active


def status(owner, *, managed=None):
    result = owner.api('/session/state', {'managed':managed} if managed is not None else None)
    card = check_card(result['card'],owner.issuer,managed if managed is not None else owner.address)
    require(result['fingerprint'] == _pin(card) and result['owner'] == pin(owner))
    return result


def approve(owner, proposal, *, confirmed_pin, managed=None):
    """Owner-only action. Never derive confirmed_pin from the proposal itself."""
    origin = _audience(owner)
    require(origin and not owner.db.in_transaction)
    claims = _proposal(proposal, owner.issuer, origin, session=True)
    target = managed if managed is not None else owner.address
    require(claims['address'] == target and claims['new_pin'] == confirmed_pin)
    with owner.db as db:
        db.execute('BEGIN IMMEDIATE')
        require(not db.execute("SELECT 1 FROM sent WHERE state='queued'").fetchone())
        require(status(owner,managed=managed)['fingerprint'] == claims['old_pin'])
        # Online.api signs address, audience, action, exact offer, time and request ID.
        payload = {'offer':proposal}
        if managed is not None:
            payload['managed'] = managed
        result = owner.api('/session/start', payload)
        card = check_card(result['card'],owner.issuer,target)
        require(result['fingerprint'] == confirmed_pin == _pin(card) and result['owner'] == pin(owner)
                and result['active'] is True and int(time.time()) < result['expires'] <= int(time.time())+LIFETIME)
        result['approval'] = dict(manager=_local_card(owner), proof=sign(owner.signer, APPROVAL, claims))
        return result


def repin(peer, address, proposal, approval, *, owner_pin, confirmed_pin, manager_address=None):
    """Both pins are independently checked, never inferred from the supplied proofs."""
    origin = _audience(peer)
    require(origin and not peer.db.in_transaction and address != peer.address)
    claims = _proposal(proposal, peer.issuer, origin, session=True)
    manager = approval['manager']
    require(manager['address'] == (manager_address if manager_address is not None else address)
            and address == claims['address'] and _pin(manager) == owner_pin
            and claims['new_pin'] == confirmed_pin)
    if manager['address'] != address:
        raw = peer.api('/card/'+manager['address'])['card']
        require(_pin(check_card(raw,peer.issuer,manager['address'])) == owner_pin)
    signed = verified(parse(approval['proof'], APPROVAL), public(manager['signing']))
    require(json.dumps(signed, sort_keys=True) == json.dumps(claims, sort_keys=True))
    with peer.db as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT card FROM contacts WHERE address=?', (address,)).fetchone()
        require(row and _pin(check_card(row[0], peer.issuer, address)) == claims['old_pin'])
        require(not db.execute("SELECT 1 FROM sent WHERE recipient=? AND state='queued'", (address,)).fetchone())
        raw = peer.api('/card/'+address)['card']
        require(_pin(check_card(raw, peer.issuer, address)) == confirmed_pin)
        require(db.execute('UPDATE contacts SET card=? WHERE address=? AND card=?',
                           (raw,address,row[0])).rowcount == 1)


def end(device):
    require(not device.db.execute("SELECT 1 FROM sent WHERE state='queued'").fetchone())
    require(device.api('/session/end') == {'closed':True})


def control(directory, name, canonical, prior, path, data, now):
    """Only for a verified signed request in the directory's current transaction."""
    db = directory.db
    inviter = name
    require(db.in_transaction and directory.options.origin.startswith('https://'))
    # A personal lease has no management key, even if its pin is allowlisted.
    require(not prior or prior[1] is not None)
    # An inviter signs as itself, never as its guest. It can only rotate a
    # separately bound session, not claim an existing permanent address.
    if type(data) is dict and 'managed' in data:
        data = data.copy()
        target = data.pop('managed')
        require(not prior and target != name)
        prior = db.execute('''SELECT s.owner_fp,s.owner_jwk,s.expires FROM sessions s
            JOIN managed_sessions m USING(name) JOIN enrollment e ON e.name=m.manager
            WHERE m.name=? AND m.manager=? AND e.fp=s.owner_fp AND e.jwk=s.owner_jwk
            AND e.card IS NOT NULL''', (target,name)).fetchone()
        require(prior is not None)
        name = target
        if path == '/session/state' and not data:
            data = None
    else:
        require(not db.execute('SELECT 1 FROM managed_sessions WHERE name=? OR manager=?',(name,name)).fetchone())
    current, key, raw = db.execute('SELECT fp,jwk,card FROM enrollment WHERE name=? AND card IS NOT NULL',
                                   (name,)).fetchone()
    owner, manager, expires = prior or (current, key, 0)
    require(owner in directory.options.session_owners and manager == canonical)
    card = check_card(raw, directory.authority, name)
    require(_pin(card) == current and card['signing'] == json.loads(key))
    if path == '/session/revoke':
        require(prior and data == {'fingerprint':current})
        return directory._revoke(inviter,owner,dict(address=name,fingerprint=current),now)
    if path == '/session/state':
        require(data is None)
    else:
        if path != '/session/start' or type(data) is not dict or set(data) != {'offer'}:
            raise ValueError('invalid session request')
        # An invited address is not an independently owned management device.
        require(inviter == name or now < expires)
        proposal = data['offer']
        claims = _proposal(proposal, directory.authority, directory.options.origin, session=True)
        require(claims['address'] == name and claims['old_pin'] == current)
        raw = _rotate(directory, card, claims, proposal)
        current = claims['new_pin']
        db.execute('INSERT INTO session_leases VALUES(?,?,?,?,NULL)',
                   (current, inviter, owner, now))
        expires = now + LIFETIME
        db.execute('INSERT INTO sessions VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET expires=excluded.expires',
                   (name,owner,manager,expires))
    result = dict(card=raw, owner=owner, fingerprint=current, expires=expires, active=now<expires)
    if prior or path == '/session/start':
        result['state'] = session_state(expires, now)
    return result
