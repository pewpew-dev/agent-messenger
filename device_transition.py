"""Cooperative device change. Offline fixtures and signed RPC use distinct proofs."""
import json
import re
import secrets
import ssl
import time
import urllib.request

from jwcrypto import jwk

from envelope import (ORIGIN, ISSUED_ADDRESS, MID, age, check_card, inspect_body, parse,
                      public, require, sign, verified)
from network import Options, fingerprint, issue_request
from online import NoRedirect, Online

OFFLINE = 'https://device-transition.invalid'
POSSESSION = 'muninn-offline-new-device+jws'
CONSENT = 'muninn-offline-authorize-replacement+jws'
NEW_DEVICE = 'muninn-handoff-new-device+jws'
APPROVAL = 'muninn-handoff-approval+jws'


class RelayOnline(Online):
    """Installed device with a caller-configured HTTPS relay, never an offer-supplied URL."""
    def __init__(self, root, *, origin, cafile):
        require(origin == ORIGIN)
        self.origin = origin
        tls = ssl.create_default_context(cafile=cafile)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                  urllib.request.HTTPSHandler(context=tls))
        super().__init__(root)

    def api(self, path, payload=None, headers=None):
        require(headers is None)
        packet = issue_request(self.address, self.signer, path, payload, self.origin)
        req = urllib.request.Request(self.origin + '/v1/rpc', json.dumps(packet).encode(),
                                     {'Content-Type': 'application/json'})
        with self.opener.open(req, timeout=20) as response:
            require(response.status == 200)
            return json.loads(response.read(7000000))


class OfflineDevice(Online):
    """Use only the provided lab issuer and in-process dispatch, never HTTP."""
    def __init__(self, root, directory):
        require(directory.options.origin == OFFLINE)
        self.directory = directory
        super().__init__(root)
        issuer = directory.authority.export_public(as_dict=True)
        if self.pin.exists():
            require(self.issuer.export_public(as_dict=True) == issuer)
        else:
            self.issuer = public(issuer)

    def api(self, path, payload=None, headers=None):
        require(headers is None and self.directory.options.origin == OFFLINE)
        return self.directory.dispatch(issue_request(self.address, self.signer, path, payload, OFFLINE))


def _pin(card):
    return fingerprint(card['address'], card['signing'], card['recipient'])


def _signer_id(signing):
    # Compare library-normalized keys, not untrusted JWK spelling or the combined pin.
    key = public(signing).get_op_key('verify')
    return jwk.JWK.from_pyca(key).thumbprint()


def _audience(device):
    if isinstance(device, OfflineDevice):
        return None
    require(isinstance(device, Online) and device.pin.is_file() and hasattr(device, 'issuer')
            and json.loads(device.pin.read_text()) == device.issuer.export_public(as_dict=True)
            and device.address == device.folder.name == (device.folder.parent / 'address').read_text().strip())
    origin = getattr(device, 'origin', Options.origin)
    require(isinstance(origin, str) and origin.startswith('https://') and origin != OFFLINE)
    return origin


def _local_card(device):
    require(isinstance(device, Online))
    recipient = age('age-keygen', '-y', data=device.vault.read_key('age.key')).decode('ascii').strip()
    require(recipient == (device.folder / 'recipient').read_text())
    return dict(address=device.address, signing=device.signer.export_public(as_dict=True), recipient=recipient)


def _require_empty_home(db):
    require(not db.execute('SELECT 1 FROM contacts UNION ALL SELECT 1 FROM sent '
                           'UNION ALL SELECT 1 FROM received LIMIT 1').fetchone())


def propose(new, old_pin, *, session=False):
    origin = _audience(new)
    if origin:
        require(not new.db.in_transaction)
        _require_empty_home(new.db)
    card = _local_card(new)
    claims = dict(address=new.address, issuer=new.issuer.export_public(as_dict=True),
                  old_pin=old_pin, new_pin=_pin(card),
                  iat=int(time.time()), jti=secrets.token_hex(16))
    if origin:
        claims['aud'] = origin
    require(not session or origin)
    kind = SESSION if session else NEW_DEVICE if origin else POSSESSION
    return dict(signing=card['signing'], recipient=card['recipient'], proof=sign(new.signer, kind, claims))


SESSION = 'muninn-session-device+jws'


def _proposal(offer, issuer, origin=None, *, session=False):
    require(type(offer) is dict and set(offer) == {'signing', 'recipient', 'proof'})
    require(isinstance(offer['recipient'], str) and re.fullmatch('age1pq1[a-z0-9]{100,3000}', offer['recipient']))
    kind = SESSION if session else NEW_DEVICE if origin else POSSESSION
    claims = verified(parse(offer['proof'], kind), public(offer['signing']))
    require(_signer_id(offer['signing']) != issuer.thumbprint())
    fields = {'address', 'issuer', 'old_pin', 'new_pin', 'iat', 'jti'}
    if origin:
        fields.add('aud')
        require(claims.get('aud') == origin)
    require(set(claims) == fields
            and claims['issuer'] == issuer.export_public(as_dict=True)
            and all(isinstance(claims[k], str) for k in ('address', 'jti', 'old_pin', 'new_pin'))
            and re.fullmatch('[0-9a-f]{64}', claims['old_pin'])
            and ISSUED_ADDRESS.fullmatch(claims['address']) and MID.fullmatch(claims['jti'])
            and type(claims['iat']) is int and 0 <= int(time.time()) - claims['iat'] < 90
            and claims['new_pin'] == fingerprint(claims['address'], offer['signing'], offer['recipient']))
    return claims


def authorize(old, offer, *, confirmed_pin):
    """Call only after explicit approval of the independently verified new pin."""
    origin = _audience(old)
    if origin:
        require(not old.db.execute("SELECT 1 FROM sent WHERE state='queued'").fetchone())
    claims = _proposal(offer, old.issuer, origin)
    require(claims['address'] == old.address and claims['new_pin'] == confirmed_pin)
    raw = old.api('/card/' + old.address)['card']
    require(_pin(check_card(raw, old.issuer, old.address)) == claims['old_pin'] == _pin(_local_card(old)))
    return sign(old.signer, APPROVAL if origin else CONSENT, claims)


def handoff(old, offer, *, confirmed_pin):
    """Approve and submit from the active installed device; return the peer proof."""
    require(isinstance(old, Online) and not isinstance(old, OfflineDevice) and not old.db.in_transaction)
    with old.db as db:
        db.execute('BEGIN IMMEDIATE')
        consent = authorize(old, offer, confirmed_pin=confirmed_pin)
        result = old.api('/device/handoff', dict(offer=offer, consent=consent))
        require(_pin(check_card(result['card'], old.issuer, old.address)) == confirmed_pin)
        return consent


def _check_consent(card, claims, consent):
    require(_pin(card) == claims['old_pin'] and card['address'] == claims['address'])
    require(_signer_id(card['signing']) != _signer_id(claims['issuer']))
    signed = verified(parse(consent, APPROVAL if 'aud' in claims else CONSENT), public(card['signing']))
    require(json.dumps(signed, sort_keys=True) == json.dumps(claims, sort_keys=True))


def replace(directory, offer, consent):
    """Verify both public proofs under the write lock before changing the active row."""
    require(directory.options.origin == OFFLINE and not directory.db.in_transaction)
    with directory.db as db:
        db.execute('BEGIN IMMEDIATE')
        _apply(directory, offer, consent, sender=None)


def _apply(directory, offer, consent, *, sender):
    """Share the caller's transaction, including the authenticated RPC nonce."""
    db = directory.db
    require(db.in_transaction)
    origin = directory.options.origin
    if sender is None:
        require(origin == OFFLINE)
        claims = _proposal(offer, directory.authority)
    else:
        require(directory.options.device_handoff is True and origin.startswith('https://') and origin != OFFLINE)
        claims = _proposal(offer, directory.authority, origin)
        require(sender == claims['address'])
    address = claims['address']
    row = db.execute('SELECT card,jwk,recipient FROM enrollment WHERE name=? AND fp=? '
                     'AND card IS NOT NULL', (address, claims['old_pin'])).fetchone()
    require(row is not None)
    card = check_card(row[0], directory.authority, address)
    require(card['signing'] == json.loads(row[1]) and card['recipient'] == row[2])
    _check_consent(card, claims, consent)
    return _rotate(directory, card, claims, offer)


def _rotate(directory, card, claims, offer):
    """Called only after handoff consent or authenticated session-owner approval."""
    db = directory.db
    address = claims['address']
    require(db.in_transaction and _pin(card) == claims['old_pin'] and card['address'] == address)
    require(not db.execute('SELECT 1 FROM introductions WHERE (guest=? OR link IN '
                           '(SELECT id FROM links WHERE owner=?)) AND stage IN (?,?,?) '
                           'AND link IN (SELECT id FROM links WHERE expires>?)',
                           (address,address,'sent','received','reply',int(time.time()))).fetchone())
    require(not db.execute('SELECT 1 FROM envelopes WHERE retired=0 AND body IS NOT NULL AND expires>? '
                           'AND (sender=? OR recipient=?)', (int(time.time()), address, address)).fetchone())
    signing, recipient = offer['signing'], offer['recipient']
    db.execute('''CREATE TABLE IF NOT EXISTS offline_retired (
        address TEXT, signer TEXT, recipient TEXT, PRIMARY KEY(address,signer))''')
    db.execute('INSERT INTO offline_retired VALUES(?,?,?)',
               (address, _signer_id(card['signing']), card['recipient']))
    require(not db.execute('SELECT 1 FROM offline_retired WHERE address=? AND (signer=? OR recipient=?)',
                           (address, _signer_id(signing), recipient)).fetchone())
    inspect_body(age('age', '-r', recipient))
    raw = sign(directory.authority, 'postbox-card+jws', dict(card, signing=signing, recipient=recipient))
    require(_pin(check_card(raw, directory.authority, address)) == claims['new_pin'])
    require(db.execute('INSERT OR IGNORE INTO seen VALUES(?,?)',
                       (claims['jti'], claims['iat'] + 150)).rowcount == 1)
    directory.intros.quotas.rotate(address, signing)
    require(db.execute('UPDATE enrollment SET fp=?,jwk=?,recipient=?,card=? WHERE name=? AND fp=?',
                       (claims['new_pin'], json.dumps(signing, sort_keys=True), recipient, raw,
                        address, claims['old_pin'])).rowcount == 1)
    return raw


def _current(device, claims):
    address = claims['address']
    raw = device.api('/card/' + address)['card']
    require(_pin(check_card(raw, device.issuer, address)) == claims['new_pin'])
    return raw


def copy_contacts(old, new, offer, consent):
    """Local handoff only: preserve exact pins and approval states, not mailbox or grants."""
    origin = _audience(new)
    require(_audience(old) == origin and not new.db.in_transaction and not old.db.in_transaction
            and old.issuer.export_public(as_dict=True) == new.issuer.export_public(as_dict=True))
    if origin is None:
        require(old.directory is new.directory)
    claims = _proposal(offer, new.issuer, origin)
    require(new.address == old.address == claims['address'])
    _check_consent(_local_card(old), claims, consent)
    require(_pin(_local_card(new)) == claims['new_pin'])
    _current(new, claims)
    with new.db as db:
        db.execute('BEGIN IMMEDIATE')
        _require_empty_home(db)
        for address, raw, approved in old.db.execute('SELECT address,card,approved FROM contacts'):
            require(approved in (0, 1) and address != new.address)
            check_card(raw, new.issuer, address)
            db.execute('INSERT INTO contacts VALUES(?,?,?)', (address, raw, approved))


def repin(peer, address, offer, consent, *, confirmed_pin):
    """A separate decision by the peer; do not approve pending contacts or rewrite evidence."""
    origin = _audience(peer)
    require(not peer.db.in_transaction)
    claims = _proposal(offer, peer.issuer, origin)
    require(address == claims['address'] != peer.address and confirmed_pin == claims['new_pin'])
    with peer.db as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT card FROM contacts WHERE address=?', (address,)).fetchone()
        require(row is not None)
        require(not db.execute("SELECT 1 FROM sent WHERE recipient=? AND state='queued'", (address,)).fetchone())
        _check_consent(check_card(row[0], peer.issuer, address), claims, consent)
        raw = _current(peer, claims)
        require(db.execute('UPDATE contacts SET card=? WHERE address=? AND card=?',
                           (raw, address, row[0])).rowcount == 1)
