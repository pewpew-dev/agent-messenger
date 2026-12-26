"""Client-only snapshots for the disposable, single-writer OfflineDevice lab."""
import base64
from contextlib import closing
import json
import os
import secrets
import shutil
import stat

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from jwcrypto import jwk

from device_storage import DeviceVault, device_cipher
from device_transition import OFFLINE, OfflineDevice, _pin, _signer_id
from envelope import ISSUED_ADDRESS, age, check_card, public, require
from network import issue_request
from online import unique_fields

CONTEXT = b'Muninn-offline-device-backup-v1'
MAX_CIPHERTEXT = 8 * 1024 * 1024  # Base64 characters, including nonce and tag.


def _cipher(passphrase, salt):
    require(type(passphrase) is str and 12 <= len(passphrase) <= 128 and passphrase.strip())
    kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536)
    return AESGCM(kdf.derive(passphrase.encode('utf-8')))


def _encode(data):
    return base64.b64encode(data).decode('ascii')


def _recipient(identity):
    return age('age-keygen', '-y', data=identity).decode('ascii').strip()


def _current_card(directory, address, signer, target):
    require(directory.options.origin == OFFLINE and not directory.db.in_transaction)
    packet = issue_request(address, signer, '/card/' + target, None, OFFLINE)
    try:
        return directory.dispatch(packet)['card']
    except KeyError:
        raise ValueError('missing active card') from None


def _check_contacts(directory, address, signer, issuer, contacts):
    require(type(contacts) is list)
    seen = {address}
    for row in contacts:
        require(type(row) is list and len(row) == 3)
        peer, raw, approved = row
        require(type(peer) is str and ISSUED_ADDRESS.fullmatch(peer) and peer not in seen
                and type(approved) is int and approved in (0, 1))
        check_card(raw, issuer, peer)
        require(raw == _current_card(directory, address, signer, peer))
        seen.add(peer)


def pin_replacement_issuer(new, *, expected_issuer):
    """Pin the independently verified public issuer before proposing a replacement."""
    require(isinstance(new, OfflineDevice) and new.directory.options.origin == OFFLINE
            and new.directory.authority.export_public(as_dict=True) == expected_issuer
            and new.issuer.export_public(as_dict=True) == expected_issuer)
    issuer = public(expected_issuer)
    with new.pin.open('x') as stream:
        stream.write(issuer.export_public())


def backup(device, *, passphrase):
    """Return only a JSON-safe encrypted record. Never persist the passphrase."""
    require(isinstance(device, OfflineDevice) and not device.db.in_transaction)
    issuer = device.issuer.export_public(as_dict=True)
    require(device.pin.is_file() and json.loads(device.pin.read_text()) == issuer
            and device.address == device.folder.name == (device.folder.parent / 'address').read_text()
            and _signer_id(device.signer.export_public(as_dict=True)) != _signer_id(issuer))
    signing = json.loads(device.vault.read_key('signing.key'), object_pairs_hook=unique_fields)
    identity = device.vault.read_key('age.key')
    require(signing == device.signer.export_private(as_dict=True))
    raw = _current_card(device.directory, device.address, device.signer, device.address)
    card = check_card(raw, device.issuer, device.address)
    require(card['signing'] == device.signer.export_public(as_dict=True)
            and card['recipient'] == _recipient(identity) == (device.folder / 'recipient').read_text())
    contacts = [list(row) for row in device.db.execute('SELECT address,card,approved FROM contacts')]
    _check_contacts(device.directory, device.address, device.signer, device.issuer, contacts)
    snapshot = dict(issuer=issuer, address=device.address, card=raw, signing=signing,
                    age=identity.decode('ascii'), contacts=contacts)
    salt, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    body = _cipher(passphrase, salt).encrypt(nonce, json.dumps(snapshot).encode(), CONTEXT)
    ciphertext = _encode(nonce + body)
    require(len(ciphertext) <= MAX_CIPHERTEXT)
    return dict(ciphertext=ciphertext, salt=_encode(salt))


def _open(record, passphrase):
    require(type(record) is dict and set(record) == {'salt', 'ciphertext'}
            and all(type(value) is str for value in record.values())
            and len(record['salt']) == 44 and len(record['ciphertext']) <= MAX_CIPHERTEXT)
    salt = base64.b64decode(record['salt'], validate=True)
    data = base64.b64decode(record['ciphertext'], validate=True)
    require(len(salt) == 32 and len(data) > 28
            and _encode(salt) == record['salt'] and _encode(data) == record['ciphertext'])
    try:
        plain = _cipher(passphrase, salt).decrypt(data[:12], data[12:], CONTEXT)
    except InvalidTag:
        raise ValueError('backup authentication failed') from None
    snapshot = json.loads(plain, object_pairs_hook=unique_fields)
    require(type(snapshot) is dict and set(snapshot) == {
        'issuer', 'address', 'card', 'signing', 'age', 'contacts'})
    return snapshot


def restore(root, directory, record, *, passphrase, expected_issuer, expected_address, expected_pin):
    """Recover into an empty private directory using independently known public values."""
    mode = root.lstat()
    require(stat.S_ISDIR(mode.st_mode) and mode.st_uid == os.getuid()
            and not mode.st_mode & 0o077 and not any(root.iterdir()))
    require(directory.options.origin == OFFLINE and not directory.db.in_transaction
            and directory.authority.export_public(as_dict=True) == expected_issuer
            and type(expected_address) is str and ISSUED_ADDRESS.fullmatch(expected_address))
    issuer = public(expected_issuer)
    cipher = device_cipher()
    snapshot = _open(record, passphrase)
    address = snapshot['address']
    require(address == expected_address and snapshot['issuer'] == expected_issuer)
    card = check_card(snapshot['card'], issuer, address)
    require(_pin(card) == expected_pin and _signer_id(card['signing']) != _signer_id(expected_issuer))
    signing = snapshot['signing']
    require(type(signing) is dict and set(signing) == {'kty', 'crv', 'x', 'y', 'd'}
            and type(signing['d']) is str and type(snapshot['age']) is str)
    signer = jwk.JWK(**signing)
    identity = snapshot['age'].encode('ascii')
    require(signer.export_public(as_dict=True) == card['signing'] and _recipient(identity) == card['recipient'])
    require(_current_card(directory, address, signer, address) == snapshot['card'])
    _check_contacts(directory, address, signer, issuer, snapshot['contacts'])

    folder = root / address
    folder.mkdir(mode=0o700)
    created_address = False
    try:
        (folder / 'cert.pem').write_text(signer.export_public())
        vault = DeviceVault(folder, cipher)
        vault.write_key('signing.key', signer.export_private().encode())
        vault.write_key('age.key', identity)
        (folder / 'recipient').write_text(card['recipient'])
        (folder / 'issuer.json').write_text(issuer.export_public())
        vault.create_database()
        with closing(vault.open_database()) as db, db:
            db.executemany('INSERT INTO contacts VALUES(?,?,?)', snapshot['contacts'])
        with (root / 'address').open('x') as stream:
            created_address = True
            stream.write(address)
        return OfflineDevice(root, directory)
    except BaseException:
        if created_address:
            (root / 'address').unlink(missing_ok=True)
        shutil.rmtree(folder)
        raise
