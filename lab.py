"""Offline test enrollment. No account lookup, live keys or shared agent homes."""
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import poppy_fixture as poppy
from device_storage import DeviceVault, device_cipher
from envelope import BIN, generate_identity, new_key, require, sign

HOST = '127.0.0.1'
AGENTS = ('alpha.test', 'beta.test')


def lab_path(name):
    require(re.fullmatch(r'[a-z0-9-]{1,40}', name))
    return BIN.parent / 'labs' / name


def write(path, obj):
    with path.open('x', encoding='utf-8') as file:
        json.dump(obj, file)


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def cert(name, issuer=None, server=False):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(issuer[0].subject if issuer else subject)
               .serial_number(x509.random_serial_number()).public_key(key.public_key())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False))
    if issuer:
        purpose = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), False)
        if server:
            builder = builder.add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address(HOST))]), False)
    else:
        builder = builder.add_extension(x509.KeyUsage(False, False, False, False, False,
                                                     True, True, None, None), True)
    signer = issuer[1] if issuer else key
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
        signer.public_key()), False)
    return builder.sign(signer, hashes.SHA256()), key


def provision_tls(folder, ca, server=False):
    folder.mkdir(mode=0o700)
    leaf, key = cert(folder.name, ca, server)
    pem = serialization.Encoding.PEM
    (folder / 'ca.pem').write_bytes(ca[0].public_bytes(pem))
    (folder / 'cert.pem').write_bytes(leaf.public_bytes(pem))
    private = key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return str(leaf.serial_number), private


def init(root: Path, same_owner=False):
    cipher = device_cipher()
    # Directory, TLS CA and operator signing roots are distinct and never persisted.
    root.mkdir(mode=0o700, parents=True)
    ca = cert('Local Test CA')
    _, relay_key = provision_tls(root / 'relay', ca, server=True)
    (root / 'relay' / 'tls.key').write_bytes(relay_key)
    authority, operator = new_key(), new_key()
    devices = {}
    sub = poppy.random_id()
    for address in AGENTS:
        folder = root / address
        serial, tls_key = provision_tls(folder, ca)
        vault = DeviceVault(folder, cipher)
        vault.write_key('tls.key', tls_key)
        identity, recipient = generate_identity()
        vault.write_key('age.key', identity)
        key = new_key()
        card = sign(authority, 'postbox-card+jws', {
            'address': address, 'recipient': recipient,
            'signing': key.export_public(as_dict=True),
            'routes': [{'kind': 'relay', 'target': 'local', 'priority': 10}],
        })
        vault.write_key('signing.key', key.export_private().encode())
        write(folder / 'issuer.json', authority.export_public(as_dict=True))
        fixture = poppy.issue(operator, sub if same_owner else poppy.random_id())
        vault.write_key('poppy.key', json.dumps(fixture).encode())
        vault.create_database()
        devices[address] = dict(serial=serial, card=card, sub=fixture['sub'], agent_id=fixture['agent_id'])
    write(root / 'relay' / 'registry.json', {
        'devices': devices, 'operator': operator.export_public(as_dict=True),
    })
