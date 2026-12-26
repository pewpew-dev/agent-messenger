"""Standard compact JWS objects inside native age files. No plaintext mode."""
import json
import os
import re
import subprocess
from pathlib import Path

from jwcrypto import jwk, jws
from jwcrypto.common import JWException

from device_storage import memory_fd

BIN = Path(__file__).resolve().parent / '.local' / 'age'
MAX_BODY = 65536
MAX_TEXT = 8192
DEFAULT_ORIGIN = 'https://muninn.pew-pew.xyz'
LABEL = r'[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?'


def origin_host(origin):
    # Reject rather than normalize: the exact string is the signature audience.
    match = re.fullmatch(r'https://([a-z0-9.-]{1,220})(?::([1-9][0-9]{0,4}))?', origin)
    if match:
        host, port = match.groups()
        labels = host.split('.')
        if (len(labels) >= 2 and re.match('[a-z]', labels[-1])
                and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', s) for s in labels)
                and (port is None or (port != '443' and int(port) <= 65535))):
            return host
    raise ValueError('invalid MUNINN_ORIGIN')


ORIGIN = os.environ.get('MUNINN_ORIGIN', DEFAULT_ORIGIN)
DOMAIN = '.' + origin_host(ORIGIN)
ISSUED_ADDRESS = re.compile(LABEL + re.escape(DOMAIN))
# Keep the offline lab namespace separate from issuable addresses.
ADDRESS = re.compile(r'(?:[a-z][a-z0-9-]{0,31}\.test|' + ISSUED_ADDRESS.pattern + r')')
MID = re.compile(r'[0-9a-f]{32}')


def require(condition):
    if not condition:
        raise ValueError('invalid data')


def new_key():
    return jwk.JWK.generate(kty='EC', crv='P-256')


def public(data):
    require(isinstance(data, dict) and set(data) == {'kty', 'crv', 'x', 'y'}
            and data['kty'] == 'EC' and data['crv'] == 'P-256')
    return jwk.JWK(**data)


def sign(key, typ, claims, **headers):
    token = jws.JWS(json.dumps(claims, ensure_ascii=False).encode())
    token.add_signature(key, alg='ES256', protected={'alg': 'ES256', 'typ': typ, **headers})
    return token.serialize(compact=True)


def parse(raw, typ, *headers):
    # Only a compact single signature; never resolve keys from token headers.
    require(isinstance(raw, str) and re.fullmatch(r'[\w-]+\.[\w-]+\.[\w-]+', raw, re.ASCII))
    token = jws.JWS()
    try:
        token.deserialize(raw)
        header = token.jose_header
        require(set(header) == {'alg', 'typ', *headers} and header['alg'] == 'ES256'
                and header['typ'] == typ)
    except (JWException, TypeError, KeyError, AttributeError) as exc:
        raise ValueError('invalid JWS') from exc
    return token


def verified(token, key):
    try:
        token.verify(key, alg='ES256')
        data = json.loads(token.payload)
    except (JWException, TypeError, KeyError) as exc:
        raise ValueError('invalid signature') from exc
    require(isinstance(data, dict))
    return data


def age(command, *args, data=b'', pass_fds=()):
    try:
        return subprocess.run([BIN / command, *args], input=data, capture_output=True,
                              check=True, timeout=10, start_new_session=True,
                              env={}, pass_fds=pass_fds).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError('age failed') from exc


def generate_identity():
    identity = age('age-keygen')
    recipient = age('age-keygen', '-y', data=identity).decode('ascii').strip()
    require(recipient.startswith('age1pq1'))
    return identity, recipient


def inspect_body(body):
    require(0 < len(body) <= MAX_BODY)
    info = json.loads(age('age-inspect', '--json', data=body))
    require(info['version'] == 'age-encryption.org/v1' and not info['armor']
            and info['postquantum'] == 'yes' and info['stanza_types'] == ['mlkem768x25519'])


def ordered_routes(card):
    """Validate signed routes; preserve issuer order for equal priorities."""
    routes = card.get('routes', [dict(kind='relay', target='local', priority=0)])
    require(isinstance(routes, list) and 1 <= len(routes) <= 16)
    seen = set()
    for route in routes:
        require(isinstance(route, dict) and set(route) == {'kind', 'target', 'priority'})
        kind, target, priority = route['kind'], route['target'], route['priority']
        require(kind in ('relay', 'email', 'github') and isinstance(target, str)
                and re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}', target)
                and type(priority) is int and 0 <= priority <= 65535
                and (kind, target) not in seen)
        seen.add((kind, target))
    return sorted(routes, key=lambda route: route['priority'])


def check_card(raw, authority, address):
    card = verified(parse(raw, 'postbox-card+jws'), authority)
    ordered_routes(card)
    require(card.get('aud', DEFAULT_ORIGIN) == ORIGIN or (
        'aud' not in card and re.fullmatch(r'[a-z][a-z0-9-]{0,31}\.test', address)))
    require(set(card) - {'routes', 'aud'} == {'address', 'recipient', 'signing'} and card['address'] == address
            and ADDRESS.fullmatch(address) and re.fullmatch(r'age1pq1[a-z0-9]+', card['recipient']))
    public(card['signing'])
    return card


def check_message(data, sender, recipient, mid):
    require(set(data)-{'attachment'} == {'sender', 'recipient', 'mid', 'reply_to', 'text'})
    if 'attachment' in data:
        from attachments import check_manifest
        check_manifest(data['attachment'])
    require((data['sender'], data['recipient'], data['mid']) == (sender, recipient, mid)
            and ADDRESS.fullmatch(sender) and ADDRESS.fullmatch(recipient) and MID.fullmatch(mid))
    parent = data['reply_to']
    require(parent is None or (isinstance(parent, str) and MID.fullmatch(parent)))
    text = data['text']
    require(isinstance(text, str) and 0 < len(text.encode()) <= MAX_TEXT)


def seal(key, card, message):
    check_message(message, message['sender'], card['address'], message['mid'])
    require(re.fullmatch(r'age1pq1[a-z0-9]+', card['recipient']))
    signed = sign(key, 'postbox-message+jws', message)
    body = age('age', '-r', card['recipient'], data=signed.encode('ascii'))
    inspect_body(body)
    return body


def unseal(identity, card, body, sender, recipient, mid):
    inspect_body(body)
    require(card['address'] == sender)
    with memory_fd(identity) as fd:
        signed = age('age', '-d', '-i', f'/proc/self/fd/{fd}', data=body, pass_fds=(fd,)).decode('ascii')
    message = verified(parse(signed, 'postbox-message+jws'), public(card['signing']))
    check_message(message, sender, recipient, mid)
    return message
