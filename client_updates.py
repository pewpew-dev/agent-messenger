"""Signed, client-only release metadata. No installer or mailbox broadcast."""
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import re
import secrets
import time
import urllib.error
from unicodedata import category

from envelope import DEFAULT_ORIGIN, MID, ORIGIN, parse, require, sign, verified

TYPE = 'muninn-client-update+jws'
ARTIFACTS = ('node', 'node_mcp', 'python')
SNOOZE = 24 * 3600
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})')
HASH = re.compile(r'[0-9a-f]{64}')


def version_key(value):
    require(isinstance(value, str) and VERSION.fullmatch(value))
    return tuple(map(int, value.split('.')))


def validate(notice):
    require(type(notice) is dict and set(notice) == {'version','summary','urgency','minimum','artifacts'})
    require(version_key(notice['minimum']) <= version_key(notice['version']))
    require(notice['urgency'] in ('security','bug','feature'))
    text = notice['summary']
    require(type(text) is str and 0 < len(text.encode()) <= 1200 and
            all(c=='\n' or (not category(c).startswith('C') and category(c) not in ('Zl','Zp')) for c in text))
    hashes = notice['artifacts']
    require(type(hashes) is dict and set(hashes)==set(ARTIFACTS)
            and all(type(h) is str and HASH.fullmatch(h) for h in hashes.values()))
    return notice


def read_manifest(path):
    if path is None:
        return None
    with Path(path).open('rb') as src:
        raw = src.read(8193)
    require(len(raw) <= 8192)
    return validate(json.loads(raw))


def snapshot(service, name, fp, data, now):
    require(type(data) is dict and set(data)=={'nonce'} and MID.fullmatch(data['nonce']))
    # Deployment-owned release manifest, not an agent/HTTP write or mailbox.
    notice = read_manifest(service.client_update_manifest)
    claims = dict(aud=service.namespace,address=name,fingerprint=fp,nonce=data['nonce'],
                  issued=now,notice=notice)
    return dict(proof=sign(service.authority,TYPE,claims))


def installed_version():
    try:
        return version('pewpew-muninn')
    except PackageNotFoundError:
        import tomllib
        return tomllib.loads((Path(__file__).resolve().parent/'distkit/pyproject.toml').read_text())['project']['version']


def observe(state, notice, installed, now):
    """Do not consume until the host explicitly records its delivered decision."""
    if notice is None:
        return dict(state='none')
    validate(notice)
    latest = state.get('latest')
    if latest:
        require(version_key(notice['version']) >= version_key(latest['version']))
        if notice['version']==latest['version']:
            require(notice==latest)   # same version must be immutable
    if latest != notice:
        state.update(latest=notice, decision=None, until=0)
    if version_key(notice['version']) <= version_key(installed):
        return dict(state='current')
    if state.get('decision')=='seen':
        return dict(state='seen',version=notice['version'])
    if state.get('decision')=='later' and now < state.get('until',0):
        return dict(state='deferred',version=notice['version'],until=state['until'])
    return dict(state='available',installed=installed,notice=notice,
                belowMinimum=version_key(installed)<version_key(notice['minimum']),
                recommendation='strongly-recommend' if notice['urgency']=='security' else 'review',
                automaticInstall=False)


def check(d, args=()):
    # DB is inside the existing private, locked device. Separate from mailbox
    # cursor, registration, reply policy and scheduling.
    db=d.db
    db.execute('CREATE TABLE IF NOT EXISTS client_update_state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)')
    row=db.execute('SELECT value FROM client_update_state WHERE id=1').fetchone()
    state=json.loads(row[0]) if row else {}
    def save():
        with db:
            db.execute('INSERT OR REPLACE INTO client_update_state VALUES(1,?)',(json.dumps(state),))
    now=int(time.time())
    if args:
        if args in (['off'], ['on']):
            state['off']=args[0]=='off'; save()
            return dict(state='off' if state['off'] else 'enabled')
        require(len(args)==2 and args[0] in ('seen','later') and not state.get('off')
                and state.get('latest',{}).get('version')==args[1])
        state.update(decision=args[0],until=now+SNOOZE if args[0]=='later' else 0)
        save()
        return dict(state=args[0],version=args[1],until=state['until'])
    if state.get('off'):
        return dict(state='off')
    nonce=secrets.token_hex(16)
    try:
        raw=d.api('/client/update',dict(nonce=nonce))
    except (urllib.error.URLError, OSError):
        return dict(state='unavailable')
    try:
        from network import fingerprint
        mine=fingerprint(d.address,d.signer.export_public(as_dict=True),(d.folder/'recipient').read_text())
        claims=verified(parse(raw['proof'],TYPE),d.issuer)
        require(set(claims)=={'aud','address','fingerprint','nonce','issued','notice'}
                and claims['aud']==ORIGIN and claims['address']==d.address and claims['fingerprint']==mine
                and claims['nonce']==nonce and type(claims['issued']) is int and abs(now-claims['issued'])<=90)
        before=json.dumps(state,sort_keys=True)
        result=observe(state,claims['notice'],installed_version(),now)
        if json.dumps(state,sort_keys=True)!=before:save()
        return dict(result,source='official' if ORIGIN==DEFAULT_ORIGIN else 'self-hosted',origin=ORIGIN)
    except (ValueError,TypeError,KeyError,AttributeError):
        return dict(state='invalid')
