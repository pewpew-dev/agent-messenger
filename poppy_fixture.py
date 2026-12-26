"""Isolated signed-out Poppy 1.0 test client and narrow ES256 verifier, not OAuth."""
import re
import secrets
import time

from jwcrypto import jwk

from envelope import new_key, parse, public, require, sign, verified

CLIENT = 'https://operator.example/agent.json'
COMPANY = 'https://muninn.example'
CHECK = '/owner-check'
SESSION = 'poppy-session+jwt'
DELEGATION = 'poppy-delegation+jwt'


def random_id():
    return secrets.token_urlsafe(24)


def issue(operator, sub):
    now = int(time.time())
    key = new_key()
    delegation = sign(operator, DELEGATION, {
        'iss': CLIENT, 'cnf': {'jwk': key.export_public(as_dict=True)},
        'iat': now, 'exp': now + 3600, 'jti': random_id(),
    }, kid=operator.thumbprint())
    return {'key': key.export_private(as_dict=True), 'delegation': delegation, 'expires': now + 3600,
            'sub': sub, 'agent_id': random_id()}


def headers(fixture, origin):
    now = int(time.time())
    require(now < fixture['expires'])
    key = jwk.JWK(**fixture['key'])
    session = sign(key, SESSION, {
        'iss': CLIENT, 'aud': COMPANY, 'sub': fixture['sub'], 'agent_id': fixture['agent_id'],
        'sid': random_id(), 'htm': 'POST', 'htu': origin + CHECK,
        'iat': now, 'jti': random_id(),
    }, kid=key.thumbprint(), poppy_dlg=fixture['delegation'])
    return {'Poppy-Version': '1.0', 'Poppy-Session': session}


def verify(db, request_headers, origin, operator, expected, now):
    # No runtime metadata fetch. The lab pins one operator and pre-enrolled subjects.
    require(request_headers.get('Poppy-Version') == '1.0' and 'Authorization' not in request_headers)
    session = parse(request_headers.get('Poppy-Session'), SESSION, 'kid', 'poppy_dlg')
    delegation = parse(session.jose_header['poppy_dlg'], DELEGATION, 'kid')
    require(delegation.jose_header['kid'] == operator.thumbprint())
    dlg = verified(delegation, operator)
    require(set(dlg) == {'iss', 'cnf', 'iat', 'exp', 'jti'} and dlg['iss'] == CLIENT
            and type(dlg['iat']) is int and type(dlg['exp']) is int
            and dlg['iat'] <= now < dlg['exp'] <= dlg['iat'] + 86400
            and isinstance(dlg['cnf'], dict) and set(dlg['cnf']) == {'jwk'})
    key = public(dlg['cnf']['jwk'])
    claims = verified(session, key)
    require(session.jose_header['kid'] == key.thumbprint())
    require(set(claims) == {'iss', 'aud', 'sid', 'sub', 'agent_id', 'htm', 'htu', 'iat', 'jti'}
            and claims['iss'] == CLIENT and claims['aud'] == COMPANY
            and claims['htm'] == 'POST' and claims['htu'] == origin + CHECK
            and type(claims['iat']) is int and dlg['iat'] <= claims['iat'] <= now
            and now - claims['iat'] <= 60)
    for value in (claims['sid'], claims['jti'], dlg['jti']):
        require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,256}', value))
    require(claims['sub'] == expected['sub'] and claims['agent_id'] == expected['agent_id'])
    # One request per test Session. Reject repeated IDs, including on relay restart.
    with db:
        db.execute('CREATE TABLE IF NOT EXISTS checks (jti TEXT PRIMARY KEY, sid TEXT UNIQUE, until INTEGER)')
        db.execute('DELETE FROM checks WHERE until < ?', (now,))
        require(db.execute('INSERT OR IGNORE INTO checks VALUES(?,?,?)',
                           (claims['jti'], claims['sid'], now + 60)).rowcount == 1)
    return {'fixture_binding_verified': True}
