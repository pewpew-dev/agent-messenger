import sqlite3
import time
import unittest

from jwcrypto import jwk

import poppy_fixture as p
from envelope import new_key, parse, public, sign, verified


class Poppy(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.root = new_key()
        self.op = public(self.root.export_public(as_dict=True))
        self.origin = 'https://127.0.0.1:9443'
        self.fixture = p.issue(self.root, p.random_id())
        self.key = jwk.JWK(**self.fixture['key'])
        self.request = p.headers(self.fixture, self.origin)
        self.now = int(time.time())

    def check(self, request, **kwargs):
        return p.verify(self.db, request, self.origin, self.op, self.fixture, kwargs.get('now', self.now))

    def test_signed_out_session(self):
        with self.assertRaises(ValueError):
            p.headers(dict(self.fixture, expires=self.now), self.origin)
        self.assertEqual(self.check(self.request), {'fixture_binding_verified': True})
        with self.assertRaises(ValueError):
            self.check(self.request)
        for bad in [{}, {'Authorization': 'invalid'}, {'Poppy-Version': '0.3'}, {'Poppy-Session': 'bad'}]:
            with self.assertRaises(ValueError):
                self.check({**self.request, **bad} if bad else bad)

    def test_bound_claims_and_chain(self):
        token = parse(self.request['Poppy-Session'], p.SESSION, 'kid', 'poppy_dlg')
        claims = verified(token, self.key)
        meta = dict(kid=self.key.thumbprint(), poppy_dlg=self.fixture['delegation'])
        for changes in [dict(htm='GET'), dict(htu=self.origin + '/wake'), dict(aud='wrong'),
                        dict(iss='wrong'), dict(sub=p.random_id()), dict(agent_id=p.random_id()),
                        dict(iat=self.now + 100), dict(ath='not-signed-in')]:
            with self.subTest(fields=changes.keys()), self.assertRaises(ValueError):
                self.check({'Poppy-Version': '1.0', 'Poppy-Session': sign(
                    self.key, p.SESSION, {**claims, **changes}, **meta)})
        for bad in [sign(new_key(), p.SESSION, claims, **meta),
                    sign(self.root, p.SESSION, claims, kid=self.root.thumbprint()),
                    sign(self.key, p.SESSION, claims, **dict(meta, kid='wrong')),
                    sign(self.key, p.SESSION, claims, **dict(meta, poppy_dlg=p.issue(
                        new_key(), self.fixture['sub'])['delegation']))]:
            with self.assertRaises(ValueError):
                self.check({'Poppy-Version': '1.0', 'Poppy-Session': bad})
        for delta in [61, 3601]:
            with self.assertRaises(ValueError):
                self.check(self.request, now=self.now + delta)
