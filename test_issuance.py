import sqlite3
import tempfile
import unittest
from pathlib import Path

from envelope import ADDRESS, DOMAIN, new_key, sign
from issuance import Directory, Level


class IssuanceTests(unittest.TestCase):
    address = 'alpha-1' + DOMAIN

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'directory.db'
        self.now = 1000
        self.key = new_key()
        self.pub = self.key.export_public(as_dict=True)
        self.directory = self.open()

    def open(self):
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        return Directory(db, clock=lambda: self.now)

    def proof(self, purpose, key=None, **extra):
        claims = self.directory.challenge(self.address, purpose)
        return sign(key or self.key, 'muninn-owner+jws', {**claims, **extra})

    def issue(self):
        self.directory.issue(self.address, self.pub, self.proof('issue'), expires=2000)

    def test_namespace(self):
        self.assertTrue(ADDRESS.fullmatch(self.address))
        for name in ('alpha.test', 'Alpha' + DOMAIN, 'a-' + DOMAIN,
                     'a.b' + DOMAIN, self.address + '.invalid', 'a' * 33 + DOMAIN):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.directory.challenge(name, 'issue')

    def test_record_and_duplicate_across_connections(self):
        other = self.open()
        pending = self.proof('issue', new_key())
        self.issue()
        with self.assertRaises(ValueError):
            other.issue(self.address, self.pub, pending, expires=3000)
        with self.assertRaises(ValueError):
            other.issue(self.address, self.pub, self.proof('issue'), expires=3000)
        row = other.record(self.address)
        self.assertEqual((row['address'], row['signing'], row['issued'], row['expires'], row['revoked']),
                         (self.address, self.pub, 1000, 2000, None))

    def test_wrong_signatures(self):
        with self.assertRaises(ValueError):
            self.directory.issue(self.address, self.pub, self.proof('issue', new_key()), expires=2000)
        self.issue()
        with self.assertRaises(ValueError):
            self.directory.authenticate(self.address, self.proof('authenticate', new_key()))

    def test_personal_only_and_single_use(self):
        self.issue()
        token = self.proof('authenticate')
        self.assertEqual(self.directory.authenticate(self.address, token), Level.PERSONAL)
        with self.assertRaises(ValueError):
            self.open().authenticate(self.address, token)
        for level in (Level.DOMAIN, Level.ENTERPRISE):
            with self.assertRaises(ValueError):
                self.directory.authenticate(self.address, self.proof('authenticate', level=level.value))

    def test_wrong_purpose_and_stale_proof(self):
        self.issue()
        with self.assertRaises(ValueError):
            self.directory.authenticate(self.address, self.proof('issue'))
        token = self.proof('authenticate')
        self.now += 61
        with self.assertRaises(ValueError):
            self.directory.authenticate(self.address, token)

    def test_expiry(self):
        with self.assertRaises(ValueError):
            self.directory.issue(self.address, self.pub, self.proof('issue'), expires=self.now)
        self.issue()
        self.now = 1999
        token = self.proof('authenticate')
        self.now = 2000
        with self.assertRaises(ValueError):
            self.directory.authenticate(self.address, token)
        with self.assertRaises(ValueError):
            self.directory.issue(self.address, self.pub, self.proof('issue'), expires=3000)

    def test_revocation(self):
        self.issue()
        token = self.proof('authenticate')
        with self.assertRaises(ValueError):
            self.directory.revoke(self.address, self.proof('revoke', new_key()))
        self.directory.revoke(self.address, self.proof('revoke'))
        self.assertEqual(self.open().record(self.address)['revoked'], self.now)
        with self.assertRaises(ValueError):
            self.directory.authenticate(self.address, token)
        with self.assertRaises(ValueError):
            self.issue()
