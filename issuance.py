"""Local address authority. Use a dedicated SQLite connection per worker."""
import json
import secrets
import time
from enum import Enum

from envelope import ISSUED_ADDRESS, parse, public, require, verified


class Level(Enum):
    PERSONAL = 'personal'      # Proof of possession, not legal identity.
    DOMAIN = 'domain'          # Requires independent domain control evidence.
    ENTERPRISE = 'enterprise'  # Reserved for an external attestation service.


class Challenges:
    """Single-use proofs. Caller holds the write transaction through activation."""
    def __init__(self, db):
        self.db = db
        db.execute('''CREATE TABLE IF NOT EXISTS owner_challenges (
            nonce TEXT PRIMARY KEY NOT NULL, address TEXT NOT NULL,
            purpose TEXT NOT NULL, created INTEGER NOT NULL)''')

    def create(self, address, purpose, now):
        nonce = secrets.token_hex(32)
        self.db.execute('DELETE FROM owner_challenges WHERE created<=?', (now - 60,))
        self.db.execute('INSERT INTO owner_challenges VALUES(?,?,?,?)',
                        (nonce, address, purpose, now))
        return nonce

    def consume(self, address, purpose, nonce, now):
        require(isinstance(nonce, str))
        used = self.db.execute('DELETE FROM owner_challenges WHERE nonce=? AND address=? '
                               'AND purpose=? AND created<=? AND created>?',
                               (nonce, address, purpose, now, now - 60))
        require(used.rowcount == 1)


class Directory:
    def __init__(self, db, clock=time.time):
        self.db = db
        self.clock = clock
        db.execute('''CREATE TABLE IF NOT EXISTS issued_addresses (
            address TEXT PRIMARY KEY NOT NULL, signing TEXT NOT NULL,
            issued INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER,
            CHECK (issued < expires))''')
        self.challenges = Challenges(db)

    def challenge(self, address, purpose):
        require(isinstance(address, str) and ISSUED_ADDRESS.fullmatch(address))
        require(purpose in ('issue', 'authenticate', 'revoke'))
        with self.db:
            nonce = self.challenges.create(address, purpose, int(self.clock()))
        return dict(address=address, purpose=purpose, nonce=nonce)

    def record(self, address):
        row = self.db.execute('SELECT signing,issued,expires,revoked FROM issued_addresses '
                              'WHERE address=?', (address,)).fetchone()
        require(row is not None)
        return dict(address=address, signing=json.loads(row[0]), issued=row[1],
                    expires=row[2], revoked=row[3])

    def _consume(self, address, purpose, proof, signing):
        require(isinstance(address, str) and ISSUED_ADDRESS.fullmatch(address))
        claims = verified(parse(proof, 'muninn-owner+jws'), public(signing))
        nonce = claims.get('nonce')
        require(isinstance(nonce, str) and claims == dict(address=address, purpose=purpose, nonce=nonce))
        # Hold the write lock through the state check and any resulting change.
        self.db.execute('BEGIN IMMEDIATE')
        now = int(self.clock())
        self.challenges.consume(address, purpose, nonce, now)
        return now

    def issue(self, address, signing, proof, *, expires):
        require(type(expires) is int and expires < 2**63)
        with self.db:
            now = self._consume(address, 'issue', proof, signing)
            require(now < expires)
            result = self.db.execute('INSERT INTO issued_addresses(address,signing,issued,expires) '
                                     'VALUES(?,?,?,?) ON CONFLICT(address) DO NOTHING',
                                     (address, json.dumps(signing), now, expires))
            require(result.rowcount == 1)

    def _owner(self, address, purpose, proof):
        # Issued signing keys are immutable. Recheck lifecycle under lock.
        now = self._consume(address, purpose, proof, self.record(address)['signing'])
        row = self.record(address)
        require(row['issued'] <= now < row['expires'] and row['revoked'] is None)
        return now

    def authenticate(self, address, proof):
        with self.db:
            self._owner(address, 'authenticate', proof)
        return Level.PERSONAL

    def revoke(self, address, proof):
        with self.db:
            now = self._owner(address, 'revoke', proof)
            self.db.execute('UPDATE issued_addresses SET revoked=? WHERE address=?', (now, address))
