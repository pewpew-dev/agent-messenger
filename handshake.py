"""One-use signing keys. Only the fixed greeting is visible before E2EE."""
import asyncio
import secrets
import time

from envelope import ISSUED_ADDRESS, MID, new_key, require, sign


class EnrollmentError(ValueError):
    """Public, fixed enrollment diagnostics only; never relay arbitrary failures."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Handshakes:
    def __init__(self, db, addresses=ISSUED_ADDRESS):
        self.addresses = addresses
        self.db = db
        self.pending = {}

    def expire(self):
        for token, (_, deadline, _) in list(self.pending.items()):
            if deadline <= time.monotonic():
                self.pending.pop(token, None)

    def begin(self, data):
        self.expire()
        require(type(data) is dict and set(data) == {'address', 'hello'})
        name = data['address']
        require(self.addresses.fullmatch(name) and data['hello'] == 'MUNINN HELLO')
        require(len(self.pending) < 256)
        row = self.db.execute('''SELECT s.expires,m.manager FROM enrollment e
            LEFT JOIN sessions s USING(name) LEFT JOIN managed_sessions m USING(name)
            WHERE e.name=? AND e.card IS NOT NULL''', (name,)).fetchone()
        if row:
            expires, inviter = row
            if expires is None or expires > time.time():
                raise EnrollmentError('address_in_use')
            if not expires or not inviter or inviter == name:
                raise EnrollmentError('session_expired')
            # The fixed greeting carries no link. Only /replace can authorize a reservation.
        token = secrets.token_hex(16)
        key = new_key()
        self.pending[token] = (name, time.monotonic()+120, key)
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            pass  # Synchronous callers sweep on their next operation.
        else:
            loop.call_later(120, self.pending.pop, token, None)
        return dict(ticket=token, temporary=key.export_public(as_dict=True))

    def transfer(self, name, token, fingerprint):
        self.expire()
        require(MID.fullmatch(token) and token in self.pending and self.pending[token][0] == name)
        # Never store this private key in SQLite, a log, the card or a session.
        _, _, key = self.pending.pop(token)
        try:
            return sign(key, 'muninn-transfer+jws', dict(address=name, ticket=token,
                                                        fingerprint=fingerprint))
        finally:
            del key
