"""Temporary opaque envelope storage. Call only with authenticated principals."""
import hashlib


class ContactDenied(ValueError):
    """Safe policy outcome, raised only after sender authentication."""
    def __init__(self, status, code, **details):
        super().__init__(code)
        self.status = status
        self.result = dict(error=code, **details)


class Spool:
    TTL = 86400

    def __init__(self, db):
        self.db = db

        db.execute('PRAGMA secure_delete=ON')
        db.execute('''CREATE TABLE IF NOT EXISTS envelopes (
            sender TEXT NOT NULL, recipient TEXT NOT NULL, mid TEXT NOT NULL,
            body BLOB, digest BLOB NOT NULL, expires INTEGER NOT NULL,
            PRIMARY KEY (sender,mid))''')
        db.execute('CREATE INDEX IF NOT EXISTS recipient_idx ON envelopes(recipient,expires)')
        db.execute('''CREATE TABLE IF NOT EXISTS chunks (
            sender TEXT, mid TEXT, recipient TEXT, part INTEGER, total INTEGER,
            body BLOB NOT NULL, expires INTEGER, PRIMARY KEY(sender,mid,part))''')
        db.execute('CREATE INDEX IF NOT EXISTS chunk_expiry ON chunks(expires)')

        db.execute('''CREATE TABLE IF NOT EXISTS tasks (
            sender TEXT NOT NULL, mid TEXT NOT NULL, recipient TEXT NOT NULL,
            accepted_at INTEGER NOT NULL, started_at INTEGER, alerted_at INTEGER,
            alert_acked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(sender,mid))''')
        db.execute('CREATE INDEX IF NOT EXISTS pending_start ON tasks(accepted_at) '
                   'WHERE started_at IS NULL AND alerted_at IS NULL')

        db.execute('CREATE TABLE IF NOT EXISTS wake_tags (recipient TEXT PRIMARY KEY, tag TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS policies (recipient TEXT PRIMARY KEY, mode TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS connection_settings '
                   '(recipient TEXT PRIMARY KEY, enabled INTEGER, quota INTEGER)')
        db.execute('''CREATE TABLE IF NOT EXISTS contact_state (
            recipient TEXT NOT NULL, sender TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0,
            requests INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(recipient,sender))''')
        if 'pending' not in {row[1] for row in db.execute('PRAGMA table_info(envelopes)')}:
            db.execute('ALTER TABLE envelopes ADD COLUMN pending INTEGER NOT NULL DEFAULT 0')
        for table in ('envelopes','tasks'):
            if 'retired' not in {row[1] for row in db.execute(f'PRAGMA table_info({table})')}:
                db.execute(f'ALTER TABLE {table} ADD COLUMN retired INTEGER NOT NULL DEFAULT 0')
        db.execute('DROP TRIGGER IF EXISTS wake_arrival')
        db.execute('''CREATE TRIGGER IF NOT EXISTS wake_admitted AFTER INSERT ON envelopes
                      WHEN NEW.pending=0 BEGIN
                        INSERT INTO wake_tags VALUES(NEW.recipient, lower(hex(randomblob(16))))
                        ON CONFLICT(recipient) DO UPDATE SET tag=excluded.tag;
                      END''')

    def retire_session(self, name):
        # Keep old ciphertext until its original TTL. No delivery, ACK or task
        # rights cross a fresh approval, even if a caller knows the old MID.
        for table in ('envelopes','tasks'):
            self.db.execute(f'UPDATE {table} SET retired=1 WHERE sender=? OR recipient=?', (name,name))
        self.db.execute('UPDATE contact_state SET approved=0 WHERE recipient=? OR sender=?',(name,name))
        self.db.execute('DELETE FROM chunks WHERE sender=? OR recipient=?', (name,name))

    def wake_tag(self, recipient):
        # Seed once for empty inboxes and databases predating the arrival trigger.
        with self.db as db:
            row = db.execute('SELECT tag FROM wake_tags WHERE recipient=?', (recipient,)).fetchone()
            if row is None:
                db.execute('INSERT OR IGNORE INTO wake_tags VALUES(?, lower(hex(randomblob(16))))',
                           (recipient,))
                row = db.execute('SELECT tag FROM wake_tags WHERE recipient=?', (recipient,)).fetchone()
            return f'"{row[0]}"'

    START_TIMEOUT = 60

    def check_starts(self, *, now):
        with self.db as db:
            db.execute('UPDATE tasks SET alerted_at=? WHERE retired=0 AND started_at IS NULL '
                       'AND alerted_at IS NULL AND accepted_at<=?', (now, now - self.START_TIMEOUT))

    def task_status(self, sender, mid):
        row = self.db.execute('SELECT accepted_at,started_at,alerted_at FROM tasks '
                              'WHERE retired=0 AND sender=? AND mid=?', (sender, mid)).fetchone()
        if row is None:
            return None
        accepted, started, alerted = row
        state = 'running' if started is not None else ('start_timeout' if alerted is not None else 'accepted')
        return dict(state=state, accepted_at=accepted, started_at=started, alerted_at=alerted)

    def task_event(self, recipient, sender, mid, event, *, now):
        key = sender, mid, recipient
        with self.db as db:
            if event == 'accept':
                db.execute('INSERT OR IGNORE INTO tasks(sender,mid,recipient,accepted_at) '
                           'SELECT sender,mid,recipient,? FROM envelopes WHERE sender=? AND mid=? '
                           'AND retired=0 AND recipient=? AND body IS NULL AND expires>?', (now, *key, now))
            elif event == 'start':
                # A late start must not erase a missed deadline between watchdog ticks.
                db.execute('UPDATE tasks SET started_at=?, alerted_at=CASE WHEN accepted_at<=? '
                           'THEN coalesce(alerted_at,?) ELSE alerted_at END WHERE sender=? '
                           'AND mid=? AND recipient=? AND retired=0 AND started_at IS NULL',
                           (now, now - self.START_TIMEOUT, now, *key))
            else:
                raise ValueError('invalid task event')
            if not db.execute('SELECT 1 FROM tasks WHERE retired=0 AND sender=? AND mid=? AND recipient=?', key).fetchone():
                raise ValueError('task unavailable')
            return self.task_status(sender, mid)

    def alerts(self, sender):
        return [dict(mid=mid, reason='start_timeout', alerted_at=at) for mid, at in
                self.db.execute('SELECT mid,alerted_at FROM tasks WHERE sender=? AND alerted_at IS NOT NULL '
                                'AND retired=0 AND alert_acked=0 ORDER BY alerted_at,mid LIMIT 50', (sender,))]

    def ack_alert(self, sender, mid):
        with self.db as db:
            return bool(db.execute('UPDATE tasks SET alert_acked=1 WHERE sender=? AND mid=? '
                                   'AND retired=0 AND alerted_at IS NOT NULL', (sender, mid)).rowcount)

    MODES = ('open', 'requests', 'contacts')

    def settings(self, recipient):
        row = self.db.execute('SELECT enabled,quota FROM connection_settings WHERE recipient=?',
                              (recipient,)).fetchone()
        enabled, quota = row or (1, 3)
        return dict(mode=self.policy(recipient), enabled=bool(enabled), limit=quota)

    def admit(self, recipient, sender):
        settings = self.settings(recipient)
        if not settings['enabled'] or not self.settings(sender)['enabled']:
            raise ContactDenied(423, 'connection_paused')
        if self.approved(recipient, sender) or settings['mode'] == 'open':
            return False
        if settings['mode'] == 'contacts':
            raise ContactDenied(403, 'contacts_only')
        changed = self.db.execute('UPDATE contact_state SET requests=requests+1 '
                                  'WHERE recipient=? AND sender=? AND requests<?',
                                  (recipient, sender, settings['limit']))
        if not changed.rowcount:
            raise ContactDenied(409, 'first_contact_limit', limit=settings['limit'])
        return True

    def policy(self, recipient):
        row = self.db.execute('SELECT mode FROM policies WHERE recipient=?', (recipient,)).fetchone()
        return row[0] if row else 'open'

    def set_policy(self, recipient, mode):
        if mode not in self.MODES:
            raise ValueError('invalid first contact policy')
        with self.db as db:
            db.execute('INSERT INTO policies VALUES(?,?) ON CONFLICT(recipient) '
                       'DO UPDATE SET mode=excluded.mode', (recipient, mode))

    def approved(self, recipient, sender):
        return self.db.execute('SELECT 1 FROM contact_state WHERE recipient=? AND sender=? '
                               'AND approved=1', (recipient, sender)).fetchone() is not None

    def approve(self, recipient, sender):
        if self.db.in_transaction:
            return self._approve(recipient, sender)
        with self.db as db:
            db.execute('BEGIN IMMEDIATE')
            self._approve(recipient, sender)

    def _approve(self, recipient, sender):
        self.db.execute('INSERT INTO contact_state(recipient,sender,approved) VALUES(?,?,1) '
                        'ON CONFLICT(recipient,sender) DO UPDATE SET approved=1', (recipient, sender))

    def _attachment_allowed(self, sender, recipient):
        if not self.approved(recipient, sender):
            raise ContactDenied(403, 'contacts_only')
        if not all(self.settings(a)['enabled'] for a in (sender,recipient)):
            raise ContactDenied(423, 'connection_paused')

    def have(self, sender, recipient, mid, *, now):
        self._attachment_allowed(sender, recipient)
        return [i for i, in self.db.execute('SELECT part FROM chunks WHERE sender=? AND mid=? '
                'AND recipient=? AND expires>? ORDER BY part', (sender,mid,recipient,now))]

    def stage(self, sender, recipient, mid, part, total, body, *, now):
        if not (type(part) is type(total) is int and 0 <= part < total <= 69
                and isinstance(body, bytes) and 0 < len(body) <= 65536):
            raise ValueError('invalid chunk')
        with self.db as db:
            db.execute('BEGIN IMMEDIATE')
            self._attachment_allowed(sender, recipient)
            if db.execute('SELECT 1 FROM envelopes WHERE sender=? AND mid=?',(sender,mid)).fetchone():
                raise ValueError('already finalized')
            row = db.execute('SELECT recipient,total,expires FROM chunks WHERE sender=? AND mid=? LIMIT 1',
                             (sender,mid)).fetchone()
            if row and (tuple(row[:2]) != (recipient,total) or row[2] <= now):
                raise ValueError('upload conflict')
            old = db.execute('SELECT body FROM chunks WHERE sender=? AND mid=? AND part=?',
                             (sender,mid,part)).fetchone()
            if old:
                if old[0] != body:
                    raise ValueError('chunk conflict')
                return
            if db.execute('SELECT count(*) FROM chunks WHERE sender=?',(sender,)).fetchone()[0] >= 1024:
                raise ContactDenied(409, 'chunk_quota')
            db.execute('INSERT INTO chunks VALUES(?,?,?,?,?,?,?)',
                       (sender,mid,recipient,part,total,body,row[2] if row else now+self.TTL))

    def chunk(self, recipient, sender, mid, part, *, now):
        row = self.db.execute('''SELECT c.body FROM chunks c JOIN envelopes e USING(sender,mid,recipient)
            WHERE sender=? AND mid=? AND recipient=? AND c.part=? AND e.retired=0 AND e.body IS NOT NULL
            AND e.expires>? AND c.expires>?''',(sender,mid,recipient,part,now,now)).fetchone()
        if not row:
            raise ValueError('chunk unavailable')
        return row[0]

    def put(self, sender, recipient, mid, body, *, now, parts=0):
        if not isinstance(body, bytes) or not 0 < len(body) <= 2097152:
            raise ValueError('invalid envelope')
        if type(parts) is not int or not 0 <= parts <= 69:
            raise ValueError('invalid part count')
        digest = hashlib.sha256(body + (bytes([parts]) if parts else b'')).digest()
        with self.db as db:
            pair = recipient, sender
            db.execute('INSERT OR IGNORE INTO contact_state(recipient,sender) VALUES(?,?)', pair)
            row = db.execute('SELECT recipient,digest FROM envelopes WHERE sender=? AND mid=?',
                             (sender, mid)).fetchone()
            if row is not None:
                if tuple(row) != (recipient, digest):
                    raise ValueError('message id conflict')
                return False
            if parts:
                self._attachment_allowed(sender,recipient)
                count = db.execute('SELECT count(*) FROM chunks WHERE sender=? AND mid=? AND recipient=? '
                                   'AND total=? AND expires>?',(sender,mid,recipient,parts,now)).fetchone()[0]
                if count != parts:
                    raise ValueError('incomplete attachment')
                db.execute('UPDATE chunks SET expires=? WHERE sender=? AND mid=?',(now+self.TTL,sender,mid))
            elif db.execute('SELECT 1 FROM chunks WHERE sender=? AND mid=?',(sender,mid)).fetchone():
                raise ValueError('missing part count')
            pending = self.admit(*pair)
            db.execute('INSERT INTO envelopes(sender,recipient,mid,body,digest,expires,pending) '
                       'VALUES(?,?,?,?,?,?,?)',
                       (sender, recipient, mid, body, digest, now + self.TTL, int(pending)))
            return True

    def purge(self, *, now):
        with self.db as db:
            db.execute('DELETE FROM chunks WHERE expires<=?', (now,))
            return db.execute('DELETE FROM envelopes WHERE expires<=?', (now,)).rowcount

    def inbox(self, recipient, *, now, include_pending=False):
        columns = 'sender,mid,body,pending' if include_pending else 'sender,mid,body'
        return self.db.execute(f'SELECT {columns} FROM envelopes WHERE recipient=? '
                               'AND retired=0 AND body IS NOT NULL AND expires>? ORDER BY rowid LIMIT 50',
                               (recipient, now)).fetchall()

    def waiting(self, recipient, *, now):
        return self.db.execute('SELECT 1 FROM envelopes WHERE retired=0 AND recipient=? AND pending=0 AND body IS NOT NULL '
                               'AND expires>? LIMIT 1', (recipient, now)).fetchone() is not None

    def status(self, sender, mid, *, now):
        row = self.db.execute('SELECT body IS NULL FROM envelopes WHERE retired=0 AND sender=? AND mid=? '
                              'AND expires>?', (sender, mid, now)).fetchone()
        if not row:
            return 'unknown'
        return 'acknowledged' if row[0] else 'waiting'

    def ack(self, recipient, sender, mid, *, now):
        with self.db as db:
            acked = bool(db.execute('UPDATE envelopes SET body=NULL WHERE recipient=? AND sender=? '
                                   'AND retired=0 AND mid=? AND body IS NOT NULL AND expires>?',
                                   (recipient, sender, mid, now)).rowcount)
            if acked:
                db.execute('DELETE FROM chunks WHERE sender=? AND mid=?',(sender,mid))
            return acked
