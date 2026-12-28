"""Opt-in introductions. All mutations run in Directory.dispatch's write transaction."""
import base64
import hashlib
import json
import re
import secrets
import time
from collections import Counter, deque

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from envelope import MID, age, check_card, inspect_body, parse, public, require, sign, verified
from handshake import EnrollmentError

LINK = 'muninn-link+jws'
INVITE_SIGNATURE_TTL = 600
SHORT = re.compile(r'[A-Za-z0-9_-]{32}')


class TooManyLookups(ValueError):
    pass


class LookupWindow:
    """Per-process backstop for the ingress IP limit. Never retain codes."""
    def __init__(self):
        self.events = deque()
        self.counts = Counter()

    def charge(self, client, now):
        while self.events and self.events[0][0] <= now-60:
            _, old = self.events.popleft()
            self.counts[old] -= 1
            if not self.counts[old]:
                del self.counts[old]
        if len(self.events) >= 600 or self.counts[client] >= 20:
            raise TooManyLookups()
        self.events.append((now, client))
        self.counts[client] += 1


class QuotaReached(ValueError):
    def __init__(self, reason, quota):
        super().__init__(reason)
        self.code = reason
        self.result = dict(error=reason, quota=quota)


class OwnerQuotas:
    """Accounting only. No capability, contact or approval is inherited."""
    INVITES = 5
    AGENTS = 10

    def __init__(self, directory):
        self.directory = directory
        self.db = db = directory.db
        db.executescript('''
            CREATE TABLE IF NOT EXISTS quota_agents(
                name TEXT PRIMARY KEY, principal TEXT NOT NULL, issued INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS quota_principal ON quota_agents(principal);
            CREATE TABLE IF NOT EXISTS quota_keys(signer TEXT PRIMARY KEY, principal TEXT NOT NULL);
        ''')
        # Preserve legacy issued counters for audit, never use them as registrations.
        with db:
            db.execute('BEGIN IMMEDIATE')
            rows = db.execute('''SELECT e.name,e.jwk,m.manager FROM enrollment e
                LEFT JOIN managed_sessions m ON e.name=m.name WHERE e.card IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM quota_agents q WHERE q.name=e.name)
                ORDER BY m.manager IS NOT NULL''').fetchall()
            for name, key, manager in rows:
                self.enroll(name, json.loads(key), manager, legacy=True)
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='quota_registrations'").fetchone():
                db.execute('''CREATE TABLE quota_registrations(
                    guest TEXT PRIMARY KEY, owner TEXT NOT NULL, source TEXT NOT NULL)''')
                db.execute('CREATE INDEX registrations_by_owner ON quota_registrations(owner)')
                # Never infer an invitation from contact acceptance alone. Older
                # installations prune links; import verified receipts separately.
                db.execute('''INSERT OR IGNORE INTO quota_registrations
                    SELECT i.guest,l.owner,'legacy' FROM introductions i JOIN links l ON i.link=l.id
                    JOIN enrollment e ON e.fp=i.fp AND e.name=i.guest AND e.card IS NOT NULL
                    WHERE l.kind IN ('invite','temporary','session') AND i.id=l.id
                    AND i.stage IN ('approved','sent','received','reply','complete') ORDER BY i.rowid''')
                db.execute('''INSERT OR IGNORE INTO quota_registrations
                    SELECT e.name,s.inviter,'lease' FROM session_leases s JOIN enrollment e USING(fp)
                    JOIN session_requests r USING(fp) WHERE e.card IS NOT NULL''')
            self._registration_compatibility()

    def _registration_compatibility(self):
        # The previous relay creates an index on username_invites, backfills it
        # from every surviving link at startup and counts rows by owner. A view
        # alone cannot satisfy that DDL. Keep an indexed receipt projection and
        # divert old link writes to an audit table, even during code rollback.
        db = self.db
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='project_registration'").fetchone():
            return
        db.execute('CREATE TABLE IF NOT EXISTS username_invites(link TEXT PRIMARY KEY,owner TEXT NOT NULL)')
        db.execute('ALTER TABLE username_invites RENAME TO legacy_username_invites')
        db.execute('CREATE TABLE username_invites(link TEXT PRIMARY KEY,owner TEXT NOT NULL)')
        db.execute('CREATE INDEX receipt_owner ON username_invites(owner)')
        # Receipt keys contain a colon and cannot collide with a signed link MID.
        db.execute('''CREATE TRIGGER archive_issued_link BEFORE INSERT ON username_invites
            WHEN NEW.link NOT GLOB 'receipt:*' BEGIN
                INSERT OR IGNORE INTO legacy_username_invites VALUES(NEW.link,NEW.owner);
                SELECT RAISE(IGNORE);
            END''')
        db.execute('''CREATE VIEW permanent_registrations AS
            SELECT guest,owner FROM quota_registrations r WHERE source='invite' OR
            (source IN ('approval','legacy') AND NOT EXISTS
                (SELECT 1 FROM sessions s WHERE s.name=r.guest))''')
        db.execute('''INSERT INTO username_invites
            SELECT 'receipt:' || guest,owner FROM permanent_registrations''')
        # Old code checks capacity at issue, not approval. Overlapping pending
        # applications must still fail atomically at the sixth registration.
        # Only legacy writers emit 'approval'; current writers check the live
        # admin option in register(), never a privilege stored in the ledger.
        db.execute(f'''CREATE TRIGGER project_registration AFTER INSERT ON quota_registrations
            WHEN EXISTS (SELECT 1 FROM permanent_registrations WHERE guest=NEW.guest) BEGIN
                INSERT INTO username_invites VALUES('receipt:' || NEW.guest,NEW.owner);
                SELECT RAISE(ABORT,'invite_limit') WHERE NEW.source='approval' AND
                    (SELECT count(*) FROM username_invites WHERE owner=NEW.owner OR owner IN
                        (SELECT b.name FROM owner_devices a JOIN owner_devices b USING(cohort)
                         WHERE a.name=NEW.owner)) > {self.INVITES};
            END''')

    def principal(self, name):
        row = self.db.execute('SELECT principal FROM quota_agents WHERE name=?', (name,)).fetchone()
        require(row)
        return row[0]

    def group_existing(self, confirmed):
        """Offline upgrade only. Match every pre-verified card, never a client claim."""
        require(confirmed)
        with self.db as db:
            db.execute('BEGIN IMMEDIATE')
            groups = set()
            for name, pin in confirmed.items():
                require(db.execute('SELECT fp FROM enrollment WHERE name=? AND card IS NOT NULL',
                                   (name,)).fetchone() == (pin,))
                groups.add(self.principal(name))
            for group in groups:
                require(all(n in confirmed for n, in db.execute(
                    'SELECT name FROM quota_agents WHERE principal=?', (group,))))
            root = min(groups)
            for group in groups - {root}:
                db.execute('UPDATE quota_agents SET principal=? WHERE principal=?', (root,group))
                db.execute('UPDATE quota_keys SET principal=? WHERE principal=?', (root,group))

    def join_device(self, anchor, device):
        """Retain signer accounting, never move unrelated quota aliases."""
        require(self.db.in_transaction)
        root, prior = self.principal(anchor), self.principal(device)
        if prior == root:
            return
        require(not self.db.execute('SELECT 1 FROM quota_agents WHERE principal=? AND name<>?',
                                    (prior,device)).fetchone())
        self.db.execute('UPDATE quota_agents SET principal=? WHERE name=?', (root,device))
        self.db.execute('UPDATE quota_keys SET principal=? WHERE principal=?', (root,prior))

    @staticmethod
    def signer(key):
        # Compare the verified public point, not an address-dependent fingerprint.
        point = public(key).get_op_key('verify').public_numbers()
        return f'{point.x:064x}{point.y:064x}'

    def enroll(self, name, key, manager=None, *, legacy=False):
        require(self.db.in_transaction)
        signer = self.signer(key)
        row = self.db.execute('SELECT principal FROM quota_keys WHERE signer=?', (signer,)).fetchone()
        principal = self.principal(manager) if manager else (row[0] if row else name)
        require(legacy or not row or row[0] == principal)
        self.db.execute('INSERT INTO quota_agents(name,principal) VALUES(?,?)', (name,principal))
        self.db.execute('INSERT OR IGNORE INTO quota_keys VALUES(?,?)', (signer,principal))

    def own(self, name):
        # Neither a shared quota principal nor a session manager proves ownership.
        # Both the original manual accepts and generated edges are internal.
        return {peer for peer, in self.db.execute('''SELECT b.name FROM owner_devices a
            JOIN owner_devices b USING(cohort) JOIN enrollment e ON e.name=b.name AND e.fp=b.fp
            JOIN enrollment me ON me.name=a.name AND me.fp=a.fp
            WHERE a.name=? AND b.name<>a.name AND e.card IS NOT NULL AND me.card IS NOT NULL''', (name,))}

    def members(self, name):
        # Include paused devices for accounting: pausing does not revoke an
        # acceptance, split the username, or refund invitations.
        return {name} | self.own(name)

    def connections(self, name, now=None):
        if now is None:
            now = int(time.time())
        rows = self.db.execute('''SELECT c.sender,e.fp,s.owner_fp,s.owner_jwk,s.expires
            FROM contact_state c JOIN enrollment e ON e.name=c.sender AND e.card IS NOT NULL
            LEFT JOIN sessions s ON s.name=c.sender
            WHERE c.recipient=? AND c.approved=1 AND c.sender<>c.recipient''',(name,))
        return {peer for peer,fp,owner,key,expires in rows if owner is None or
                self.directory.session_active(owner,key,expires,fp,now)} - self.own(name)

    def check_owner_group(self, name, joining, now):
        require(self.db.in_transaction)
        # Include the whole active cohort even when the caller is resuming.
        # Joining pins were verified under this lock. Never count external accepts.
        active = self.directory.active_cohort(name,now).keys() | joining
        if len(active)-1 > self.AGENTS:
            raise QuotaReached('agent_limit', self.status(name,now))
        members = self.members(name) | joining
        if not self.admin(members) and self.registered(members) > self.INVITES:
            raise QuotaReached('invite_limit', self.status(name,now))

    def rotate(self, name, key):
        # Neither a rotation nor reuse of a former signer resets the budget.
        require(self.db.in_transaction)
        signer, principal = self.signer(key), self.principal(name)
        self.db.execute('INSERT OR IGNORE INTO quota_keys VALUES(?,?)', (signer,principal))
        require(self.db.execute('SELECT principal FROM quota_keys WHERE signer=?', (signer,)).fetchone()
                == (principal,))

    def admin(self, members):
        # Only an independently configured active permanent device qualifies.
        # Never infer administrator status from the label or sponsorship.
        pin = self.directory.options.username_admin_fp
        if not pin:
            return False
        row = self.db.execute('''SELECT name FROM enrollment WHERE fp=? AND card IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM sessions WHERE sessions.name=enrollment.name)''',(pin,)).fetchone()
        return bool(row and row[0] in members)

    def registered(self, members):
        # Old approval receipts include temporary guests. Their sessions persist
        # after expiry. Never infer registrations from the old link counters.
        return sum(self.db.execute('SELECT count(*) FROM permanent_registrations WHERE owner=?',
                                   (name,)).fetchone()[0] + self.db.execute(
                                   "SELECT count(*) FROM unregister_quota_receipts WHERE owner=? AND source<>'lease'",
                                   (name,)).fetchone()[0] for name in members)

    def status(self, name, now=None):
        if now is None:
            now = int(time.time())
        members = self.members(name)
        own = len(self.directory.owner_members(name,now).keys()-{name})
        invites = (dict(limit=None,remaining=None) if self.admin(members) else
                   dict(limit=self.INVITES,remaining=max(0,self.INVITES-self.registered(members))))
        return dict(username=self.directory.account(name)[1], invites=invites,
                    connections=dict(own=own,external=len(self.connections(name,now))),
                    agents=dict(limit=self.AGENTS,used=own,remaining=max(0,self.AGENTS-own)))

    def register(self, owner, guest, kind):
        # Called only on the first activation, under the same write lock as
        # card issuance and contact acceptance. A refusal rolls back all three.
        require(self.db.in_transaction)
        if kind == 'invite':
            members = self.members(owner)
            if not self.admin(members) and self.registered(members) >= self.INVITES:
                raise QuotaReached('invite_limit', self.status(owner))
        self.db.execute('INSERT INTO quota_registrations VALUES(?,?,?)', (guest,owner,kind))


def personal_decision(target, pin, link, kind, claim):
    # The outer signed request supplies the inviter address and relay origin.
    return dict(target, inviter=pin, link=link, kind=kind,
                claim_hash=hashlib.sha256(claim.encode()).hexdigest())


class Introductions:
    def __init__(self, directory):
        self.directory = directory
        self.lookups = LookupWindow()
        self.db = directory.db
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS transferred(fp TEXT PRIMARY KEY, expires INTEGER);
            CREATE TABLE IF NOT EXISTS session_requests(fp TEXT PRIMARY KEY, link TEXT UNIQUE);
            CREATE TABLE IF NOT EXISTS offline_retired (
                address TEXT, signer TEXT, recipient TEXT, PRIMARY KEY(address,signer));
            CREATE TABLE IF NOT EXISTS session_reentries(
                fp TEXT PRIMARY KEY, name TEXT, jwk TEXT, recipient TEXT, previous TEXT, link TEXT UNIQUE);
            CREATE VIEW IF NOT EXISTS intro_devices AS
                SELECT fp,name,jwk,recipient,card FROM enrollment UNION ALL
                SELECT r.fp,r.name,r.jwk,r.recipient,NULL FROM session_reentries r
                JOIN enrollment e ON e.fp=r.previous AND e.name=r.name AND e.card IS NOT NULL
                JOIN links l ON l.id=r.link;
            CREATE TABLE IF NOT EXISTS invite_registrations(fp TEXT PRIMARY KEY, link TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS links(
                id TEXT PRIMARY KEY, owner TEXT, pin TEXT, kind TEXT, proof_hash TEXT UNIQUE, expires INTEGER);
            CREATE TABLE IF NOT EXISTS short_links(
                digest BLOB PRIMARY KEY, link TEXT NOT NULL UNIQUE, sealed BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS introductions(
                id TEXT PRIMARY KEY, link TEXT, guest TEXT, fp TEXT, claim TEXT, stage TEXT,
                first_mid TEXT, reply_mid TEXT, body TEXT, UNIQUE(link, fp));
        ''')
        if directory.personal:
            self.db.execute('CREATE TABLE IF NOT EXISTS intro_approvals(id TEXT PRIMARY KEY)')
        self.quotas = OwnerQuotas(directory)


    def active(self, owner, now):
        row = self.db.execute('''SELECT fp,jwk,owner_fp,owner_jwk,expires FROM enrollment
            LEFT JOIN sessions USING(name) WHERE name=? AND card IS NOT NULL''', (owner,)).fetchone()
        require(row is not None)
        pin, key, session_pin, manager, expires = row
        if session_pin is not None:
            require(manager is None and self.directory.session_active(session_pin,manager,expires,pin,now))
        if not self.directory.personal:
            require(pin in self.directory.options.sponsors)
        return pin, public(json.loads(key)), expires

    def managed_invites(self, pin):
        options = self.directory.options
        return pin in options.sponsors and pin in options.session_owners

    def link_kind(self, stored):
        # Preserve pre-upgrade 'session' links, including pending applications.
        # Only newly issued personal links use the manager-free policy.
        if stored == 'temporary':
            require(self.directory.personal)
            return 'session'
        return stored

    def require_open(self, kind):
        if self.directory.personal and kind != 'session':
            require(self.directory.options.self_service is True)

    def create(self, owner, data, now, request):
        require(self.directory.box.settings(owner)['enabled'])
        require(set(data) == {'proof'})
        pin, key, expires = self.active(owner, now)
        proof = data['proof']
        claim = verified(parse(proof, LINK), key)
        require(set(claim) == {'address','fingerprint','key','kind','aud','id','exp'}
                and claim['address'] == owner and claim['fingerprint'] == pin
                and claim['key'] == key.export_public(as_dict=True)
                and claim['aud'] == self.directory.options.origin and MID.fullmatch(claim['id'])
                and claim['kind'] in ('invite', 'session', 'card') and type(claim['exp']) is int)
        kind = claim['kind']
        if kind == 'card':
            require(now-request['iat'] <= 90)
        else:
            deadline = request['iat'] + INVITE_SIGNATURE_TTL
            require(now < deadline)
            # Keep the nonce through the entire signed window, including clock skew.
            self.db.execute('UPDATE seen SET expiry=max(expiry,?) WHERE nonce=?', (deadline,request['jti']))
        if kind == 'session' and self.directory.personal:
            kind = 'temporary'
        self.require_open(kind)
        if kind == 'session':
            require(self.managed_invites(pin))
        lifetime = 30*86400 if claim['kind'] == 'card' else 3600
        require(now < claim['exp'] <= now+lifetime)
        require(expires is None or claim['exp'] <= expires)
        digest = hashlib.sha256(proof.encode()).hexdigest()
        # Session reservations can outlive their original link.
        require(not self.db.execute('SELECT 1 FROM session_requests WHERE link=?', (claim['id'],)).fetchone())
        require(not self.db.execute('SELECT 1 FROM session_reentries WHERE link=?', (claim['id'],)).fetchone())
        # Single-use links also reserve their ID as the future request ID.
        if claim['kind'] != 'card':
            require(not self.db.execute('SELECT 1 FROM introductions WHERE id=?', (claim['id'],)).fetchone())

        self.db.execute('INSERT INTO links VALUES(?,?,?,?,?,?)',
                        (claim['id'], owner, pin, kind, digest, claim['exp']))
        result = dict(id=claim['id'], quota=self.quotas.status(owner,now))
        if kind != 'card':
            # Don't turn the alias table into a plaintext bearer-proof store.
            code = secrets.token_urlsafe(24)
            nonce = secrets.token_bytes(12)
            sealed = AESGCM(base64.urlsafe_b64decode(code)).encrypt(nonce, proof.encode(), claim['id'].encode())
            self.db.execute('INSERT INTO short_links VALUES(?,?,?)',
                            (hashlib.sha256(code.encode()).digest(), claim['id'], nonce+sealed))
            result['code'] = code
        return result

    def resolve(self, data, now):
        require(type(data) is dict and set(data) in ({'code'}, {'code','resume'}))
        code = data['code']
        require(type(code) is str and SHORT.fullmatch(code))
        row = self.db.execute('SELECT link,sealed FROM short_links WHERE digest=?',
                              (hashlib.sha256(code.encode()).digest(),)).fetchone()
        require(row)
        ident, sealed = row
        proof = AESGCM(base64.urlsafe_b64decode(code)).decrypt(sealed[:12], sealed[12:], ident.encode()).decode()
        link, owner, _, kind = self.lookup(proof, now)
        require(link == ident and kind != 'card' and self.directory.box.settings(owner)['enabled'])
        self.require_open(kind)
        # Preview is read-only. Only the existing signed claim consumes a link.
        # After that, a bare alias reports progress, not a new invitation.
        prior = self.db.execute('SELECT guest,stage FROM introductions WHERE id=? AND link=?',
                                (link,link)).fetchone()
        if prior:
            label = prior[0].split('.', 1)[0]
            binding = hashlib.sha256((label+':'+proof).encode()).hexdigest()
            if not secrets.compare_digest(binding, data.get('resume', '')):
                return dict(stage=prior[1])
        return dict(proof=proof, stage=prior[1] if prior else 'waiting')

    def lookup(self, proof, now):
        # Only exact device-signed links recorded at issuance are valid.
        if not isinstance(proof, str):
            raise EnrollmentError('invalid_invitation')
        digest = hashlib.sha256(proof.encode()).hexdigest()
        row = self.db.execute('SELECT id,owner,pin,kind FROM links WHERE proof_hash=? AND expires>?',
                              (digest, now)).fetchone()
        if not row or self.active(row[1], now)[0] != row[2]:
            raise EnrollmentError('invalid_invitation')
        if row[3] == 'session':
            require(self.managed_invites(row[2]))
        return row

    def expired_card(self, name, previous, owner, pin, now):
        # Recheck the original manager and exact retired generation under the approval lock.
        row = self.db.execute('''SELECT e.card FROM enrollment e JOIN sessions s USING(name)
            JOIN managed_sessions m USING(name) JOIN session_leases a USING(fp)
            JOIN enrollment o ON o.name=m.manager AND o.fp=s.owner_fp AND o.jwk=s.owner_jwk
            WHERE e.name=? AND e.fp=? AND m.manager=? AND s.owner_fp=? AND o.card IS NOT NULL
            AND a.inviter=m.manager AND a.inviter_fp=s.owner_fp AND e.card IS NOT NULL
            AND s.expires>0 AND s.expires<=?''', (name,previous,owner,pin,now)).fetchone()
        if not row or not self.managed_invites(pin):
            raise EnrollmentError('invalid_invitation')
        return check_card(row[0], self.directory.authority, name)

    def fresh_keys(self, key, recipient, card):
        from device_unregister import fresh
        fresh(self.directory,key,recipient)
        signer = self.quotas.signer(key)
        require(signer != self.quotas.signer(card['signing']) and recipient != card['recipient'])
        require(not self.db.execute('''SELECT 1 FROM quota_keys
            WHERE signer=? UNION ALL SELECT 1 FROM lease_keys WHERE signer=?''', (signer,signer)).fetchone())
        require(not self.db.execute('SELECT 1 FROM offline_retired WHERE address=? AND recipient=?',
                                    (card['address'],recipient)).fetchone())

    def note_registration(self, name, fp, proof, now, path):
        # Visibility only. Neither reserve the link nor fabricate a signed claim.
        link, owner, _, stored = self.lookup(proof, now)
        kind = self.link_kind(stored)
        require(name != owner and self.directory.box.settings(owner)['enabled'])
        require(kind == 'invite' or (kind == 'session' and path == '/register'))
        self.require_open(stored)
        require(not self.db.execute('SELECT 1 FROM session_requests WHERE fp=?', (fp,)).fetchone())
        self.db.execute('INSERT OR REPLACE INTO invite_registrations VALUES(?,?)', (fp,link))

    def reserve_session(self, name, fp, proof, now, *, candidate=None):
        link, owner, pin, kind = self.lookup(proof, now)
        if self.link_kind(kind) != 'session' or name == owner:
            raise EnrollmentError('invalid_invitation')
        require(self.directory.box.settings(owner)['enabled'])
        self.require_open(kind)
        prior = self.db.execute('SELECT fp FROM session_requests WHERE link=?', (link,)).fetchone()
        if candidate:
            canonical, recipient, previous = candidate
            require(kind == 'session')
            card = self.expired_card(name,previous,owner,pin,now)
            self.fresh_keys(json.loads(canonical),recipient,card)
            if prior:
                if prior != (fp,) or not self.db.execute('''SELECT 1 FROM session_reentries
                        WHERE fp=? AND previous=? AND link=?''', (fp,previous,link)).fetchone():
                    raise EnrollmentError('invalid_invitation')
                return
            require(not self.db.execute('SELECT 1 FROM session_reentries WHERE link=? OR fp=?',(link,fp)).fetchone())
            self.db.execute('INSERT INTO session_reentries VALUES(?,?,?,?,?,?)',
                            (fp,name,canonical,recipient,previous,link))
        elif prior:
            if prior != (fp,):
                raise EnrollmentError('invalid_invitation')
            return
        # Resume a plain /register with the exact same device, never an
        # active card, transferred persistent device or existing claim.
        require(not self.db.execute('''SELECT 1 FROM enrollment WHERE fp=? AND card IS NOT NULL
            UNION ALL SELECT 1 FROM transferred WHERE fp=?
            UNION ALL SELECT 1 FROM introductions WHERE fp=?''', (fp,fp,fp)).fetchone())
        self.db.execute('DELETE FROM invite_registrations WHERE fp=?', (fp,))
        self.db.execute('INSERT INTO session_requests VALUES(?,?)', (fp,link))

    def claim(self, name, canonical, data, packet, now):
        require(set(data) == {'owner','proof','fingerprint'})
        link, owner, _, stored = self.lookup(data['proof'], now)
        kind = self.link_kind(stored)
        if owner != data['owner'] or name == owner:
            raise EnrollmentError('invalid_invitation')
        box = self.directory.box
        require(box.settings(owner)['enabled'] and box.settings(name)['enabled'])
        fp = data['fingerprint']
        record = self.db.execute('SELECT card FROM intro_devices WHERE name=? AND fp=? AND jwk=?',
                                 (name, fp, canonical)).fetchone()
        reserved = self.db.execute('SELECT link FROM session_requests WHERE fp=?', (fp,)).fetchone()
        require(record and reserved == ((link,) if kind == 'session' else None))
        require(record[0] or kind == 'session' or (kind == 'invite' and self.db.execute(
            'SELECT 1 FROM transferred WHERE fp=? AND expires>?', (fp, now)).fetchone()))
        prior = self.db.execute('SELECT id,stage,first_mid,reply_mid,body FROM introductions '
                                'WHERE link=? AND fp=?', (link, fp)).fetchone()
        if prior:
            ident, stage, first, reply, body = prior
            result = dict(id=ident, stage=stage, first=first, reply=reply)
            if kind == 'session' and stage != 'pending':
                result['expires'], = self.db.execute('SELECT expires FROM sessions WHERE name=?', (name,)).fetchone()
            if stage == 'reply':
                result['body'] = body
            return result
        self.require_open(stored)
        ident = secrets.token_hex(16) if kind == 'card' else link
        if kind == 'card':
            require(not self.db.execute('SELECT 1 FROM links WHERE id=?', (ident,)).fetchone())
        require(not self.db.execute('SELECT 1 FROM introductions WHERE id=?', (ident,)).fetchone())
        stage = 'pending'
        if kind == 'card':
            self.db.execute('INSERT OR IGNORE INTO contact_state(recipient,sender) VALUES(?,?)', (owner,name))
            if not box.admit(owner, name):
                stage = 'approved'
        self.db.execute('INSERT INTO introductions VALUES(?,?,?,?,?,?,NULL,NULL,NULL)',
                        (ident, link, name, fp, packet['proof'], stage))
        return dict(id=ident, stage=stage, first=None, reply=None)

    def registrations(self, owner, pin, now):
        rows = self.db.execute('''SELECT l.id,e.name,e.fp,l.kind,e.jwk,e.recipient
            FROM (SELECT fp,link FROM session_requests UNION SELECT fp,link FROM invite_registrations) r
            JOIN intro_devices e ON e.fp=r.fp JOIN links l ON l.id=r.link
            LEFT JOIN enrollment active ON active.fp=e.fp
            WHERE l.owner=? AND l.pin=? AND l.expires>? AND e.card IS NULL AND (active.created>? OR active.fp IS NULL)
            AND NOT EXISTS (SELECT 1 FROM introductions i WHERE i.link=l.id OR i.fp=e.fp)''',
            (owner,pin,now,now-3600))
        for ident,name,fp,stored,key,recipient in rows:
            if stored == 'session' and not self.managed_invites(pin):
                continue
            yield dict(id=ident,address=name,fingerprint=fp,kind=self.link_kind(stored),
                       stage='registered',key=json.loads(key),recipient=recipient)

    def listing(self, owner, now):
        pin, _, expires = self.active(owner, now)
        rows = self.db.execute('''SELECT i.id,i.guest,i.fp,i.stage,i.claim,e.jwk,e.recipient,l.kind,
                i.first_mid,i.body,l.id,r.previous FROM introductions i JOIN links l ON l.id=i.link
                JOIN intro_devices e ON e.fp=i.fp AND e.name=i.guest
                LEFT JOIN session_reentries r ON r.fp=i.fp AND r.link=l.id
                WHERE l.owner=? AND l.pin=? AND l.expires>? ORDER BY i.rowid DESC''', (owner,pin,now))
        items = []
        for ident, guest, fp, stage, claim, jwk, recipient, stored, first, body, link, previous in rows:
            if stored == 'session' and not self.managed_invites(pin):
                continue
            kind = self.link_kind(stored)
            item = dict(id=ident, address=guest, fingerprint=fp, stage=stage, kind=kind,
                        claim=claim, key=json.loads(jwk), recipient=recipient, first=first)
            if previous:
                item['previous'] = previous
            if self.directory.personal and stored != 'session':
                item['link'] = link
            if stage == 'sent':
                item['body'] = body
            items.append(item)
        items.extend(self.registrations(owner, pin, now))
        return dict(items=items, settings=self.directory.box.settings(owner), session_expires=expires,
                    quota=self.quotas.status(owner,now),
                    managed_sessions=not self.directory.personal,
                    session_invites=(self.directory.options.self_service if self.directory.personal
                                     else self.managed_invites(pin)))

    def reactivate(self, guest, fp, previous, owner, pin, now, lifetime):
        from device_transition import _pin, _signer_id
        db = self.db
        card = self.expired_card(guest,previous,owner,pin,now)
        require(_pin(card) == previous)
        canonical, recipient = db.execute('SELECT jwk,recipient FROM session_reentries WHERE fp=?',(fp,)).fetchone()
        key = json.loads(canonical)
        self.fresh_keys(key,recipient,card)
        inspect_body(age('age','-r',recipient))
        updated = dict(card, signing=key, recipient=recipient)
        require(_pin(updated) == fp)
        raw = sign(self.directory.authority, 'postbox-card+jws', updated)
        db.execute('INSERT INTO offline_retired VALUES(?,?,?)',
                   (guest,_signer_id(card['signing']),card['recipient']))
        self.quotas.rotate(guest,key)
        require(db.execute('''UPDATE enrollment SET fp=?,jwk=?,recipient=?,card=?,created=?
            WHERE name=? AND fp=? AND card IS NOT NULL''',(fp,canonical,recipient,raw,now,guest,previous)).rowcount==1)
        db.execute('UPDATE sessions SET expires=? WHERE name=?',(now+lifetime,guest))
        self.directory.box.retire_session(guest)

    def approve(self, owner, data, now):
        require(type(data) is dict and {'id','address','fingerprint'} <= data.keys()
                and all(type(v) is str for v in data.values()) and MID.fullmatch(data['id']))
        pin, manager, _ = self.active(owner, now)
        guest, fp = data['address'], data['fingerprint']
        require(all(self.directory.box.settings(n)['enabled'] for n in (owner,guest)))
        row = self.db.execute('''SELECT i.stage,l.kind,l.id,i.claim FROM introductions i JOIN links l ON l.id=i.link
            JOIN intro_devices e ON e.name=i.guest AND e.fp=i.fp
            WHERE i.id=? AND i.guest=? AND i.fp=? AND l.owner=? AND l.pin=? AND l.expires>?''',
            (data['id'],guest,fp,owner,pin,now)).fetchone()
        require(row)
        stage, stored, link, claim = row
        kind = self.link_kind(stored)
        target = dict(id=data['id'], address=guest, fingerprint=fp)
        if self.directory.personal and stored != 'session':
            require(data == personal_decision(target, pin, link, kind, claim))
            # An open-policy card can also be 'approved' without a decision.
            if stage != 'pending':
                require(self.db.execute('SELECT 1 FROM intro_approvals WHERE id=?', (data['id'],)).fetchone())
                return dict(stage='approved')
            self.require_open(stored)
            self.db.execute('INSERT INTO intro_approvals VALUES(?)', (data['id'],))
        else:
            require(data == target and stage == 'pending')
        first_registration = kind != 'card' and not self.db.execute(
            'SELECT 1 FROM enrollment WHERE name=? AND card IS NOT NULL', (guest,)).fetchone()
        if kind == 'session':
            from session_device import LIFETIME
            managed = stored == 'session'
            require(not managed or self.managed_invites(pin))
            prior = self.db.execute('SELECT previous FROM session_reentries WHERE fp=? AND link=?',
                                    (fp,link)).fetchone()
            if prior:
                require(managed)
                self.reactivate(guest,fp,prior[0],owner,pin,now,LIFETIME)
            else:
                require(self.directory.activate(fp, session_link=link, managed=managed,
                                                account=owner if managed else None) == guest)
            if managed and not prior:
                self.db.execute('INSERT INTO sessions VALUES(?,?,?,?)',
                                (guest,pin,json.dumps(manager.export_public(as_dict=True),sort_keys=True),now+LIFETIME))
                self.db.execute('INSERT INTO managed_sessions VALUES(?,?)', (guest,owner))
            elif not managed:
                # No management key: pin the lease to the guest's final device.
                self.db.execute('INSERT INTO sessions VALUES(?,?,NULL,?)', (guest,fp,now+LIFETIME))
            self.db.execute('INSERT INTO session_leases VALUES(?,?,?,?,NULL)', (fp,owner,pin,now))
        else:
            require(self.directory.activate(fp) == guest)
        if first_registration:
            self.quotas.register(owner, guest, kind)
        self.directory.accept_contact(owner,guest,now)
        self.db.execute("UPDATE introductions SET stage='approved' WHERE id=?", (data['id'],))
        return dict(stage='approved')

    def advance(self, name, path, data, now):
        # A separate two-envelope exchange never enters an agent's execution inbox.
        ident, mid = data['id'], data['mid']
        require(MID.fullmatch(ident) and MID.fullmatch(mid))
        row = self.db.execute('''SELECT l.owner,l.pin,i.guest,i.stage,i.first_mid,i.reply_mid,l.kind
            FROM introductions i JOIN links l ON i.link=l.id JOIN enrollment e ON e.fp=i.fp
            AND e.name=i.guest WHERE i.id=? AND l.expires>? AND e.card IS NOT NULL''', (ident,now)).fetchone()
        require(row)
        owner, pin, guest, stage, first, reply, kind = row
        require(kind != 'session' or self.managed_invites(pin))
        require(self.active(owner, now)[0] == pin and all(self.directory.box.settings(n)['enabled']
                                                     for n in (guest, owner)))
        body = None
        if path == '/intro/send':
            require(name == guest and stage == 'approved' and set(data) == {'id','mid','body'})
            stage, first, body = 'sent', mid, data['body']
        elif path == '/intro/receive':
            require(name == owner and stage == 'sent' and mid == first and set(data) == {'id','mid'})
            stage = 'received'
        elif path == '/intro/reply':
            require(name == owner and stage == 'received' and data['parent'] == first and mid != first
                    and set(data) == {'id','mid','body','parent'})
            stage, reply, body = 'reply', mid, data['body']
        else:
            require(path == '/intro/finish' and name == guest and stage == 'reply' and mid == reply
                    and set(data) == {'id','mid'})
            stage = 'complete'
        if stage in ('sent','reply'):
            if not isinstance(body, str):
                raise ValueError('missing envelope')
            inspect_body(base64.b64decode(body, validate=True))
        self.db.execute('UPDATE introductions SET stage=?,first_mid=?,reply_mid=?,body=? WHERE id=?',
                        (stage, first, reply, body, ident))
        return dict(stage=stage)

    def progress(self, data, now):
        require(set(data) == {'proof'})
        link, owner, pin, kind = self.lookup(data['proof'], now)
        require(self.link_kind(kind) in ('invite','session'))
        row = self.db.execute('SELECT stage FROM introductions WHERE id=? AND link=?', (link,link)).fetchone()
        if row:
            return dict(stage=row[0])
        return dict(stage='registered' if any(r['id']==link for r in self.registrations(owner,pin,now)) else 'waiting')

    def dispatch(self, name, canonical, request, data, packet, now):
        path = request['path']
        if self.directory.personal:
            self.db.execute('DELETE FROM intro_approvals WHERE id IN (SELECT i.id FROM introductions i '
                            'JOIN links l ON i.link=l.id WHERE l.expires<=?)', (now,))
        self.db.execute('DELETE FROM introductions WHERE link IN (SELECT id FROM links WHERE expires<=?)', (now,))
        self.db.execute('DELETE FROM links WHERE expires<=?', (now,))
        self.db.execute('DELETE FROM short_links WHERE NOT EXISTS (SELECT 1 FROM links WHERE id=short_links.link)')
        if path == '/intro/settings':
            self.active(name, now)
            require(set(data) == {'mode','limit','enabled'} and type(data['enabled']) is bool
                    and type(data['limit']) is int and 1 <= data['limit'] <= 100
                    and data['mode'] in self.directory.box.MODES)
            if data['enabled'] and not self.directory.box.settings(name)['enabled']:
                self.quotas.check_owner_group(name, {name}, now)
            self.db.execute('INSERT OR REPLACE INTO connection_settings VALUES(?,?,?)',
                            (name, data['enabled'], data['limit']))
            self.db.execute('INSERT OR REPLACE INTO policies VALUES(?,?)', (name, data['mode']))
            return self.directory.box.settings(name)
        if path == '/intro/create':
            return self.create(name, data, now, request)
        if path == '/intro/claim':
            return self.claim(name, canonical, data, packet, now)
        if path == '/intro/list' and data is None:
            return self.listing(name, now)
        if path == '/intro/approve':
            return self.approve(name, data, now)
        return self.advance(name, path, data, now)
