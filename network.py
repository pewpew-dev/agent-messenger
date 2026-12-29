"""HTTPS relay: signed device requests, pilot approval or opt-in personal issuance."""
import fcntl
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from jwcrypto import jwk
from envelope import (DEFAULT_ORIGIN, LABEL, ORIGIN, MID, age, check_card, inspect_body, new_key,
                      origin_host, parse, public, require, sign, verified)
from relay import Handler
from handshake import Handshakes, EnrollmentError
from invitations import INVITE_SIGNATURE_TTL, Introductions, QuotaReached, TooManyLookups
from issuance import Challenges
from spool import ContactDenied, Spool


@dataclass(frozen=True)
class Options:
    origin: str = ORIGIN
    device_handoff: bool = False
    sponsors: tuple[str, ...] = ()
    session_owners: tuple[str, ...] = ()
    self_service: bool = False
    pilot_issuance: bool = False
    username_admin_fp: str | None = None
    pilot_owner_groups: bool = False
    bird_delegation: bool = False

    def __post_init__(self):
        require(type(self.self_service) is bool and type(self.pilot_issuance) is bool)
        require(type(self.pilot_owner_groups) is bool and type(self.bird_delegation) is bool)
        require(not (self.self_service and (self.pilot_issuance or self.pilot_owner_groups)))
        require(self.username_admin_fp is None or (type(self.username_admin_fp) is str
                and re.fullmatch('[0-9a-f]{64}',self.username_admin_fp)))

    @property
    def namespace(self):
        return self.origin

    @classmethod
    def from_file(cls, path):
        # Deployment-owned, alongside the application, never in the writable relay DB.
        if not path.exists():
            return cls()
        data = json.loads(path.read_text())
        require(type(data) is dict and set(data) <= {'sponsors','session_owners','self_service',
                                                   'pilot_issuance','pilot_owner_groups','username_admin_fp','bird_delegation'})
        admin = data.pop('username_admin_fp',None)
        self_service = data.pop('self_service', False)
        pilot_issuance = data.pop('pilot_issuance', False)
        pilot_owner_groups = data.pop('pilot_owner_groups', False)
        bird_delegation = data.pop('bird_delegation', False)
        for pins in data.values():
            require(type(pins) is list and all(type(pin) is str and re.fullmatch('[0-9a-f]{64}',pin)
                                               for pin in pins))
        return cls(sponsors=tuple(data.get('sponsors',())),session_owners=tuple(data.get('session_owners',())),
                   self_service=self_service, pilot_issuance=pilot_issuance, username_admin_fp=admin,
                   pilot_owner_groups=pilot_owner_groups,bird_delegation=bird_delegation)


TYPE = 'muninn-request+jws'
RENEW = 'muninn-session-renew+jws'
LEASE = 24 * 3600
MAX_SESSION = 7 * LEASE


class PeerUnavailable(KeyError):
    """No active card. Do not disclose session history to strangers."""


class PeerSessionExpired(KeyError):
    """An authenticated lookup still cannot return an expired card."""
    code = 'peer_session_expired'


class SessionExpired(ValueError):
    code = 'session_expired'


def session_state(expires, now):
    if now >= expires:
        return 'expired'
    return 'approaching' if expires-now <= LEASE//2 else 'active'


def issue_request(address, key, path, data, origin=Options.origin):
    claims = dict(iss=address, aud=origin, path=path, data=data,
                  iat=int(time.time()), jti=secrets.token_hex(16))
    return dict(key=key.export_public(as_dict=True), proof=sign(key, TYPE, claims))


def fingerprint(address, key, recipient):
    raw = json.dumps([address,key,recipient],sort_keys=True,separators=(',',':')).encode()
    return hashlib.sha256(raw).hexdigest()


class Directory:
    MAX_CHALLENGES = 256
    MAX_ISSUES = 60  # New personal cards per rolling minute, across all workers.

    def __init__(self, root, options):
        self.options = options
        self.rpc_lock = root / 'rpc.lock'
        self.client_update_manifest = os.environ.get('MUNINN_CLIENT_UPDATE_MANIFEST')
        self.namespace = options.namespace
        self.addresses = re.compile(LABEL + re.escape('.' + origin_host(self.namespace)))
        # Pin before touching existing keys or running migrations. Pre-upgrade
        # directories without a marker belong to the original pilot only.
        marker = root / 'relay.origin'
        if options.pilot_issuance or options.pilot_owner_groups:
            require(all((root/name).is_file() for name in ('relay.origin','mail.db','directory.key')))
        fresh = not any(path.exists() for path in (marker, root/'mail.db', root/'directory.key'))
        if not marker.exists():
            require(self.namespace == DEFAULT_ORIGIN or not (
                (root/'mail.db').exists() or (root/'directory.key').exists()))
            with marker.open('x') as f:
                f.write(self.namespace)
        require(marker.read_text() == self.namespace)
        self.db = sqlite3.connect(root / 'mail.db',timeout=5)
        # A paused personal directory must never fall back to pilot approvals.
        self.personal = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                        "AND name='self_service_issues'").fetchone() is not None
        self.challenges = None
        if options.self_service is True:
            # Only a new instance may opt in. Switching off leaves its marker
            # and existing cards intact, so an operator can pause issuance.
            if fresh:
                self.db.execute('CREATE TABLE self_service_issues (created INTEGER NOT NULL)')
                self.personal = True
            elif not self.personal:
                self.db.close()
                raise ValueError('self_service requires a new relay')
            self.challenges = Challenges(self.db)
        elif options.pilot_issuance or options.pilot_owner_groups:
            # self_service_issues is a permanent policy marker. Never create it
            # on a pilot: local approvals and sponsor/manager checks must survive.
            if self.personal or not self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                                    "AND name='enrollment'").fetchone():
                self.db.close()
                raise ValueError('pilot options require an existing pilot')
            if options.pilot_issuance:
                self.db.execute('CREATE TABLE IF NOT EXISTS pilot_issues (created INTEGER NOT NULL)')
                self.challenges = Challenges(self.db)
        self.box = Spool(self.db)
        self.handshake = Handshakes(self.db, self.addresses)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS enrollment (
              fp TEXT PRIMARY KEY, name TEXT, jwk TEXT, recipient TEXT, created INTEGER, card TEXT);
            CREATE UNIQUE INDEX IF NOT EXISTS active_name ON enrollment(name) WHERE card IS NOT NULL;
            CREATE TABLE IF NOT EXISTS seen (nonce TEXT PRIMARY KEY, expiry INTEGER);
            CREATE TABLE IF NOT EXISTS sessions(name TEXT PRIMARY KEY,owner_fp TEXT,owner_jwk TEXT,expires INTEGER);
            CREATE TABLE IF NOT EXISTS managed_sessions(name TEXT PRIMARY KEY,manager TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS session_leases(
                fp TEXT PRIMARY KEY, inviter TEXT NOT NULL, inviter_fp TEXT NOT NULL,
                started INTEGER NOT NULL, auth TEXT);
            CREATE TABLE IF NOT EXISTS lease_keys(signer TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS progress_renewals(fp TEXT PRIMARY KEY, renewed INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS owner_devices(
                name TEXT PRIMARY KEY, fp TEXT NOT NULL UNIQUE, cohort TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS by_cohort ON owner_devices(cohort);
            CREATE TABLE IF NOT EXISTS usernames(root TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE);
            INSERT OR IGNORE INTO usernames SELECT DISTINCT coalesce(m.cohort,e.fp),
                'auto-' || lower(hex(randomblob(13))) FROM enrollment e LEFT JOIN owner_devices m USING(name,fp)
                WHERE e.card IS NOT NULL AND NOT EXISTS (SELECT 1 FROM usernames u
                    WHERE u.root=coalesce(m.cohort,e.fp));
            CREATE TRIGGER IF NOT EXISTS assign_username AFTER UPDATE OF card,fp ON enrollment
                WHEN NEW.card IS NOT NULL AND (OLD.card IS NULL OR OLD.fp<>NEW.fp) BEGIN
                INSERT OR IGNORE INTO usernames VALUES(NEW.fp, 'auto-' || lower(hex(randomblob(13))));
            END;
            CREATE TABLE IF NOT EXISTS owner_requests(
                device TEXT PRIMARY KEY, device_fp TEXT NOT NULL, anchor TEXT NOT NULL,
                anchor_fp TEXT NOT NULL, cohort TEXT, ref TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS owner_intents(
                id TEXT PRIMARY KEY, anchor TEXT NOT NULL, anchor_fp TEXT NOT NULL, cohort TEXT,
                username TEXT NOT NULL, device TEXT NOT NULL, expires INTEGER NOT NULL,
                state TEXT NOT NULL, claim_fp TEXT, claim_nonce TEXT, request_ref TEXT UNIQUE);
            CREATE INDEX IF NOT EXISTS owner_intents_anchor ON owner_intents(anchor,anchor_fp,expires);
            CREATE TABLE IF NOT EXISTS owner_edges(
                recipient TEXT, sender TEXT, PRIMARY KEY(recipient,sender));
            CREATE TRIGGER IF NOT EXISTS detach_owner_pin AFTER UPDATE OF fp ON enrollment
                WHEN OLD.fp<>NEW.fp BEGIN
                DELETE FROM owner_devices WHERE fp=OLD.fp;
            END;
            CREATE TRIGGER IF NOT EXISTS drop_owner_pin AFTER DELETE ON enrollment BEGIN
                DELETE FROM owner_devices WHERE fp=OLD.fp;
            END;
            CREATE TRIGGER IF NOT EXISTS detach_owner_edges AFTER DELETE ON owner_devices BEGIN
                UPDATE contact_state SET approved=0 WHERE (recipient=OLD.name OR sender=OLD.name)
                    AND EXISTS (SELECT 1 FROM owner_edges o WHERE o.recipient=contact_state.recipient
                                AND o.sender=contact_state.sender);
                DELETE FROM owner_edges WHERE recipient=OLD.name OR sender=OLD.name;
            END;
        """)
        from device_unregister import setup
        setup(self.db)
        # Opt-in migration only. A disabled never-enabled relay keeps the
        # pre-delegation schema exactly. Previously enabled databases retain
        # their tombstones even when the feature is switched off.
        if options.bird_delegation:
            from bird_delegation import setup as bird_setup
            bird_setup(self.db)
        self.intros = Introductions(self)
        # Migrate only leases with an independently recorded inviter. No new
        # time is granted by migration, including after a restart or closure.
        with self.db:
            self.db.execute('''INSERT OR IGNORE INTO session_leases
                SELECT e.fp,coalesce(m.manager,s.name),s.owner_fp,s.expires-3600,NULL
                FROM sessions s JOIN enrollment e USING(name) LEFT JOIN managed_sessions m USING(name)
                WHERE e.card IS NOT NULL AND s.owner_jwk IS NOT NULL''')
            self.db.execute('''INSERT OR IGNORE INTO session_leases
                SELECT e.fp,l.owner,l.pin,s.expires-3600,NULL FROM sessions s
                JOIN enrollment e USING(name) JOIN session_requests r USING(fp) JOIN links l ON l.id=r.link
                WHERE e.card IS NOT NULL AND s.owner_jwk IS NULL AND l.kind='temporary' ''')
        keyfile = root/'directory.key'
        if not keyfile.exists():
            with keyfile.open('x') as f:
                os.fchmod(f.fileno(),0o600)
                f.write(new_key().export_private())
        self.authority = jwk.JWK(**json.loads(keyfile.read_text()))

    def approve(self, fp, *, owner_pin=None):
        require(not self.personal)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            account = None
            if owner_pin is not None:
                # Local operator only; never accept an owner field over RPC.
                row = self.db.execute('SELECT name FROM enrollment WHERE fp=? AND card IS NOT NULL',
                                      (owner_pin,)).fetchone()
                require(row)
                account = row[0]
            name = self.activate(fp, account=account)
            if account is not None:
                self._bind_owner({account:owner_pin, name:fp})
            return name

    def bind_owner(self, confirmed):
        """Local verified owner decision only. Never accept an RPC membership claim."""
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            return self._bind_owner(confirmed)

    def account(self, name):
        # Device fingerprints and verified cohort IDs have disjoint lengths.
        # A signer alias, session manager or quota principal is NOT an owner.
        row = self.db.execute('''SELECT coalesce(m.cohort,e.fp),u.username FROM enrollment e
            LEFT JOIN owner_devices m USING(name,fp)
            JOIN usernames u ON u.root=coalesce(m.cohort,e.fp)
            WHERE e.name=? AND e.card IS NOT NULL''',(name,)).fetchone()
        require(row)
        return row

    def username_availability(self, body):
        # Preserve duplicate keys and distinguish a JSON object from an array.
        pairs = json.loads(body, object_pairs_hook=tuple)
        require(type(pairs) is tuple and len(pairs) == 1 and pairs[0][0] == 'username')
        username = pairs[0][1]
        require(type(username) is str and re.fullmatch(LABEL, username) and not username.startswith('auto-'))
        # Match the registration constraint, not the visible device roster.
        taken = self.db.execute('SELECT 1 FROM usernames WHERE username=?', (username,)).fetchone()
        return {'available': taken is None}

    def _users(self, name, pin, path, data, now):
        require(type(data) is dict and self.box.settings(name)['enabled'])
        root, current = self.account(name)
        username = data.get('username', current)
        require(type(username) is str and re.fullmatch(LABEL, username))
        if path == '/users/register':
            require(set(data)=={'username','nonce'} and MID.fullmatch(data['nonce']))
            if current != username:
                require(current.startswith('auto-') and not username.startswith('auto-'))
                require(self.db.execute('UPDATE OR IGNORE usernames SET username=? WHERE root=?',
                                        (username,root)).rowcount == 1)
                # Pending owner requests must not silently follow a name change.
                self.db.execute('DELETE FROM owner_requests WHERE device=? OR anchor IN '
                                '(SELECT name FROM owner_devices WHERE cohort=?) OR anchor=?',
                                (name,root,name))
        elif path == '/users/lookup':
            require(set(data) in ({'nonce'}, {'username','nonce'}) and MID.fullmatch(data['nonce']))
        else:
            require(path == '/users/connect' and set(data)=={'username','sender','fingerprint'})
        rows = self.db.execute('''SELECT e.name,e.fp,e.card FROM usernames u JOIN enrollment e
            LEFT JOIN owner_devices m ON m.name=e.name AND m.fp=e.fp
            WHERE u.username=? AND u.root=coalesce(m.cohort,e.fp) AND e.card IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.name=e.name) ORDER BY e.name''',(username,))
        agents = [dict(address=n,fingerprint=fp,card=card) for n,fp,card in rows
                  if self.box.settings(n)['enabled']]
        require(agents)
        if path == '/users/connect':
            peer = data['sender']
            require(username != current and any(a['address']==peer and a['fingerprint']==data['fingerprint']
                                                for a in agents))
            return self.accept_contact(name,peer,now)
        claims = dict(aud=self.namespace,address=name,fingerprint=pin,nonce=data['nonce'],
                      username=username,agents=agents)
        return dict(proof=sign(self.authority,'muninn-users+jws',claims))

    def accept_contact(self, name, peer, now):
        require(self.db.in_transaction)
        require(name != peer and self.addresses.fullmatch(peer))
        row = self.db.execute('''SELECT e.fp,s.owner_fp,s.owner_jwk,s.expires FROM enrollment e
            LEFT JOIN sessions s USING(name) WHERE e.name=? AND e.card IS NOT NULL''',(peer,)).fetchone()
        require(row and (row[1] is None or self.session_active(*row[1:],row[0],now)))
        if self.db.execute('''SELECT 1 FROM owner_devices a JOIN owner_devices b USING(cohort)
                WHERE a.name=? AND b.name=?''',(name,peer)).fetchone():
            require(any(p['address']==peer for p in self._mesh(name,now,connect=True)))
        else:
            self.box.approve(name,peer)
        return dict(accepted_contact=peer)

    def _check_owner_card(self, address, pin, raw, signing, recipient):
        card = check_card(raw,self.authority,address)
        require(card['signing'] == signing and card['recipient'] == recipient)
        require(fingerprint(address,signing,recipient) == pin)

    def _owner_scope(self, anchor):
        if self.personal:
            group = self.db.execute('SELECT cohort FROM owner_devices WHERE name=?',(anchor,)).fetchone()
            return group[0] if group else None
        return 'pilot-groups-v1:' + self.account(anchor)[0]

    def _owner_intent(self, name, pin, path, data, now):
        # All routes are called after authenticated permanent-device RPC, under
        # the write lock. A token is an invitation to request, never to join.
        require(self.db.in_transaction and (self.options.self_service if self.personal else self.options.pilot_owner_groups))
        require(self.box.settings(name)['enabled'])
        db=self.db
        require(type(data) is dict)
        # Expired requests cannot be approved; retain recent decision receipts only.
        db.execute('DELETE FROM owner_intents WHERE expires<?',(now-86400,))
        if path == '/owner/intent/create':
            require(set(data)=={'username','agent'} and all(type(v) is str for v in data.values())
                    and re.fullmatch(LABEL,data['username']) and re.fullmatch(LABEL,data['agent']))
            username=data['username']; device=data['agent']+'.'+origin_host(self.namespace)
            require(not username.startswith('auto-') and username==self.account(name)[1] and device!=name)
            # An intent does not reserve a public address and never replaces a device.
            require(not db.execute('SELECT 1 FROM enrollment WHERE name=? AND card IS NOT NULL',(device,)).fetchone())
            require(not db.execute('''SELECT 1 FROM owner_intents WHERE anchor=? AND anchor_fp=?
                       AND device=? AND expires>? AND state IN ('open','claimed')''',(name,pin,device,now)).fetchone())
            token=secrets.token_hex(32); ident=hashlib.sha256(token.encode('ascii')).hexdigest()
            db.execute('INSERT INTO owner_intents VALUES(?,?,?,?,?,?,?,?,NULL,NULL,NULL)',
                       (ident,name,pin,self._owner_scope(name),username,device,now+600,'open'))
            return dict(id=ident,token=token,anchor=name,anchor_fingerprint=pin,username=username,device=device,expires=now+600)
        if path == '/owner/intent/list':
            require(not data)
            return dict(intents=[dict(id=r[0],username=r[1],device=r[2],expires=r[3],state=r[4],claim_fingerprint=r[5])
              for r in db.execute('''SELECT id,username,device,expires,state,claim_fp FROM owner_intents
                 WHERE anchor=? AND anchor_fp=? AND expires>? ORDER BY expires,id''',(name,pin,now))])
        if path == '/owner/intent/cancel':
            require(set(data)=={'id'} and type(data['id']) is str and re.fullmatch('[0-9a-f]{64}',data['id']))
            row=db.execute('SELECT device,request_ref FROM owner_intents WHERE id=? AND anchor=? AND anchor_fp=? AND state IN (\'open\',\'claimed\') AND expires>?',
                           (data['id'],name,pin,now)).fetchone()
            require(row)
            db.execute('DELETE FROM owner_requests WHERE device=? AND anchor=? AND anchor_fp=? AND ref=?',(row[0],name,pin,row[1]))
            db.execute("UPDATE owner_intents SET state='cancelled' WHERE id=?",(data['id'],))
            return dict(cancelled=data['id'])
        require(path=='/owner/intent/claim' and set(data)=={'token','anchor','anchor_fingerprint','nonce'}
                and all(type(v) is str for v in data.values()) and re.fullmatch('[0-9a-f]{64}',data['token'])
                and re.fullmatch('[0-9a-f]{64}',data['anchor_fingerprint']) and MID.fullmatch(data['nonce']))
        ident=hashlib.sha256(data['token'].encode('ascii')).hexdigest()
        row=db.execute('SELECT anchor,anchor_fp,cohort,username,device,expires,state FROM owner_intents WHERE id=?',(ident,)).fetchone()
        require(row and row[0]==data['anchor'] and row[1]==data['anchor_fingerprint'] and row[4]==name
                and row[5]>now and row[6]=='open' and row[2]==self._owner_scope(row[0])
                and row[3]==self.account(row[0])[1])
        # Never overwrite another pending pairing. Claim is signed by the new
        # device's current key; owner_pair repeats pin/card/group eligibility.
        require(not db.execute('SELECT 1 FROM owner_requests WHERE device=? AND expires>?',(name,now)).fetchone())
        request=self._owner_pair(name,'/owner/request',dict(peer=row[0],peer_fp=row[1],fingerprint=pin),now)
        db.execute('UPDATE owner_requests SET expires=? WHERE device=? AND ref=?',(row[5],name,request['ref']))
        db.execute("UPDATE owner_intents SET state='claimed',claim_fp=?,claim_nonce=?,request_ref=? WHERE id=? AND state='open'",
                   (pin,data['nonce'],request['ref'],ident))
        return dict(id=ident,address=name,fingerprint=pin,anchor=row[0],expires=row[5],state='pending')

    def _owner_pending_rows(self, name, pin, now):
        # Same active permanent signer and cohort as approval; REF never leaves
        # the server through this discovery endpoint. A request is not authority.
        require(self.db.in_transaction)
        require(self.options.self_service if self.personal else self.options.pilot_owner_groups)
        require(self.box.settings(name)['enabled'])
        rows = self.db.execute('''SELECT r.device,r.device_fp,r.ref,r.expires,e.jwk,e.recipient,e.card
            FROM owner_requests r JOIN enrollment e ON e.name=r.device AND e.fp=r.device_fp
            WHERE r.anchor=? AND r.anchor_fp=? AND r.cohort IS ? AND r.expires>?
              AND e.card IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.name=r.device)
              AND NOT EXISTS (SELECT 1 FROM owner_devices o WHERE o.name=r.device)
            ORDER BY r.expires,r.device''',(name,pin,self._owner_scope(name),now)).fetchall()
        for device, fp, ref, expires, jwk, recipient, card in rows:
            if not self.box.settings(device)['enabled'] or not self.account(device)[1].startswith('auto-'):
                continue
            self._check_owner_card(device,fp,card,json.loads(jwk),recipient)
            yield dict(id=hashlib.sha256(ref.encode('ascii')).hexdigest(), address=device,
                       fingerprint=fp,expires=expires), ref

    def _owner_pending(self, name, pin, path, data, now):
        if path == '/owner/pending':
            require(type(data) is dict and set(data)=={'nonce'} and type(data['nonce']) is str
                    and MID.fullmatch(data['nonce']))
            items = [item for item,_ in self._owner_pending_rows(name,pin,now)]
            claims = dict(aud=self.namespace,address=name,fingerprint=pin,nonce=data['nonce'],pending=items)
            return dict(proof=sign(self.authority,'muninn-owner-pending+jws',claims))
        require(type(data) is dict and set(data)=={'id','peer','peer_fp','fingerprint','decision'}
                and all(type(v) is str for v in data.values()) and data['fingerprint']==pin
                and re.fullmatch('[0-9a-f]{64}',data['id']) and re.fullmatch('[0-9a-f]{64}',data['peer_fp'])
                and data['decision'] in ('approve','reject'))
        matches = [(item,ref) for item,ref in self._owner_pending_rows(name,pin,now)
                   if secrets.compare_digest(item['id'],data['id']) and item['address']==data['peer']
                   and item['fingerprint']==data['peer_fp']]
        require(len(matches)==1)
        item, ref = matches[0]
        if data['decision']=='approve':
            return self._owner_pair(name,'/owner/confirm',dict(peer=item['address'],
                peer_fp=item['fingerprint'],fingerprint=pin,ref=ref),now)
        used = self.db.execute('DELETE FROM owner_requests WHERE anchor=? AND anchor_fp=? AND device=? AND ref=?',
                              (name,pin,item['address'],ref))
        require(used.rowcount==1)
        self.db.execute("UPDATE owner_intents SET state='rejected' WHERE request_ref=? AND state='claimed'",(ref,))
        return dict(rejected=item['address'])

    def _owner_pair(self, name, path, data, now):
        # Called only after active-key RPC authentication and nonce admission,
        # under the same write lock as the final card checks and mesh creation.
        require(self.db.in_transaction)
        require(self.options.self_service if self.personal else self.options.pilot_owner_groups)
        request = path == '/owner/request'
        fields = {'peer','peer_fp','fingerprint'}
        require(type(data) is dict and set(data) == (fields if request else fields | {'ref'})
                and all(type(v) is str for v in data.values()))
        peer = data['peer']
        require(peer != name and self.addresses.fullmatch(peer))
        anchor, device = (peer,name) if request else (name,peer)
        pins = {name:data['fingerprint'], peer:data['peer_fp']}
        db = self.db
        signers = set()
        for address, pin in pins.items():
            row = db.execute('''SELECT jwk,recipient,card FROM enrollment WHERE name=? AND fp=? AND card IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM sessions WHERE name=?)''',(address,pin,address)).fetchone()
            require(row and self.box.settings(address)['enabled'])
            signing = json.loads(row[0])
            if request:  # Confirmation repeats both checks in _bind_owner under this lock.
                self._check_owner_card(address,pin,row[2],signing,row[1])
            signers.add(self.intros.quotas.signer(signing))
        require(len(signers) == 2)
        # Joining is directional. Never move a member or join two households.
        require(not db.execute('SELECT 1 FROM owner_devices WHERE name=?',(device,)).fetchone())
        require(self.account(device)[1].startswith('auto-'))
        scope = self._owner_scope(anchor)
        pair = (device,pins[device],anchor,pins[anchor],scope)
        db.execute('DELETE FROM owner_requests WHERE expires<=?',(now,))
        if request:
            require(not db.execute("SELECT 1 FROM owner_intents WHERE device=? AND expires>? AND state='claimed'",(device,now)).fetchone())
            ref = secrets.token_hex(32)
            db.execute('INSERT OR REPLACE INTO owner_requests VALUES(?,?,?,?,?,?,?)',(*pair,ref,now+600))
            return dict(ref=ref, expires=now+600)
        intent = db.execute('SELECT anchor,anchor_fp,cohort,username,device,claim_fp,expires,state FROM owner_intents WHERE request_ref=?',(data['ref'],)).fetchone()
        if intent:
            require(intent[:6]==(anchor,pins[anchor],scope,self.account(anchor)[1],device,pins[device])
                    and intent[6]>now and intent[7]=='claimed')
        used = db.execute('''DELETE FROM owner_requests WHERE device=? AND device_fp=? AND anchor=?
            AND anchor_fp=? AND cohort IS ? AND ref=?''',(*pair,data['ref']))
        require(used.rowcount == 1)
        self.intros.quotas.join_device(anchor,device)
        self._bind_owner({anchor:pins[anchor], device:pins[device]})
        if intent:
            db.execute("UPDATE owner_intents SET state='approved' WHERE request_ref=? AND state='claimed'",(data['ref'],))
        return dict(linked=device)

    def _bind_owner(self, confirmed):
        require(len(confirmed) >= 2)
        now = int(time.time())
        groups = set()
        anchor = next(iter(confirmed))
        for name, fp in confirmed.items():
            require(self.addresses.fullmatch(name))
            row = self.db.execute('''SELECT card,owner_fp,owner_jwk,expires,jwk,recipient FROM enrollment
                LEFT JOIN sessions USING(name) WHERE name=? AND fp=? AND card IS NOT NULL''',
                (name,fp)).fetchone()
            require(row and (row[1] is None or self.session_active(*row[1:4],fp,now)))
            self._check_owner_card(name,fp,row[0],json.loads(row[4]),row[5])
            old = self.db.execute('SELECT fp,cohort FROM owner_devices WHERE name=?',(name,)).fetchone()
            if old:
                require(old[0] == fp)
                groups.add(old[1])
                anchor = name
        # A pair must not silently bridge two previously independent households.
        require(len(groups) <= 1)
        joining = {n for n in confirmed if self.box.settings(n)['enabled']}
        self.intros.quotas.check_owner_group(anchor, joining, now)
        cohort = groups.pop() if groups else os.urandom(16).hex()
        for member in confirmed:
            root, username = self.account(member)
            if root != cohort:
                if member == anchor:
                    self.db.execute('UPDATE usernames SET root=? WHERE root=?',(cohort,root))
                else:
                    require(username.startswith('auto-'))
        self.db.executemany('INSERT OR IGNORE INTO owner_devices VALUES(?,?,?)',
                            [(name,fp,cohort) for name,fp in confirmed.items()])
        return self._mesh(next(iter(confirmed)), now, connect=True)

    def owner_members(self, name, now):
        members = self.active_cohort(name, now)
        return members if name in members else {}

    def active_cohort(self, name, now):
        rows = self.db.execute('''SELECT m.name,m.fp,e.card,s.owner_fp,s.owner_jwk,s.expires
            FROM owner_devices m JOIN enrollment e USING(name,fp) LEFT JOIN sessions s USING(name)
            WHERE m.cohort=(SELECT cohort FROM owner_devices WHERE name=?) AND e.card IS NOT NULL
            ORDER BY m.name''',(name,))
        members = {n:dict(address=n,fingerprint=fp,card=raw) for n,fp,raw,owner,key,expiry in rows
                   if (owner is None or self.session_active(owner,key,expiry,fp,now))
                   and self.box.settings(n)['enabled']}
        return members

    def _mesh(self, name, now, *, connect=False):
        members = self.active_cohort(name, now) if connect else self.owner_members(name, now)
        # A confirmed registration is enough. A read need only reconcile the
        # caller's own edges (e.g. after resuming a paused device).
        for r in members:
            for s in members if connect or r == name else (name,):
                if r != s and not self.box.approved(r,s):
                    self.box.approve(r,s)
                    self.db.execute('INSERT OR IGNORE INTO owner_edges VALUES(?,?)',(r,s))
        return [peer for n,peer in members.items() if n != name] if name in members else []

    def _available(self, name, now, *, reserved_fp=None):
        from bird_delegation import address_reserved
        require(not address_reserved(self,name))
        # Only completion of the existing enrollment may use its reservation.
        require(not self.db.execute('SELECT 1 FROM enrollment WHERE name=? AND fp IS NOT ?',
                                    (name, reserved_fp)).fetchone())
        # A later claim can outlive its original transfer's enrollment row.
        require(not self.db.execute('''SELECT 1 FROM introductions i JOIN links l ON l.id=i.link
            WHERE i.guest=? AND i.stage='pending' AND l.expires>? AND i.fp IS NOT ?''',
            (name, now, reserved_fp)).fetchone())

    def activate(self, fp, *, session_link=None, managed=False, account=None):
        db = self.db
        reserved = db.execute('SELECT link FROM session_requests WHERE fp=?',(fp,)).fetchone()
        require(reserved == ((session_link,) if session_link else None))
        row = db.execute('SELECT name,jwk,recipient,card,created FROM enrollment WHERE fp=?',(fp,)).fetchone()
        require(row is not None)
        name,key,recipient,card,created = row
        if card:
            return name
        from device_unregister import fresh
        fresh(self,json.loads(key),recipient)
        require(created > time.time()-3600)
        self.intros.quotas.enroll(name, json.loads(key), account)
        if self.personal:
            now = int(time.time())
            self._available(name, now, reserved_fp=fp)
            if not managed:
                # Invited and independent personal cards share one issuance budget.
                self._charge_issue(now)
        inspect_body(age('age','-r',recipient))
        fields = dict(address=name, recipient=recipient, signing=json.loads(key),
                      routes=[dict(kind='relay',target='local',priority=10)])
        if self.namespace != DEFAULT_ORIGIN:
            fields['aud'] = self.namespace
        card = sign(self.authority, 'postbox-card+jws', fields)
        db.execute('UPDATE enrollment SET card=? WHERE fp=?',(card,fp))
        db.execute("INSERT OR IGNORE INTO policies VALUES(?, 'requests')",(name,))
        return name

    def _charge_issue(self, now):
        # Called inside the issuance transaction. Pilot approvals retain their
        # existing budget even if anonymous registrations exhaust this window.
        table = 'self_service_issues' if self.personal else 'pilot_issues'
        self.db.execute(f'DELETE FROM {table} WHERE created<=?', (now-60,))
        require(self.db.execute(f'SELECT count(*) FROM {table}').fetchone()[0] < self.MAX_ISSUES)
        self.db.execute(f'INSERT INTO {table} VALUES(?)', (now,))

    def _issue(self, name, key, canonical, path, data, row, now):
        enabled = self.options.self_service if self.personal else self.options.pilot_issuance
        if self.challenges is None or not enabled:
            raise ValueError('independent issuance disabled')
        challenge = path == '/issue/challenge'
        require(type(data) is dict and set(data) == ({'recipient'} if challenge else {'recipient','nonce'}))
        recipient = data['recipient']
        from device_unregister import fresh
        if not row:fresh(self,key,recipient)
        require(re.fullmatch('age1pq1[a-z0-9]{100,3000}', recipient))
        db = self.db
        if row:
            require(row[:2] == (canonical, recipient))
        else:
            # Even this very device may not turn a pending invitation into a card.
            self._available(name, now)
        fp = fingerprint(name, key, recipient)
        purpose = json.dumps(['issue', self.namespace, fp])
        result = dict(fingerprint=fp, issuer=self.authority.export_public(as_dict=True))
        if challenge:
            nonce = self.challenges.create(name, purpose, now)
            require(db.execute('SELECT count(*) FROM owner_challenges').fetchone()[0] <= self.MAX_CHALLENGES)
            return dict(result, nonce=nonce)
        self.challenges.consume(name, purpose, data['nonce'], now)
        if row:
            return dict(result, active=True, card=row[2])
        if not self.personal:
            self._charge_issue(now)
        db.execute('INSERT INTO enrollment VALUES(?,?,?,?,?,NULL)', (fp,name,canonical,recipient,now))
        self.activate(fp)
        card, = db.execute('SELECT card FROM enrollment WHERE fp=?', (fp,)).fetchone()
        return dict(result, active=True, card=card)

    def session_enabled(self, owner, manager, fp):
        if manager is None:
            return self.personal and owner == fp
        return owner in self.options.session_owners

    def session_active(self, owner, manager, expires, fp, now):
        return self.session_enabled(owner, manager, fp) and now < expires

    def _lease(self, name, fp, expires, path, data, now):
        # Current RPC signature, live session and nonce were verified under
        # this write lock. Card and envelope keys never move during renewal.
        db = self.db
        lease = db.execute('SELECT started,auth FROM session_leases WHERE fp=?', (fp,)).fetchone()
        require(lease and now < expires <= lease[0]+MAX_SESSION)
        started, auth = lease
        limit = started+MAX_SESSION
        if path == '/session/renew':
            require(type(data) is dict and set(data)=={'key','proof'} and expires < limit
                    and (not auth or now >= expires-LEASE//2))
            key = public(data['key'])
            claims = verified(parse(data['proof'], RENEW), key)
            require(claims == dict(address=name, aud=self.namespace, fingerprint=fp, expires=expires))
            signer = self.intros.quotas.signer(data['key'])
            require(not db.execute('SELECT 1 FROM quota_keys WHERE signer=?', (signer,)).fetchone())
            require(db.execute('INSERT OR IGNORE INTO lease_keys VALUES(?)', (signer,)).rowcount == 1)
            auth = json.dumps(data['key'], sort_keys=True)
            expires = min(limit, (now if lease[1] else started)+LEASE)
            require(int(time.time()) < claims['expires'] < expires)
            db.execute('UPDATE session_leases SET auth=? WHERE fp=?', (auth,fp))
            db.execute('INSERT OR REPLACE INTO progress_renewals VALUES(?,?)',(fp,now))
            db.execute('UPDATE sessions SET expires=? WHERE name=?', (expires,name))
        else:
            require(data is None)
        return dict(fingerprint=fp, expires=expires, limit=limit, state=session_state(expires, now),
                    key=json.loads(auth) if auth else None)

    def _revoke(self, name, pin, data, now):
        require(type(data) is dict and set(data)=={'address','fingerprint'})
        target, fp = data['address'], data['fingerprint']
        require(self.db.execute('''SELECT 1 FROM session_leases l JOIN enrollment e USING(fp)
            WHERE l.inviter=? AND l.inviter_fp=? AND e.name=? AND e.fp=? AND e.card IS NOT NULL''',
            (name,pin,target,fp)).fetchone())
        # Never wait for queued ciphertext or delete mail on forced closure.
        require(self.db.execute('UPDATE sessions SET expires=0 WHERE name=?', (target,)).rowcount==1)
        self.db.execute('UPDATE links SET expires=? WHERE owner=? AND pin=? AND expires>?',
                        (now,target,fp,now))
        return dict(closed=True)

    def dispatch(self, packet):
        # Older mailbox helpers open their own transactions. Serialize the
        # generation check through the final mailbox write across relay workers,
        # so a concurrent unregister cannot leave post-removal stale delivery.
        fd=os.open(self.rpc_lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            return self._dispatch(packet)

    def _dispatch(self, packet):
        require(set(packet)=={'key','proof'})
        key = public(packet['key'])
        p = verified(parse(packet['proof'],TYPE),key)
        now = int(time.time())
        require(set(p)=={'iss','aud','iat','jti','path','data'} and p['aud']==self.options.origin
                and type(p['iat']) is int and p['iat']<=now+30 and MID.fullmatch(p['jti']))
        name,path,data = p['iss'],p['path'],p['data']
        # Creation also covers cards. Enforce the exact window on the verified link kind.
        require(now-p['iat'] < INVITE_SIGNATURE_TTL if path == '/intro/create' else now-p['iat'] <= 90)
        require(self.options.namespace == self.namespace and self.addresses.fullmatch(name)
                and isinstance(path,str))
        canonical = json.dumps(key.export_public(as_dict=True),sort_keys=True)
        with self.db as db:
            db.execute('DELETE FROM seen WHERE expiry<?',(now,))
            now = int(time.time())  # Recheck expiry after acquiring the write lock.
            db.execute('DELETE FROM enrollment WHERE card IS NULL AND created<?',(now-3600,))
            db.execute('''DELETE FROM session_requests WHERE fp NOT IN (SELECT fp FROM enrollment)
                AND link NOT IN (SELECT r.link FROM session_reentries r JOIN links l ON l.id=r.link)''')
            db.execute('DELETE FROM invite_registrations WHERE fp NOT IN (SELECT fp FROM enrollment WHERE card IS NULL)')
            row = db.execute('SELECT jwk,recipient,card,fp FROM enrollment WHERE name=? AND card IS NOT NULL',(name,)).fetchone()
            from bird_delegation import address_reserved, dispatch as bird_dispatch, purge as bird_purge, signer_reserved
            bird_purge(self,now)
            if path.startswith('/delegation/'):
                require(db.execute('INSERT OR IGNORE INTO seen VALUES(?,?)',(p['jti'],now+150)).rowcount==1)
                return bird_dispatch(self,name,packet['key'],canonical,path,data,now)
            require(not address_reserved(self,name))
            require(not signer_reserved(self,packet['key']))
            if not row:
                signer=self.intros.quotas.signer(packet['key'])
                require(not db.execute('SELECT 1 FROM unregistered_keys WHERE signer=? UNION ALL '
                    'SELECT 1 FROM unregister_retired_auth WHERE signer=?',(signer,signer)).fetchone())
            session = db.execute('SELECT owner_fp,owner_jwk,expires FROM sessions WHERE name=?',(name,)).fetchone()
            if path in ('/issue/challenge','/issue'):
                require(not session and db.execute('INSERT OR IGNORE INTO seen VALUES(?,?)',
                                                   (p['jti'],now+150)).rowcount==1)
                return self._issue(name, packet['key'], canonical, path, data, row, now)
            if path in ('/session/state','/session/start') or (path == '/session/revoke'
                    and session and canonical == session[1] and type(data) is dict and set(data)=={'fingerprint'}):
                from session_device import control
                require(row and db.execute('INSERT OR IGNORE INTO seen VALUES(?,?)',(p['jti'],now+150)).rowcount==1)
                return control(self, name, canonical, session, path, data, now)
            expected = row[0] if row else None
            if session:
                if now >= session[2] and session[2] and path in ('/replace','/intro/claim'):
                    require(db.execute('INSERT OR IGNORE INTO seen VALUES(?,?)',(p['jti'],now+150)).rowcount==1)
                    if path == '/intro/claim':
                        require(db.execute('''SELECT 1 FROM session_reentries WHERE fp=? AND previous=?
                            AND name=? AND jwk=?''', (data['fingerprint'],row[3],name,canonical)).fetchone())
                        return self.intros.claim(name, canonical, data, packet, now)
                    if 'session' not in data:
                        raise EnrollmentError('session_expired')
                    require(set(data)=={'ticket','recipient','session'} and
                            re.fullmatch('age1pq1[a-z0-9]{100,3000}',data['recipient']))
                    fp = fingerprint(name, packet['key'], data['recipient'])
                    self.intros.reserve_session(name, fp, data['session'], now,
                                                candidate=(canonical, data['recipient'], row[3]))
                    return dict(fingerprint=fp, active=False, issuer=self.authority.export_public(as_dict=True),
                                transfer=self.handshake.transfer(name,data['ticket'],fp))
                require(row and self.session_enabled(session[0], session[1], row[3])
                        and path != '/device/handoff')
                auth = db.execute('SELECT auth FROM session_leases WHERE fp=?', (row[3],)).fetchone()
                if auth and auth[0]:
                    expected = auth[0]
                if session[1] is not None and path.startswith('/intro/'):
                    require(path in ('/intro/claim','/intro/send','/intro/finish'))
                    pending = db.execute('SELECT link FROM session_requests JOIN enrollment USING(fp) '
                                         'WHERE name=? AND card IS NOT NULL',(name,)).fetchone()
                    require(pending and (path == '/intro/claim' or pending[0] == data['id']))
            require((row and expected==canonical and path!='/replace') or
                    (not row and path in ('/register','/replace','/intro/claim')))
            require(db.execute('INSERT OR IGNORE INTO seen VALUES(?,?)',(p['jti'],now+150)).rowcount==1)
            if session and now >= session[2]:
                # Only the current RPC signer may learn that this lease ended.
                db.commit()  # Consume its nonce even on this diagnostic response.
                raise SessionExpired()
            if path in ('/device/unregister/preview','/device/unregister','/device/unregister/notices','/device/unregister/ack'):
                require(row)
                from device_unregister import dispatch
                return dispatch(self,name,row[3],path,data,now)
            if path == '/client/update':
                require(row)
                from client_updates import snapshot
                return snapshot(self,name,row[3],data,now)
            if path == '/connection/progress':
                require(row)
                from connection_progress import snapshot
                return snapshot(self,name,row[3],session,data,now)
            if path in ('/session/lease','/session/renew'):
                require(session)
                return self._lease(name,row[3],session[2],path,data,now)
            if path in ('/owner/intent/create','/owner/intent/list','/owner/intent/cancel','/owner/intent/claim'):
                require(not session and row)
                return self._owner_intent(name,row[3],path,data,now)
            if path in ('/owner/pending','/owner/decision'):
                require(not session and row)
                return self._owner_pending(name,row[3],path,data,now)
            if path in ('/owner/request','/owner/confirm'):
                return self._owner_pair(name,path,data,now)
            if path == '/contacts/owner':
                require(type(data) is dict and set(data)=={'nonce'} and MID.fullmatch(data['nonce']))
                claims = dict(aud=self.namespace, address=name, fingerprint=row[3], nonce=data['nonce'],
                              peers=self._mesh(name,now))
                return dict(proof=sign(self.authority,'muninn-contacts+jws',claims),
                            connections=dict(own=len(claims['peers']),external=len(self.intros.quotas.connections(name))))
            if path.startswith('/users/'):
                require(not session)
                return self._users(name,row[3],path,data,now)
            if path == '/contact/accept':
                require(type(data) is dict and set(data)=={'sender'})
                return self.accept_contact(name,data['sender'],now)
            if path == '/session/revoke':
                return self._revoke(name,row[3],data,now)
            if path == '/session/end':
                require(session and data is None and not db.execute(
                    'SELECT 1 FROM envelopes WHERE retired=0 AND body IS NOT NULL AND expires>? AND (sender=? OR recipient=?)',
                    (now,name,name)).fetchone())
                db.execute('UPDATE sessions SET expires=? WHERE name=?',(now,name))
                if session[1] is None:
                    # Close this device's links and its own first exchange, not
                    # the independent leases it already approved.
                    db.execute('''UPDATE links SET expires=? WHERE expires>? AND
                        ((owner=? AND pin=?) OR id IN (SELECT link FROM session_requests WHERE fp=?))''',
                        (now,now,name,row[3],row[3]))
                return dict(closed=True)
            if path.startswith('/intro/'):
                if path == '/intro/create' and type(data) is dict and 'auth' in data:
                    require(session and data['auth']==packet['key'])
                    data = data.copy()
                    data.pop('auth')
                return self.intros.dispatch(name,row[0] if session else canonical,p,data,packet,now)
            if path=='/device/handoff':
                require(self.options.device_handoff is True and type(data) is dict
                        and set(data)=={'offer','consent'})
                from device_transition import _apply
                return dict(card=_apply(self,data['offer'],data['consent'],sender=name))
            if path in ('/register','/replace'):
                fields = {'recipient','ticket'} if path=='/replace' else {'recipient'}
                if path == '/replace' and 'session' in data:
                    fields.add('session')
                elif 'invitation' in data:
                    fields.add('invitation')
                require(set(data) == fields)
                recipient = data['recipient']
                require(re.fullmatch('age1pq1[a-z0-9]{100,3000}',recipient))
                from device_unregister import fresh
                if not row:fresh(self,packet['key'],recipient)
                require(not row or row[1]==recipient)
                fp = row[3] if row else fingerprint(name,packet['key'],recipient)
                if self.personal and not db.execute('SELECT 1 FROM enrollment WHERE fp=?', (fp,)).fetchone():
                    self._available(name, now)
                response = dict(fingerprint=fp,active=bool(row),issuer=self.authority.export_public(as_dict=True))
                if 'invitation' in data:
                    require(not row)
                    self.intros.note_registration(name, fp, data['invitation'], now, path)
                if path=='/replace':
                    if 'session' in data:
                        self.intros.reserve_session(name,fp,data['session'],now)
                    response['transfer'] = self.handshake.transfer(name,data['ticket'],fp)
                    db.execute('DELETE FROM transferred WHERE expires<=?', (now,))
                    if 'session' not in data:
                        db.execute('INSERT OR REPLACE INTO transferred VALUES(?,?)', (fp,now+3600))
                if not row:
                    require(db.execute('SELECT count(*) FROM enrollment WHERE card IS NULL').fetchone()[0]<512)
                    db.execute('INSERT OR IGNORE INTO enrollment VALUES(?,?,?,?,?,NULL)',(fp,name,canonical,recipient,now))
                    state = db.execute('''SELECT i.stage FROM introductions i JOIN links l ON i.link=l.id
                        WHERE i.fp=? AND l.expires>? LIMIT 1''', (fp,now)).fetchone()
                    response['stage'] = state[0] if state else 'registered'
                return response
        self.box.purge(now=now)
        self.box.check_starts(now=now)
        self.devices = {}
        sessions = {}
        for address,card,fp,owner,manager,expires in self.db.execute(
                'SELECT name,card,fp,owner_fp,owner_jwk,expires FROM enrollment LEFT JOIN sessions USING(name) WHERE card IS NOT NULL'):
            if owner is not None:
                if not self.session_enabled(owner,manager,fp):
                    continue
                sessions[address] = expires
                if now >= expires:
                    continue
            self.devices[address] = dict(card=card)
        ctx = object.__new__(Handler)
        ctx.path = path
        ctx.server = cast(Any, self)
        peer = None
        if data is None and path.startswith('/card/'):
            peer = path.removeprefix('/card/')
        elif path == '/envelopes' and type(data) is dict:
            peer = data.get('recipient')
        if isinstance(peer, str) and self.addresses.fullmatch(peer) and peer not in self.devices:
            expired = self.db.execute('''SELECT 1 FROM sessions s JOIN contact_state c ON c.recipient=s.name
                WHERE s.name=? AND c.sender=? AND s.expires<=?''', (peer,name,now)).fetchone()
            raise PeerUnavailable('peer_session_expired' if expired else 'peer_unavailable')

        if data is None:
            require(path in ('/inbox','/wake','/alerts') or path.startswith(('/card/','/status/')))
            result = Handler.get(ctx,name,now)
            if path == '/inbox' and result:
                members = self.owner_members(name, now)
                for item in result:
                    if item['sender'] in members:
                        item['owner_hint'] = True  # lookup hint, never evidence
            if path == '/wake' and not result['wake']:
                if db.execute('SELECT 1 FROM unregister_notices WHERE recipient=? AND recipient_fp=(SELECT fp FROM enrollment WHERE name=? AND card IS NOT NULL)',(name,name)).fetchone():
                    return {'wake': True}
                # Preserve request verification, retirement and ACK semantics.
                # A newly verified peer can wake a previously stalled session.
                senders = db.execute('''SELECT DISTINCT e.sender FROM envelopes e
                    JOIN owner_devices a ON a.name=e.recipient JOIN owner_devices b
                    ON b.name=e.sender AND b.cohort=a.cohort
                    WHERE e.recipient=? AND e.pending=1 AND e.retired=0
                    AND e.body IS NOT NULL AND e.expires>?''',(name,now))
                result['wake'] = self.box.settings(name)['enabled'] and any(
                    s in self.devices and self.box.settings(s)['enabled'] and self.box.approved(name,s)
                    for s, in senders)
            if path.startswith('/status/') and result['status'] != 'unknown':
                # Never infer a peer from an unscoped MID or replace delivery status.
                row = self.db.execute('SELECT recipient FROM envelopes WHERE sender=? AND mid=?',
                                      (name, path.removeprefix('/status/'))).fetchone()
                if row:
                    peer = row[0]
        else:
            require(path in ('/policy','/task/accept','/task/start','/alert-ack','/ack','/envelopes',
                             '/chunks/have','/chunks/put','/chunks/get'))
            result = Handler.post(ctx,name,data,now)
        # Legacy clients require exactly {accepted: MID}; display the hints
        # from the already authenticated pre-send card instead.
        if peer is not None and path != '/envelopes':
            for field, address in (('own_session',name), ('peer_session',peer)):
                if field == 'peer_session' and path.startswith('/card/') and not self.box.approved(peer,name):
                    continue
                if address in sessions and not (field == 'peer_session' and peer == name):
                    expires = sessions[address]
                    result[field] = dict(state=session_state(expires,now), expires=expires)
        return result


def create_app(*, service=None):
    if service is None:
        options = Options.from_file(Path(__file__).resolve().with_name('onboarding.json'))
        service = Directory(Path(os.environ['MUNINN_RELAY']), options)
    async def app(scope,receive,send):
        status = 403
        result = {'error':'unauthorized or invalid request'}
        try:
            require(scope['type']=='http' and not scope['query_string'])
            if scope['method']=='GET' and scope['path']=='/health':
                service.db.execute('SELECT 1')
                result = dict(service='muninn',version=1)
            else:
                checking = scope['path']=='/v1/username-availability'
                require(scope['method']=='POST' and (checking or scope['path'] in (
                    '/v1/rpc','/v1/hello','/v1/progress','/v1/resolve')))
                resolving = scope['path']=='/v1/resolve'
                if resolving:
                    service.intros.lookups.charge((scope.get('client') or ('unknown',))[0], time.monotonic())
                body = bytearray()
                while True:
                    ev = await receive()
                    require(ev['type']=='http.request')
                    body.extend(ev.get('body',b''))
                    require(len(body)<=(256 if resolving or checking else 135000))
                    if not ev.get('more_body'):
                        break
                if checking:
                    result = service.username_availability(body)
                elif resolving:
                    result = service.intros.resolve(json.loads(body), int(time.time()))
                elif scope['path']=='/v1/progress':
                    require(len(body)<=2048)
                    result = service.intros.progress(json.loads(body),int(time.time()))
                elif scope['path']=='/v1/hello':
                    require(len(body)<=512)
                    result = service.handshake.begin(json.loads(body))
                else:
                    result = service.dispatch(json.loads(body))
            status = 200
        except QuotaReached as exc:
            status, result = 409, exc.result
        except TooManyLookups:
            status, result = 429, {'error':'too many attempts'}
        except EnrollmentError as exc:
            result = {'error':exc.code}
        except ContactDenied as exc:
            status, result = exc.status, exc.result
        except PeerUnavailable as exc:
            code, = exc.args
            status, result = (410 if code == 'peer_session_expired' else 404), dict(error=code)
        except SessionExpired as exc:
            status, result = 410, {'error': exc.code}
        except Exception as exc:
            if isinstance(exc,(sqlite3.OperationalError,OSError)):
                status,result = 503,{'error':'temporarily unavailable'}
        await send(dict(type='http.response.start',status=status,headers=[(b'content-type',b'application/json'),(b'cache-control',b'no-store')]))
        await send(dict(type='http.response.body',body=json.dumps(result).encode()))
    return app


if __name__=='__main__':
    import sys
    os.umask(0o077)
    root=Path(os.environ['MUNINN_RELAY'])
    directory=Directory(root,Options.from_file(Path(__file__).resolve().with_name('onboarding.json')))
    if sys.argv[1:]==['pending']:
        for address,fp in directory.db.execute('SELECT name,fp FROM enrollment WHERE card IS NULL'):
            print(address,fp)
    elif len(sys.argv) in (3,4) and sys.argv[1]=='approve':
        print(directory.approve(sys.argv[2],owner_pin=sys.argv[3] if len(sys.argv)==4 else None))
    elif len(sys.argv)>=4 and sys.argv[1]=='bind-owner':
        pins = dict(item.split('=',1) for item in sys.argv[2:])
        require(len(pins)==len(sys.argv)-2)
        directory.bind_owner(pins)
        print('verified owner contacts:',len(pins))
    else:
        raise SystemExit('pending, approve PUBLIC_FINGERPRINT [EXISTING_OWNER_FINGERPRINT], or bind-owner ADDRESS=FP ADDRESS=FP ...')
