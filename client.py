"""Local device. Only explicit calls send, accept or reveal stored content."""
import base64
import http.client
import json
import re
import secrets
import ssl
import time

from jwcrypto import jwk

import attachments
import poppy_fixture as poppy
from device_storage import DeviceVault, StorageError, device_cipher, memory_fd
from envelope import ADDRESS, MAX_TEXT, MID, check_card, public, require, seal, unseal
from lab import HOST, read
from network import fingerprint
from spool import Spool
from envelope import ordered_routes
from transport import SelfHostedRelay, select_transport


# A public client has no authority to release delegated results. Keep the
# same positive list for new events and durable retries from other builds.
PUBLIC_PHASES = ('accepted', 'started', 'failed', 'confirm', 'held')


class Rejected(ValueError):
    pass


def session_hints(info):
    hints = {}
    for field in ('own_session', 'peer_session'):
        if field in info:
            hint = info[field]
            require(type(hint) is dict and set(hint) == {'state', 'expires'}
                    and hint['state'] in ('active', 'approaching')
                    and type(hint['expires']) is int and hint['expires'] > 0)
            hints[field] = hint
    return hints


class WakeAdapter:
    """Reuse one adapter for serial polls. The callback receives no payload."""

    def __init__(self, port, tls):
        self.port = port
        self.tls = tls
        self._tag = '""'

    def _get(self):
        conn = http.client.HTTPSConnection(HOST, self.port, context=self.tls, timeout=5)
        try:
            conn.request('GET', '/wake', headers={'If-None-Match': self._tag})
            response = conn.getresponse()
            if response.status in (502, 503, 504):
                raise ConnectionError('wake temporarily unavailable')
            if response.status not in (204, 304):
                raise Rejected(f'wake rejected ({response.status})')
            tag = response.getheader('ETag')
            if not (tag and len(tag) == 34 and tag[0] == tag[-1] == '"'
                    and MID.fullmatch(tag[1:-1])):
                raise Rejected('invalid wake ETag')
            return response.status, tag
        finally:
            conn.close()

    def poll(self, emit):
        # Only retry transport failures, never the callback itself.
        for attempt in range(3):
            try:
                status, tag = self._get()
                break
            except (TimeoutError, ConnectionError, http.client.IncompleteRead):
                if attempt == 2:
                    raise
                time.sleep(0.25 * (2 ** attempt))
        if status == 204 and tag != self._tag:
            emit()
        self._tag = tag


class Device:
    def __init__(self, folder, port):
        self.folder = folder
        self.address = folder.name
        self.port = port
        self.origin = f'https://{HOST}:{port}'
        self.vault = DeviceVault(folder, device_cipher())
        self.issuer = public(read(folder / 'issuer.json'))
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.tls.load_verify_locations(cafile=folder / 'ca.pem')
        with memory_fd(self.vault.read_key('tls.key')) as fd:
            self.tls.load_cert_chain(folder / 'cert.pem', f'/proc/self/fd/{fd}')
        self.db = self._open_database()
        self.transports = {'local': SelfHostedRelay(lambda *args, **kw: self.api(*args, **kw))}

    def _open_database(self):
        db = self.vault.open_database()
        try:
            db.execute('''CREATE TABLE IF NOT EXISTS reply_events (
                peer TEXT NOT NULL, parent TEXT NOT NULL, phase TEXT NOT NULL,
                outbound TEXT NOT NULL UNIQUE, PRIMARY KEY(peer,parent,phase))''')
            # One terminal per message, not per goal. WorkQueue survives these events.
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_terminal ON reply_events(peer,parent) "
                       "WHERE phase NOT IN ('accepted','started')")
            db.execute('''CREATE TABLE IF NOT EXISTS received_evidence (
                sender TEXT NOT NULL, mid TEXT NOT NULL, proof BLOB NOT NULL, PRIMARY KEY(sender,mid))''')
            db.execute('CREATE TABLE IF NOT EXISTS retired_received(sender TEXT,mid TEXT,PRIMARY KEY(sender,mid))')
            db.execute('CREATE TABLE IF NOT EXISTS reply_policy (scope TEXT PRIMARY KEY, mode TEXT NOT NULL)')
            db.execute('''CREATE TRIGGER IF NOT EXISTS reset_peer_reply AFTER UPDATE OF card ON contacts
                WHEN OLD.card <> NEW.card BEGIN DELETE FROM reply_policy WHERE scope=OLD.address; END''')
            db.execute('''CREATE TABLE IF NOT EXISTS reply_inputs (
                sender TEXT, mid TEXT, mode TEXT NOT NULL, PRIMARY KEY(sender,mid))''')
            db.execute('CREATE TABLE IF NOT EXISTS outgoing_parts (mid TEXT, part INTEGER, body BLOB, PRIMARY KEY(mid,part))')
            db.execute('''CREATE TABLE IF NOT EXISTS incoming_parts (
                sender TEXT, mid TEXT, part INTEGER, body BLOB, PRIMARY KEY(sender,mid,part))''')
            db.execute('CREATE TABLE IF NOT EXISTS files (sender TEXT, mid TEXT, meta BLOB, PRIMARY KEY(sender,mid))')
            db.execute('CREATE TABLE IF NOT EXISTS app_sends (id TEXT PRIMARY KEY, mid TEXT UNIQUE, binding BLOB)')
            db.execute('CREATE TABLE IF NOT EXISTS one_shot_sends (mid TEXT PRIMARY KEY)')
            return db
        except Exception:
            db.close()
            raise

    def close(self):
        self.db.close()

    def api(self, path, payload=None, headers=None, *, before_post=None):
        conn = http.client.HTTPSConnection(HOST, self.port, context=self.tls, timeout=10)
        try:
            if payload is None:
                conn.request('GET', path)
            else:
                if before_post is not None:
                    before_post()
                conn.request('POST', path, json.dumps(payload).encode(),
                             {'Content-Type': 'application/json', **(headers or {})})
            response = conn.getresponse()
            if response.status != 200:
                raise Rejected(f'relay rejected request ({response.status})')
            return json.loads(response.read())
        finally:
            conn.close()

    def check_owner(self):
        fixture = json.loads(self.vault.read_key('poppy.key'))
        return self.api(poppy.CHECK, {}, poppy.headers(fixture, self.origin))

    def card(self, address):
        require(ADDRESS.fullmatch(address) and address != self.address)
        row = self.db.execute('SELECT card FROM contacts WHERE address=?', (address,)).fetchone()
        raw = row['card'] if row else self.api('/card/' + address)['card']
        return raw, check_card(raw, self.issuer, address)

    def set_policy(self, mode):
        return self.api('/policy', {'mode': mode})

    def address_card(self, address):
        require(ADDRESS.fullmatch(address) and address != self.address)
        info = self.api('/card/' + address)
        check_card(info['card'], self.issuer, address)
        pinned = self.db.execute('SELECT card FROM contacts WHERE address=?', (address,)).fetchone()
        require(not pinned or pinned['card'] == info['card'])
        require(info['first_contact'] in ('open', 'requests', 'contacts'))
        return dict(identity=address, verified=True, first_contact=info['first_contact'], **session_hints(info))

    @staticmethod
    def check_pending_text(text):
        require(not re.search(r'(?i)(?:[a-z][a-z0-9+.-]*://|\b(?:data|file|mailto|attachment):|www\.|//|\b[\w-]+\.[a-z]{2,}\b)', text))

    def remember(self, address, raw, approved):
        self.db.execute('INSERT OR IGNORE INTO contacts VALUES(?,?,?)', (address, raw, approved))
        row = self.db.execute('SELECT card,approved FROM contacts WHERE address=?', (address,)).fetchone()
        require(row['card'] == raw)
        if approved and not row['approved']:
            raise ValueError('accept the pending contact first')

    def accept(self, address):
        with self.db:
            require(self.db.execute('UPDATE contacts SET approved=1 WHERE address=?',
                                    (address,)).rowcount == 1)
            return self.api('/contact/accept', {'sender': address})

    def contacts(self):
        return [{'address': row['address'], 'state': 'accepted' if row['approved'] else 'pending'}
                for row in self.db.execute('SELECT address,approved FROM contacts ORDER BY address')]

    def send(self, recipient, text, reply_to=None, *, phase=None, attachment=None, app_key=None,
             before_post=None):
        if not 0 < len(text.encode()) <= MAX_TEXT:
            raise attachments.FileError('본문은 UTF-8 1~8192바이트입니다. 긴 글은 TXT로 첨부하세요.')
        if attachment is not None:
            require(phase is None)
            require(ADDRESS.fullmatch(recipient) and recipient!=self.address)
            if not self.api('/card/'+recipient)['approved']:
                raise attachments.FileError('상대가 연락처를 수락한 후 첨부할 수 있습니다.')
        if before_post is not None:
            require(callable(before_post) and app_key is not None and reply_to is not None
                    and attachment is None and phase is None)
        binding=b''
        if app_key is not None:
            require(phase is None and MID.fullmatch(app_key))
            meta=attachments.validate(*attachment) if attachment else None
            binding=json.dumps([recipient,text,reply_to,meta],sort_keys=True).encode()
            old=self.db.execute('SELECT mid,binding FROM app_sends WHERE id=?',(app_key,)).fetchone()
            if old:
                require(before_post is None)  # a guarded send only owns its fresh envelope
                if self.vault.decrypt(old['binding'],'app',app_key,old['mid'])!=binding:
                    raise attachments.FileError('KEY가 다른 발송 내용에 이미 사용되었습니다. 새 편지나 답장에는 새 KEY를 사용하세요.')
                return self.retry(old['mid'])
        if phase is not None:
            require(phase in PUBLIC_PHASES)
            require(reply_to is not None and MID.fullmatch(reply_to) and text.strip())
            event = recipient, reply_to, phase
            old = self.db.execute('SELECT outbound FROM reply_events WHERE peer=? AND parent=? AND phase=?',
                                  event).fetchone()
            if old:
                row = self._sent(old['outbound'])
                # Even terminal retries require the exact original stdin, not a regenerated answer.
                require((row['recipient'], row['reply_to'], row['text']) == (recipient, reply_to, text))
                if row['state'] == 'queued':
                    return self.retry(row['mid'])
                require(row['state'] == 'accepted')
                return {'accepted': row['mid']}
        with self.db:
            mid = self._queue(recipient, text, reply_to, attachment)
            if app_key is not None:
                self.db.execute('INSERT INTO app_sends VALUES(?,?,?)',
                                (app_key,mid,self.vault.encrypt(binding,'app',app_key,mid)))
            if before_post is not None:
                # Persist the retry prohibition atomically, even across a crash before I/O.
                self.db.execute('INSERT INTO one_shot_sends VALUES(?)', (mid,))
                # Also deny legacy queued-envelope retries and avoid an ordinary pending send.
                self.db.execute("UPDATE sent SET state='guarded' WHERE mid=?", (mid,))
            if phase is not None:
                # A terminal conflict must also roll back the queued envelope.
                inserted = self.db.execute('INSERT INTO reply_events VALUES(?,?,?,?) ON CONFLICT DO NOTHING',
                                           (*event, mid))
                require(inserted.rowcount == 1)
        if before_post is not None:
            return self._deliver(mid, before_post)
        return self.retry(mid)

    def _queue(self, recipient, text, reply_to, attachment=None):
        """Insert the sealed reply in the caller's transaction, without posting it."""
        raw, card = self.card(recipient)
        if reply_to is not None:
            require(self.db.execute('SELECT 1 FROM received WHERE sender=? AND mid=? AND NOT EXISTS '
                                    '(SELECT 1 FROM retired_received r WHERE r.sender=received.sender AND r.mid=received.mid)',
                                    (recipient, reply_to)).fetchone())
        mid = secrets.token_hex(16)
        message = dict(sender=self.address, recipient=recipient, mid=mid, text=text, reply_to=reply_to)
        if attachment is not None:
            message['attachment']=attachments.prepare(self.db,mid,card['recipient'],attachment)
        signing = jwk.JWK(**json.loads(self.vault.read_key('signing.key')))
        body = seal(signing, card, message)
        created = int(time.time())
        context = mid, recipient, reply_to, created
        stored_text = self.vault.encrypt(text.encode(), 'sent.text', *context)
        stored_body = self.vault.encrypt(body, 'sent.body', *context)
        self.remember(recipient, raw, True)
        self.db.execute('INSERT INTO sent VALUES(?,?,?,?,?,?,?)',
                        (mid, recipient, reply_to, stored_text, stored_body, created, 'queued'))
        return mid

    def event_status(self, peer, parent):
        result = self.db.execute('''SELECT phase,mid,state,created FROM reply_events JOIN sent ON outbound=mid
            WHERE peer=? AND parent=? AND recipient=peer AND reply_to=parent
            AND phase NOT IN ('accepted','started')''', (peer, parent)).fetchone()
        if not result:
            return {}
        terminal = dict(result)
        created = terminal.pop('created')
        if terminal['state'] == 'queued' and int(time.time()) >= created + Spool.TTL:
            terminal['expired'] = True
        return terminal

    def withdraw_result(self, peer, parent, outbound, notice):
        require(notice.startswith('[실패] ') and notice.removeprefix('[실패] ').strip()
                and len(notice.encode()) <= MAX_TEXT)
        terminal = self.event_status(peer, parent)
        if terminal.get('phase') == 'failed':
            # A caller that lost the swap receipt still knows only the suppressed MID.
            require(outbound == terminal['mid'] or self.db.execute(
                "SELECT 1 FROM sent WHERE mid=? AND recipient=? AND reply_to=? AND state='suppressed'",
                (outbound, peer, parent)).fetchone())
            self.send(peer, notice, parent, phase='failed')
            return dict(terminal, state='accepted')
        require(terminal.get('phase') in ('completed', 'report') and terminal['mid'] == outbound)
        if terminal['state'] == 'accepted':
            return terminal
        require(terminal['state'] == 'queued')
        status = self.status(outbound)
        if status == {'status': 'unknown'}:
            # After expiry even a delivered envelope can look unknown.
            created = self._sent(outbound)['created']
            require(created <= int(time.time()) < created + Spool.TTL)
            with self.db:
                require(self.db.execute("UPDATE sent SET state='suppressed' WHERE mid=? AND state='queued' "
                                        "AND recipient=? AND reply_to=?", (outbound, peer, parent)).rowcount == 1)
                mid = self._queue(peer, notice, parent)
                require(self.db.execute("UPDATE reply_events SET phase='failed', outbound=? "
                                        "WHERE peer=? AND parent=? AND phase=? AND outbound=?",
                                        (mid, peer, parent, terminal['phase'], outbound)).rowcount == 1)
            self.retry(mid)
            return dict(phase='failed', mid=mid, state='accepted')
        require(status['status'] in ('waiting', 'acknowledged'))
        with self.db:
            require(self.db.execute("UPDATE sent SET state='accepted' WHERE mid=? AND state='queued'",
                                    (outbound,)).rowcount == 1)
        return dict(phase=terminal['phase'], mid=outbound, state='accepted')

    def _sent(self, mid):
        row = self.db.execute('SELECT * FROM sent WHERE mid=?', (mid,)).fetchone()
        require(row)
        context = mid, row['recipient'], row['reply_to'], row['created']
        return dict(row, text=self.vault.decrypt(row['text'], 'sent.text', *context).decode(),
                    body=self.vault.decrypt(row['body'], 'sent.body', *context))

    def retry(self, mid):
        return self._deliver(mid, None)

    def _suppress_guarded(self, mid):
        # Only a definite pre-send refusal, never an ambiguous transport result.
        with self.db:
            self.db.execute("UPDATE sent SET state='suppressed' WHERE mid=? "
                            "AND state='guarded'", (mid,))

    def _deliver(self, mid, before_post):
        once = self.db.execute('SELECT 1 FROM one_shot_sends WHERE mid=?', (mid,)).fetchone()
        require(bool(once) == (before_post is not None))
        row = self._sent(mid)
        states = ('guarded',) if once else ('queued', 'accepted')
        require(row['state'] in states)
        expires = row['created'] + Spool.TTL
        require(int(time.time()) < expires)
        info = self.api('/card/' + row['recipient'])
        require(info['first_contact'] in Spool.MODES and type(info['approved']) is bool)
        if not info['approved']:
            if once:
                # Work notifications cannot fall back to ordinary first contact.
                self._suppress_guarded(mid)
                raise PermissionError()
            require(info['first_contact'] != 'contacts')
            if info['first_contact'] == 'requests':
                self.check_pending_text(row['text'])
        raw, card = self.card(row['recipient'])
        require(raw == info['card'])
        adapter = select_transport(ordered_routes(card), self.transports)
        # Re-read the durable event after directory I/O, including direct retry.
        event = self.db.execute('''SELECT state,peer,parent,phase FROM sent
            LEFT JOIN reply_events ON outbound=mid WHERE mid=?''', (mid,)).fetchone()
        require(event and event['state'] in states)
        if event['phase'] is not None:
            require(event['phase'] in PUBLIC_PHASES)
            require((event['peer'], event['parent']) == (row['recipient'], row['reply_to']))
        parts = 0 if once else attachments.upload(self, row['recipient'], mid, expires)
        require(int(time.time()) < expires)
        if once:
            require(isinstance(adapter, SelfHostedRelay))

            def authorize():
                try:
                    require(int(time.time()) < expires and self.db.execute(
                        "SELECT 1 FROM sent WHERE mid=? AND state='guarded'", (mid,)).fetchone())
                    before_post()
                except Exception:
                    self._suppress_guarded(mid)
                    raise

            result = adapter.send(row['recipient'], mid, row['body'], before_post=authorize)
        elif parts:
            require(isinstance(adapter, SelfHostedRelay))
            result = adapter.send(row['recipient'], mid, row['body'], parts=parts)
        else:
            result = adapter.send(row['recipient'], mid, row['body'])
        require(result == {'accepted': mid})
        with self.db:
            self.db.execute("UPDATE sent SET state='accepted' WHERE mid=? AND state=?",
                            (mid, 'guarded' if once else 'queued'))
        return dict(result, **session_hints(info))

    def outbox(self):
        return [dict(row) for row in self.db.execute(
            'SELECT mid,recipient,reply_to,state FROM sent ORDER BY rowid')]

    def status(self, mid):
        require(MID.fullmatch(mid))
        return self.api('/status/' + mid)

    def task_event(self, sender, mid, event):
        require(event in ('accept', 'start') and MID.fullmatch(mid))
        require(self.db.execute('SELECT 1 FROM received JOIN contacts ON contacts.address=received.sender '
                                'WHERE sender=? AND mid=? AND approved=1', (sender, mid)).fetchone())
        return self.api('/task/' + event, dict(sender=sender, mid=mid))

    def alerts(self):
        return self.api('/alerts')

    def alert_ack(self, mid):
        require(MID.fullmatch(mid))
        return self.api('/alert-ack', dict(mid=mid))

    def wake_adapter(self):
        return WakeAdapter(self.port, self.tls)

    def wake(self):
        reply = self.api('/wake')
        require(set(reply) == {'wake'} and type(reply['wake']) is bool)
        return reply

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while True:
            hint = self.wake()
            left = deadline - time.monotonic()
            if hint['wake'] or left <= 0:
                return hint
            time.sleep(min(left, 0.5))

    def reply_mode(self, peer):
        row = self.db.execute('SELECT mode FROM reply_policy WHERE scope IN (?,?) '
                              'ORDER BY scope=? DESC LIMIT 1', (peer, 'all', peer)).fetchone()
        return row['mode'] if row else 'unset'

    def attachment(self, sender, mid):
        row=self.db.execute('SELECT meta FROM files WHERE sender=? AND mid=?',(sender,mid)).fetchone()
        if row:
            meta=json.loads(self.vault.decrypt(row[0],'attachment',sender,mid))
            return dict(meta,path=str(attachments.local_file(self,sender,mid,meta)))

    def store(self, item):
        sender, mid = item['sender'], item['mid']
        raw, card = self.card(sender)
        body = base64.b64decode(item['body'], validate=True)
        msg = unseal(self.vault.read_key('age.key'), card, body, sender, self.address, mid)
        require(type(item['pending']) is bool)
        if item['pending']:
            self.check_pending_text(msg['text'])
        old_file=self.attachment(sender,mid)
        if old_file:
            old_file.pop('path')
        if self.db.execute('SELECT 1 FROM received WHERE sender=? AND mid=?',(sender,mid)).fetchone():
            require(old_file==msg.get('attachment'))
        if 'attachment' in msg:
            require(not item['pending'] and self.db.execute(
                'SELECT 1 FROM contacts WHERE address=? AND approved=1',(sender,)).fetchone())
            if msg['reply_to'] is not None:
                require(self.db.execute('SELECT 1 FROM sent WHERE recipient=? AND mid=?',
                                        (sender,msg['reply_to'])).fetchone())
            attachments.receive(self,sender,mid,msg['attachment'])
        with self.db:
            if 'attachment' in msg:
                meta=self.vault.encrypt(json.dumps(msg['attachment']).encode(),'attachment',sender,mid)
                self.db.execute('INSERT OR IGNORE INTO files VALUES(?,?,?)',(sender,mid,meta))
                self.db.execute('DELETE FROM incoming_parts WHERE sender=? AND mid=?',(sender,mid))
            if msg['reply_to'] is not None:
                require(self.db.execute('SELECT 1 FROM sent WHERE recipient=? AND mid=?',
                                        (sender, msg['reply_to'])).fetchone())
            self.remember(sender, raw, False)
            context = sender, mid, msg['reply_to']
            encrypted = self.vault.encrypt(msg['text'].encode(), 'received.text', *context)
            changed = self.db.execute('INSERT OR IGNORE INTO received VALUES(?,?,?,?)', (*context, encrypted))
            if changed.rowcount:
                # Attest only the first authenticated insertion, never backfill on redelivery.
                pin = fingerprint(sender, card['signing'], card['recipient'])
                proof = self.vault.encrypt(json.dumps([pin, int(time.time())]).encode(),
                                           'received.evidence', *context, encrypted.hex())
                self.db.execute('INSERT INTO received_evidence VALUES(?,?,?)', (sender, mid, proof))
                # Do not promote pending or historical mail on acceptance, policy change or redelivery.
                if msg['reply_to'] is None and not item['pending'] and self.db.execute(
                        'SELECT 1 FROM contacts WHERE address=? AND approved=1', (sender,)).fetchone():
                    self.db.execute('INSERT INTO reply_inputs VALUES(?,?,?)', (sender, mid, self.reply_mode(sender)))
            else:
                old = self.db.execute('SELECT * FROM received WHERE sender=? AND mid=?',
                                      (sender, mid)).fetchone()
                # Nonces differ on redelivery. Authenticate the saved row before ACK.
                require(self._received_text(old) == msg['text'] and old['reply_to'] == msg['reply_to'])
            return changed.rowcount

    def sync(self, adapter=None):
        if adapter is None:
            adapter = self.transports['local']
        saved = rejected = 0
        for item in adapter.receive():
            try:
                saved += self.store(item)
            except (ValueError, TypeError, KeyError, RecursionError):
                rejected += 1
                continue
            # Committed even if this request fails. Redelivery is safe to ACK again.
            adapter.ack(item['sender'], item['mid'])
        return {'saved': saved, 'rejected': rejected}

    def _received_text(self, row):
        return self.vault.decrypt(row['text'], 'received.text', row['sender'], row['mid'],
                                  row['reply_to']).decode()

    def receipt_evidence(self, row):
        if row['proof'] is not None:
            try:
                pin, timestamp = json.loads(self.vault.decrypt(
                    row['proof'], 'received.evidence', row['sender'], row['mid'],
                    row['reply_to'], row['text'].hex()))
                require(re.fullmatch('[0-9a-f]{64}', pin) and type(timestamp) is int)
            except (StorageError, ValueError, TypeError):
                pass  # Invalid evidence grants nothing; text authentication still fails closed.
            else:
                return dict(verified_pin=pin, received_at=timestamp)
        return {}

    def inbox(self, *, verified=False):
        messages = []
        for row in self.db.execute('''
                SELECT sender,mid,reply_to,text,approved,proof FROM received
                JOIN contacts ON contacts.address=received.sender
                LEFT JOIN received_evidence USING(sender,mid)
                WHERE NOT EXISTS (SELECT 1 FROM retired_received r WHERE r.sender=received.sender AND r.mid=received.mid)
                ORDER BY received.rowid'''):
            message = dict(sender=row['sender'], mid=row['mid'], reply_to=row['reply_to'],
                           text=self._received_text(row), approved=row['approved'])
            if file := self.attachment(row['sender'],row['mid']):
                file.pop('parts')
                message['attachment']=file
            if verified:
                message['approved'] = type(row['approved']) is int and row['approved'] == 1
                message.update(self.receipt_evidence(row))
            messages.append(message)
        return messages