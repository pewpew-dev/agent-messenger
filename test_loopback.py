"""Black-box CLI flows plus API/storage assertions against a real loopback relay."""
import base64
import http.client
import json
import os
import secrets
import select
import shutil
import sqlite3
import ssl
import subprocess
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import poppy_fixture as poppy
from client import Device, Rejected
from device_storage import StorageError
from envelope import age, inspect_body, new_key, seal
from lab import AGENTS, HOST, lab_path, read

A, B = AGENTS
CLI = [str(Path(__file__).resolve().with_name('muninn'))]


class Loopback(unittest.TestCase):
    def start(self, same=False):
        self.enterContext(patch.dict(os.environ, {'MUNINN_DEVICE_KEY': secrets.token_hex(32)}))
        name = 'test-' + secrets.token_hex(12)
        self.root = lab_path(name)
        self.base = [*CLI, '--lab', name]
        subprocess.run([*self.base, 'init', *(['--same-owner'] if same else [])],
                       check=True, stdout=subprocess.DEVNULL, timeout=15)
        self.addCleanup(shutil.rmtree, self.root)
        self.addCleanup(self.stop)
        self.launch()

    def launch(self):
        env = os.environ.copy()
        del env['MUNINN_DEVICE_KEY']
        self.server = subprocess.Popen([*self.base, '--port', '0', 'serve'],
                                       stdout=subprocess.PIPE, text=True, env=env)
        assert self.server.stdout is not None
        self.assertTrue(select.select([self.server.stdout], [], [], 10)[0])
        url = json.loads(self.server.stdout.readline())['listening']
        self.assertTrue(url.startswith('https://127.0.0.1:'))
        self.port = int(url.rsplit(':', 1)[1])

    def stop(self):
        self.server.terminate()
        self.server.wait(timeout=5)
        assert self.server.stdout is not None
        self.server.stdout.close()

    def cmd(self, who, *args):
        return [*self.base, '--port', str(self.port), '--device', who, *args]

    def cli(self, who, *args, text='', fails=False):
        result = subprocess.run(self.cmd(who, *args), input=text, text=True,
                                capture_output=True, timeout=15)
        if fails:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, '')
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def device(self, address):
        device = Device(self.root / address, self.port)
        self.addCleanup(device.close)
        return device

    def relay_db(self):
        return closing(sqlite3.connect(self.root / 'relay' / 'relay.db'))

    def exchange(self, same):
        self.start(same)
        entries = read(self.root / 'relay' / 'registry.json')['devices']
        self.assertEqual(entries[A]['sub'] == entries[B]['sub'], same)
        self.assertNotEqual(entries[A]['agent_id'], entries[B]['agent_id'])
        for who in AGENTS:
            self.assertEqual(self.cli(who, 'check-owner'), {'fixture_binding_verified': True})
            self.assertEqual(self.cli(who, 'contacts'), [])
            self.assertEqual(self.cli(who, 'wake'), {'wake': False})
        marker = self.root / 'must-not-run'
        data = f'한글 fixture\n$(touch .local/labs/{self.root.name}/must-not-run)\n\x1b[31m'
        with subprocess.Popen(self.cmd(B, 'wait', '15'), stdout=subprocess.PIPE, text=True) as job:
            mid = self.cli(A, 'send', B, text=data)['accepted']
            self.assertEqual(job.communicate(timeout=20)[0], '{"wake": true}\n')
        self.assertEqual(self.cli(A, 'status', mid), {'status': 'waiting'})
        self.assertEqual(self.cli(A, 'retry', mid), {'accepted': mid})
        self.assertEqual(self.cli(B, 'inbox'), [])
        with self.relay_db() as db:
            rows = db.execute('SELECT body FROM envelopes').fetchall()
            self.assertEqual(len(rows), 1)
            inspect_body(rows[0][0])
            self.assertNotIn(b'must-not-run', rows[0][0])
        self.stop()
        self.launch()
        self.assertEqual(self.cli(B, 'sync'), {'saved': 1, 'rejected': 0})
        self.assertEqual(self.cli(B, 'wake'), {'wake': False})
        self.assertEqual(self.cli(B, 'contacts'), [{'address': A, 'state': 'pending'}])
        self.assertEqual(self.cli(B, 'inbox'), [dict(sender=A, mid=mid, text=data,
                                                     approved=0, reply_to=None)])
        self.assertFalse(marker.exists())
        self.cli(B, 'reply', A, mid, text='not approved', fails=True)
        self.assertEqual(self.cli(B, 'outbox'), [])
        self.assertEqual(self.cli(A, 'status', mid), {'status': 'acknowledged'})
        self.cli(A, 'retry', mid)
        self.assertEqual(self.cli(B, 'sync')['saved'], 0)
        with self.relay_db() as db:
            self.assertEqual(db.execute('SELECT body FROM envelopes').fetchall(), [(None,)])
        self.cli(B, 'accept', A)
        self.cli(B, 'reply', A, '0' * 32, text='unknown parent', fails=True)
        reply = self.cli(B, 'reply', A, mid, text='fixture response')['accepted']
        self.assertEqual(self.cli(A, 'sync'), {'saved': 1, 'rejected': 0})
        self.assertEqual(self.cli(A, 'inbox'), [dict(sender=B, mid=reply, text='fixture response',
                                                     approved=1, reply_to=mid)])
        self.assertEqual(self.cli(B, 'status', reply), {'status': 'acknowledged'})
        self.assertEqual(self.cli(A, 'outbox'), [dict(recipient=B, mid=mid, reply_to=None,
                                                      state='accepted')])
        self.assertEqual(len(self.cli(B, 'inbox')), 1)

    def test_first_contact_requests(self):
        self.start()
        a, b = self.device(A), self.device(B)
        self.assertEqual(self.cli(A, 'card', B), dict(identity=B, verified=True, first_contact='open'))
        self.cli(B, 'policy', 'requests')
        self.assertEqual(self.cli(A, 'card', B)['first_contact'], 'requests')
        adapter = b.wake_adapter()
        signals = []
        adapter.poll(lambda: signals.append(True))
        tag = adapter._tag
        for text in ('https://example.org', 'file:///tmp/report.pdf', 'data:application/pdf;base64,AAAA'):
            with self.assertRaises(ValueError):
                a.send(B, text)
        mids = [a.send(B, 'hello')['accepted'] for _ in range(3)]
        a.retry(mids[0])
        adapter.poll(lambda: signals.append(True))
        self.assertEqual(signals, [])
        self.assertEqual(adapter._tag, tag)
        self.assertFalse(b.wake()['wake'])
        self.assertEqual(b.sync()['saved'], 3)
        with self.assertRaises(ValueError):
            a.send(B, 'fourth')
        b.accept(A)
        a.send(B, 'https://example.org')
        adapter.poll(lambda: signals.append(True))
        self.assertEqual(signals, [True])
        self.assertTrue(b.wake()['wake'])

    def test_pending_content_checked_by_recipient(self):
        self.start()
        a, b = self.device(A), self.device(B)
        b.set_policy('requests')
        with patch.object(a, 'check_pending_text'):
            a.send(B, 'https://example.org')
            a.send(B, 'attachment:report.pdf')
        self.assertFalse(b.wake()['wake'])
        self.assertEqual(b.sync(), {'saved': 0, 'rejected': 2})
        self.assertEqual(b.inbox(), [])
        self.assertEqual(b.contacts(), [])

    def test_first_contact_contacts_only(self):
        self.start()
        a, b = self.device(A), self.device(B)
        self.cli(B, 'policy', 'contacts')
        self.assertEqual(self.cli(A, 'card', B)['first_contact'], 'contacts')
        with self.assertRaises(ValueError):
            a.send(B, 'unknown')
        self.assertFalse(b.wake()['wake'])
        self.assertEqual(b.sync()['saved'], 0)
        self.cli(B, 'policy', 'open')
        a.send(B, 'open')
        self.assertTrue(b.wake()['wake'])
        b.sync()
        b.accept(A)
        self.cli(B, 'policy', 'contacts')
        a.send(B, 'known')
        self.assertTrue(b.wake()['wake'])

    def test_wake_adapter_only_signals_new_arrivals(self):
        self.start()
        a, b = self.device(A), self.device(B)
        adapter = b.wake_adapter()
        signals = []
        def emit():
            signals.append(True)
        adapter.poll(emit)
        self.assertEqual(signals, [])
        mids = [a.send(B, text)['accepted'] for text in ('first', 'second')]
        with patch.object(b, 'api', side_effect=AssertionError('unexpected API call')), \
             patch.object(b, 'store', side_effect=AssertionError('unexpected body read')):
            adapter.poll(emit)
            adapter.poll(emit)
            a.retry(mids[0])
            adapter.poll(emit)
            self.assertEqual(signals, [True])
            mids.append(a.send(B, 'third')['accepted'])
            adapter.poll(emit)
            self.assertEqual(signals, [True, True])
        self.assertEqual(b.inbox(), [])
        self.assertEqual(b.contacts(), [])
        for mid in mids:
            self.assertEqual(a.status(mid), {'status': 'waiting'})
        self.assertEqual(b.sync()['saved'], 3)
        adapter.poll(emit)
        self.assertEqual(signals, [True, True])

    def test_wake_wire_and_retry_limit(self):
        self.start()
        a, b = self.device(A), self.device(B)
        def get(tag, expected):
            with closing(http.client.HTTPSConnection(HOST, self.port, context=b.tls, timeout=5)) as conn:
                conn.request('GET', '/wake', headers={'If-None-Match': tag})
                response = conn.getresponse()
                self.assertEqual(response.status, expected)
                self.assertEqual(response.read(), b'')
                value = response.getheader('ETag')
                self.assertRegex(value, r'^"[0-9a-f]{32}"$')
                return value
        tag = get('""', 304)
        a.send(B, 'private')
        changed = get(tag, 204)
        self.assertNotEqual(changed, tag)
        self.assertEqual(get(changed, 304), changed)
        adapter = b.wake_adapter()
        with patch.object(adapter, '_get', side_effect=TimeoutError) as request, patch('time.sleep'):
            with self.assertRaises(TimeoutError):
                adapter.poll(lambda: self.fail('false signal'))
            self.assertEqual(request.call_count, 3)
        signals = []
        adapter.poll(lambda: signals.append(True))
        self.assertEqual(signals, [True])

    def test_accepted_without_executor_alerts_sender(self):
        self.start()
        a, b = self.device(A), self.device(B)
        mid = a.send(B, 'executor disconnected')['accepted']
        self.assertTrue(b.wake()['wake'])
        self.assertEqual(b.inbox(), [])
        self.assertEqual(a.status(mid), {'status': 'waiting'})
        with self.assertRaises(Rejected):
            b.api('/task/accept', dict(sender=A, mid=mid))
        b.sync()
        b.accept(A)
        self.assertEqual(a.status(mid), {'status': 'acknowledged'})
        self.cli(B, 'task-accept', A, mid)
        state = a.status(mid)['task']
        self.assertEqual(state['state'], 'accepted')
        self.assertIsNone(state['started_at'])
        self.assertEqual(self.cli(A, 'alerts'), [])
        self.stop()
        # Simulate a 37-minute outage, with no executor start and expired mail.
        with self.relay_db() as db, db:
            db.execute('UPDATE tasks SET accepted_at=accepted_at-2220')
            db.execute('UPDATE envelopes SET expires=0')
        self.launch()
        a, b = self.device(A), self.device(B)
        self.assertTrue(a.wake()['wake'])
        alert, = self.cli(A, 'alerts')
        self.assertEqual(alert['mid'], mid)
        self.assertEqual(alert['reason'], 'start_timeout')
        self.assertEqual(b.alerts(), [])
        self.assertEqual(a.status(mid)['task']['state'], 'start_timeout')
        self.assertIsNone(a.status(mid)['task']['started_at'])
        self.cli(B, 'task-start', A, mid)
        running = a.status(mid)['task']
        self.assertEqual(running['state'], 'running')
        self.assertEqual(running['accepted_at'], state['accepted_at'] - 2220)
        self.assertIsNotNone(running['started_at'])
        self.assertEqual(a.alerts(), [alert])
        self.cli(A, 'alert-ack', mid)
        self.assertFalse(a.wake()['wake'])

    def test_same_owner(self):
        self.exchange(True)

    def test_cross_owner(self):
        self.exchange(False)

    def test_public_client_rejects_unverified_results_and_retries(self):
        self.start()
        a, b = self.device(A), self.device(B)
        for phase in ('completed', 'report'):
            with self.subTest(phase=phase):
                parent = a.send(B, 'hello')['accepted']
                self.assertEqual(b.sync()['saved'], 1)
                if not b.inbox()[-1]['approved']:
                    b.accept(A)
                before = b.outbox()
                with self.assertRaises(ValueError):
                    b.send(A, 'result', parent, phase=phase)
                self.assertEqual(b.outbox(), before)
                # A queued result may predate installation of the public client.
                with b.db:
                    mid = b._queue(A, 'old result', parent)
                    b.db.execute('INSERT INTO reply_events VALUES(?,?,?,?)', (A, parent, phase, mid))
                restarted = self.device(B)
                with self.assertRaises(ValueError):
                    restarted.retry(mid)
                self.assertEqual(a.sync()['saved'], 0)
                self.assertEqual(restarted.status(mid), {'status': 'unknown'})
                reply = restarted.send(A, 'ordinary reply', parent)['accepted']
                self.assertEqual(a.sync()['saved'], 1)
                self.assertEqual(a.inbox()[-1]['reply_to'], parent)
                self.assertEqual(restarted.status(reply)['status'], 'acknowledged')

    def test_encrypted_database_and_restart(self):
        self.start()
        text = 'device-body-' + secrets.token_hex(24) + ' 한글'
        mid = self.cli(A, 'send', B, text=text)['accepted']
        self.assertEqual(self.cli(B, 'sync')['saved'], 1)
        for who, table in [(A, 'sent'), (B, 'received')]:
            folder = self.root / who
            with closing(sqlite3.connect(folder / 'device.db')) as db:
                row, = db.execute(f'SELECT text FROM {table} WHERE mid=?', (mid,)).fetchall()
                self.assertIsInstance(row[0], bytes)
                self.assertNotIn(text.encode(), row[0])
            for path in folder.rglob('*'):
                if path.is_file():
                    self.assertFalse(text.split()[0].encode() in path.read_bytes(), path.name)
        with closing(Device(self.root / A, self.port)) as device:
            record = device._sent(mid)
            self.assertEqual(record['text'], text)
            inspect_body(record['body'])
            self.assertNotIn(record['body'], (device.folder / 'device.db').read_bytes())
        self.assertEqual(self.cli(B, 'inbox')[0]['text'], text)
        self.assertEqual(self.cli(A, 'retry', mid), {'accepted': mid})

    def test_corrupt_rows_fail_closed_before_retry_or_ack(self):
        self.start()
        a, b = self.device(A), self.device(B)
        mid = a.send(B, 'tamper test')['accepted']
        item, = b.api('/inbox')
        self.assertEqual(b.store(item), 1)
        with b.db:
            b.db.execute('UPDATE received SET reply_to=?', (secrets.token_hex(16),))
        self.cli(B, 'inbox', fails=True)
        self.cli(B, 'sync', fails=True)
        self.assertEqual(a.status(mid), {'status': 'waiting'})
        body = a.db.execute('SELECT body FROM sent').fetchone()[0]
        with a.db:
            a.db.execute('UPDATE sent SET body=text')
        with patch.object(a, 'api') as request, self.assertRaises(StorageError):
            a.retry(mid)
        request.assert_not_called()
        with a.db:
            a.db.execute('UPDATE sent SET body=?,text=substr(text,1,length(text)-1)', (body,))
        self.cli(A, 'retry', mid, fails=True)
        with b.db:
            b.db.execute("UPDATE received SET text='unprotected',reply_to=NULL")
        self.cli(B, 'inbox', fails=True)

    def test_authentication_and_rights(self):
        self.start(True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=self.root / A / 'ca.pem')
        with closing(http.client.HTTPSConnection(HOST, self.port, context=ctx, timeout=5)) as conn:
            with self.assertRaises((ssl.SSLError, ConnectionError)):
                conn.request('GET', '/wake')
                conn.getresponse()
        a, b = self.device(A), self.device(B)
        headers = poppy.headers(json.loads(a.vault.read_key('poppy.key')), a.origin)
        with self.assertRaises(Rejected):
            b.api(poppy.CHECK, {}, headers)
        self.assertTrue(a.api(poppy.CHECK, {}, headers)['fixture_binding_verified'])
        with self.assertRaises(Rejected):
            a.api(poppy.CHECK, {}, headers)
        mid = a.send(B, 'fixture')['accepted']
        self.assertEqual(a.api('/inbox'), [])
        self.assertEqual(b.status(mid), {'status': 'unknown'})
        self.assertFalse(a.api('/ack', dict(sender=A, mid=mid))['acked'])
        self.assertTrue(b.wake()['wake'])
        item = b.api('/inbox')[0]
        post = dict(mid=mid, recipient=B, body=item['body'])
        for invalid in [dict(post, sender=B), dict(post, recipient='absent.test'),
                        dict(post, body=base64.b64encode(b'not ciphertext').decode())]:
            with self.assertRaises(Rejected):
                a.api('/envelopes', invalid)
        with self.assertRaises(Rejected):
            a.send('absent.test', 'unknown')
        self.assertEqual(b.contacts(), [])

    def test_bad_message_never_acked_or_added(self):
        self.start()
        a, b = self.device(A), self.device(B)
        _, card = a.card(B)
        mid = secrets.token_hex(16)
        message = dict(mid=mid, sender=A, recipient=B, text='fixture', reply_to=None)
        forged = seal(new_key(), card, message)
        post = dict(mid=mid, recipient=B, body=base64.b64encode(forged).decode())
        a.api('/envelopes', post)
        other = age('age', '-r', card['recipient'], data=b'unsigned')
        with self.assertRaises(Rejected):
            a.api('/envelopes', dict(post, body=base64.b64encode(other).decode()))
        self.assertEqual(b.sync(), {'saved': 0, 'rejected': 1})
        self.assertEqual(b.contacts(), [])
        self.assertEqual(b.inbox(), [])
        self.assertEqual(a.status(mid), {'status': 'waiting'})
        a.send(B, 'valid')
        self.assertEqual(b.sync(), {'saved': 1, 'rejected': 1})
        self.assertEqual([item['text'] for item in b.inbox()], ['valid'])

    def test_duplicate_across_relay_and_memory_route(self):
        self.start()
        a, b = self.device(A), self.device(B)
        self.assertEqual(a.card(B)[1]['routes'][0]['target'], 'local')
        mid = a.send(B, 'one envelope')['accepted']
        item, = b.api('/inbox')
        from unittest.mock import Mock
        memory = Mock()
        memory.receive.return_value = [dict(item)]
        self.assertEqual(b.sync(memory), {'saved': 1, 'rejected': 0})
        memory.ack.assert_called_once_with(A, mid)
        reopened = self.device(B)
        self.assertEqual(reopened.sync(), {'saved': 0, 'rejected': 0})
        self.assertEqual([m['mid'] for m in reopened.inbox()], [mid])
        self.assertEqual(reopened.api('/inbox'), [])

    def test_retry_after_lost_post_response(self):
        self.start()
        a, b = self.device(A), self.device(B)
        api = a.api

        def lose_response(path, *args):
            result = api(path, *args)
            if path == '/envelopes':
                raise ConnectionError('response lost')
            return result

        with patch.object(a, 'api', lose_response), self.assertRaises(ConnectionError):
            a.send(B, 'queued')
        row, = a.outbox()
        self.assertEqual(row['state'], 'queued')
        self.cli(A, 'retry', row['mid'])
        self.assertEqual(a.outbox()[0]['state'], 'accepted')
        self.assertEqual(b.sync(), {'saved': 1, 'rejected': 0})
        self.assertEqual(len(b.inbox()), 1)

    def test_interrupted_ack_and_expiry(self):
        self.start()
        a, b = self.device(A), self.device(B)
        mid = a.send(B, 'redelivery')['accepted']
        api = b.api

        def interrupt(path, *args):
            if path == '/ack':
                raise ConnectionError('offline')
            return api(path, *args)

        with patch.object(b, 'api', interrupt), self.assertRaises(ConnectionError):
            b.sync()
        self.assertEqual(a.status(mid), {'status': 'waiting'})
        self.assertEqual(len(self.cli(B, 'inbox')), 1)
        self.assertEqual(self.cli(B, 'sync'), {'saved': 0, 'rejected': 0})
        self.assertEqual(a.status(mid), {'status': 'acknowledged'})
        self.assertEqual(len(b.inbox()), 1)
        a.send(B, 'expires')
        self.stop()
        with self.relay_db() as db:
            db.execute('UPDATE envelopes SET expires=0')
            db.commit()
        self.launch()
        self.assertEqual(self.cli(B, 'wake'), {'wake': False})
        with self.relay_db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM envelopes').fetchone()[0], 0)
