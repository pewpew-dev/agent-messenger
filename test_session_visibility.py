"""Session hints are private to authenticated RPCs and never extend a lease."""
import asyncio
import base64
from contextlib import nullcontext
from email.message import Message
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from envelope import DOMAIN, age, new_key
from network import Directory, LEASE, MAX_SESSION, Options, create_app, issue_request
from online import Online, action, main, provision
import session_device


class Visibility(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = Directory(root, Options())
        self.addCleanup(self.directory.db.close)
        self.app = create_app(service=self.directory)
        self.enterContext(patch.object(Online, 'post', lambda _, route, packet: self.directory.dispatch(packet)))
        self.now = int(time.time())
        self.enterContext(patch('time.time', return_value=self.now))

        def enroll(label):
            home = root / label
            home.mkdir()
            cipher = AESGCM(AESGCM.generate_key(bit_length=256))
            provision(home, label+DOMAIN, cipher=cipher)
            device = Online(home, cipher=cipher)
            self.addCleanup(device.close)
            self.directory.approve(device.enroll()['fingerprint'])
            return device

        self.peer = enroll('peer')
        self.owner = enroll('owner')
        self.directory.options = Options(session_owners=tuple(map(session_device.pin, (self.owner, self.peer))))
        self.guest = self.start(self.owner)

    def start(self, owner):
        device = self.enterContext(session_device.session(owner.address, owner.issuer.export_public(as_dict=True)))
        offer = session_device.offer(device, session_device.pin(owner))
        session_device.approve(owner, offer, confirmed_pin=session_device.pin(device))
        return device

    def rpc(self, who, path, payload=None, *, signer=None):
        packet = issue_request(who.address, signer or who.signer, path, payload)
        events = []

        async def receive():
            return dict(type='http.request', body=json.dumps(packet).encode())

        async def send(event):
            events.append(event)

        asyncio.run(self.app(dict(type='http', method='POST', path='/v1/rpc', query_string=b''), receive, send))
        return events[0]['status'], json.loads(events[1]['body'])

    def test_signed_card_distinguishes_expired_peer_without_disclosing_card(self):
        with patch('time.time', return_value=self.now+session_device.LIFETIME):
            path = '/card/'+self.guest.address
            denied = (403, {'error': 'unauthorized or invalid request'})
            missing = (404, {'error':'peer_unavailable'})
            self.assertEqual(self.rpc(self.peer, '/card/missing'+DOMAIN), missing)
            self.assertEqual(self.rpc(self.peer, path), missing)  # no prior contact
            self.assertEqual(self.rpc(self.peer, path, signer=new_key()), denied)
            self.directory.box.approve(self.guest.address,self.peer.address)
            self.assertEqual(self.rpc(self.peer, path), (410, {'error': 'peer_session_expired'}))

    def test_send_at_expiry_is_not_queued_or_confused_with_missing_peer(self):
        recipient = (self.guest.folder/'recipient').read_text()
        packet = dict(mid='a'*32, recipient=self.guest.address,
                      body=base64.b64encode(age('age','-r',recipient)).decode())
        with patch('time.time', return_value=self.now+session_device.LIFETIME):
            self.assertEqual(self.rpc(self.peer, '/envelopes', dict(packet, recipient='missing'+DOMAIN))[0], 404)
            self.assertEqual(self.rpc(self.peer, '/envelopes', packet)[0], 404)
            self.directory.box.approve(self.guest.address,self.peer.address)
            self.assertEqual(self.rpc(self.peer, '/envelopes', packet, signer=new_key())[0], 403)
            self.assertEqual(self.rpc(self.peer, '/envelopes', packet), (410, {'error': 'peer_session_expired'}))
            self.assertFalse(self.directory.db.execute('SELECT 1 FROM envelopes').fetchone())

    def test_only_current_lease_key_can_see_own_expiry_without_revival(self):
        auth, status = self.guest.session_key()
        with patch('time.time', return_value=status['expires']):
            for path in ('/inbox', '/card/'+self.peer.address, '/session/lease', '/session/renew'):
                with self.subTest(path=path):
                    self.assertEqual(self.rpc(self.guest, path, signer=new_key())[0], 403)
                    self.assertEqual(self.rpc(self.guest, path)[0], 403)  # retired identity signer
                    self.assertEqual(self.rpc(self.guest, path, signer=auth), (410, {'error': 'session_expired'}))
            self.assertFalse(session_device.status(self.owner)['active'])
            self.assertEqual(session_device.status(self.owner)['expires'], status['expires'])

    def test_python_card_reports_approaching_only_in_renewal_window(self):
        self.assertNotIn('peer_session', self.peer.address_card(self.guest.address))
        self.directory.box.approve(self.guest.address,self.peer.address)
        _, lease = self.guest.session_key()
        expiry = lease['expires']
        for seconds, state in ((LEASE//2+1, 'active'), (LEASE//2, 'approaching'), (1, 'approaching')):
            with patch('time.time', return_value=expiry-seconds):
                card = self.peer.address_card(self.guest.address)
                self.assertNotIn('own_session', card)
                self.assertEqual(card.get('peer_session'), dict(state=state, expires=expiry))
                self.assertEqual(session_device.status(self.owner)['expires'], expiry)

    def test_successful_send_reports_both_leases_without_renewing_peer(self):
        sender = self.start(self.peer)
        self.directory.box.approve(self.guest.address,sender.address)
        _, lease = self.guest.session_key()
        expires = lease['expires']
        _, own = sender.session_key()
        with patch('time.time', return_value=expires-LEASE//2):
            post = sender.transports['local'].send
            def legacy(recipient, mid, body):
                result = post(recipient,mid,body)
                self.assertEqual(result, {'accepted':mid})
                return result
            with patch.object(sender.transports['local'], 'send', legacy):
                receipt = sender.send(self.guest.address, 'hello')
            self.assertEqual(receipt.get('peer_session'), dict(state='approaching', expires=expires))
            self.assertEqual(receipt.get('own_session'), dict(state='active', expires=own['expires']+LEASE//2))
            self.assertEqual(session_device.status(self.owner)['expires'], expires)
            self.assertEqual(sender.outbox()[0]['state'], 'accepted')

    def test_status_preserves_delivery_and_reports_only_senders_peer(self):
        receipt = self.peer.send(self.guest.address, 'test')
        mid = receipt['accepted']
        expires = self.now+session_device.LIFETIME
        self.assertEqual(self.peer.status(mid), dict(status='waiting', peer_session=dict(
            state='approaching', expires=expires)))
        self.assertEqual(self.rpc(self.guest, '/status/'+mid), (200, {'status': 'unknown'}))
        with patch('time.time', return_value=expires):
            self.assertEqual(self.peer.status(mid), dict(status='waiting', peer_session=dict(
                state='expired', expires=expires)))

    def test_session_status_warns_when_auto_renewal_reaches_the_hard_limit(self):
        limit = self.now+MAX_SESSION
        for at in range(self.now, limit, LEASE//2):
            with patch('time.time', return_value=at):
                status = action(self.guest, 'session-status', [])
                self.assertEqual(status['expires'], min(at+LEASE, limit))
                self.assertEqual(status.get('state'), 'approaching' if limit-at <= LEASE//2 else 'active')

    def test_guest_and_owner_status_agree_without_renewing(self):
        for path, signer in (('/session/lease', self.guest), ('/session/state', self.owner)):
            with self.subTest(path=path):
                code, status = self.rpc(signer, path)
                self.assertEqual(code, 200)
                self.assertEqual(status.get('state'), 'approaching')
                self.assertEqual(status['expires'], self.now+session_device.LIFETIME)
        with patch('time.time', return_value=self.now+session_device.LIFETIME):
            self.assertEqual(session_device.status(self.owner).get('state'), 'expired')

    def test_local_expiry_does_not_attempt_renewal(self):
        _, status = self.guest.session_key()
        with patch('time.time', return_value=status['expires']), patch.object(self.guest, 'post') as send:
            with self.assertRaises(ValueError) as error:
                self.guest.api('/inbox')
            self.assertEqual(getattr(error.exception, 'code', None), 'session_expired')
            send.assert_not_called()

    def test_cli_translates_only_known_session_errors(self):
        self.addCleanup(os.umask, os.umask(0o077))
        with patch('online.locked_device', return_value=nullcontext(self.peer)), \
                patch('sys.argv', ['online.py', 'card', self.guest.address]):
            for code in ('peer_session_expired', 'session_expired', 'untrusted'):
                body = io.BytesIO(json.dumps({'error': code}).encode())
                failure = HTTPError('https://example.invalid', 410, 'gone', Message(), body)
                with self.subTest(code=code), patch.object(self.peer, 'post', side_effect=failure):
                    if code == 'untrusted':
                        with self.assertRaises(HTTPError):
                            main()
                    else:
                        with self.assertRaises((SystemExit, HTTPError)) as error:
                            main()
                        self.assertIsInstance(error.exception, SystemExit)
                        self.assertRegex(str(error.exception), '^Muninn: '+code+';')