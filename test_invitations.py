import asyncio
import base64
import dataclasses
import hashlib
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from envelope import DOMAIN, generate_identity, new_key, sign, age
from network import Directory, Options, create_app, issue_request


class Invitations(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.service = Directory(Path(folder.name), Options())
        self.addCleanup(self.service.db.close)
        self.owner = 'host' + DOMAIN
        self.host = new_key()
        self.fp = self.call('/register', dict(recipient=generate_identity()[1]))['fingerprint']
        self.service.approve(self.fp)
        self.guest = 'guest' + DOMAIN
        self.key = new_key()
        self.recipient = generate_identity()[1]

    def call(self, path, data=None, *, guest=False):
        name, key = (self.guest, self.key) if guest else (self.owner, self.host)
        return self.service.dispatch(issue_request(name, key, path, data))

    def create(self, kind='invite'):
        claims = dict(address=self.owner, fingerprint=self.fp, key=self.host.export_public(as_dict=True),
                      kind=kind, aud=Options.origin, id=secrets.token_hex(16), exp=int(time.time())+600)
        self.proof = sign(self.host, 'muninn-link+jws', claims)
        self.issued = self.call('/intro/create', {'proof': self.proof})
        return claims

    def resolve(self, packet, ip='192.0.2.1', *, path='/v1/resolve', method='POST', query=b''):
        events = []
        async def receive():
            body = packet if isinstance(packet, bytes) else json.dumps(packet).encode()
            return dict(type='http.request', body=body)
        async def send(event):
            events.append(event)
        scope = dict(type='http', method=method, path=path, query_string=query, client=(ip, 1234))
        asyncio.run(create_app(service=self.service)(scope, receive, send))
        self.assertIn((b'cache-control', b'no-store'), events[0]['headers'])
        return events[0]['status'], json.loads(events[1]['body'])

    def availability(self, packet, **kwargs):
        return self.resolve(packet, path='/v1/username-availability', **kwargs)

    def test_public_username_check_only_reports_availability(self):
        # A device address does not reserve the corresponding username.
        packet = dict(username='host')
        db = self.service.db
        changes = db.total_changes
        self.assertEqual(self.availability(packet), (200, {'available': True}))
        self.assertEqual(db.total_changes, changes)
        self.call('/users/register', dict(packet, nonce=secrets.token_hex(16)))
        changes = db.total_changes
        for name, expected in [('host', False), ('a', True), ('a'*32, True)]:
            status, result = self.availability(dict(username=name))
            self.assertEqual(status, 200)
            self.assertEqual(set(result), {'available'})
            self.assertIs(result['available'], expected)
        self.assertEqual(db.total_changes, changes)

    def test_public_username_check_rejects_invalid_requests(self):
        changes = self.service.db.total_changes
        denied = (403, {'error': 'unauthorized or invalid request'})
        for invalid in ('', 'auto-test', 'Host', 'end-', 'a'*33, 'host/agent', None, ['host']):
            self.assertEqual(self.availability(dict(username=invalid)), denied)
        packet = dict(username='host')
        for invalid in ({}, [packet], dict(packet, agents=True), dict(packet, fingerprint=True),
                        b'{', b'{"username":"a","username":"b"}', json.dumps(packet).encode().ljust(257)):
            self.assertEqual(self.availability(invalid), denied)
        self.assertEqual(self.availability(packet, method='GET'), denied)
        self.assertEqual(self.availability(packet, query=b'list=1'), denied)
        self.assertEqual(self.service.db.total_changes, changes)

    def test_available_username_can_be_taken_before_registration(self):
        pin = self.call('/register', dict(recipient=self.recipient), guest=True)['fingerprint']
        self.service.approve(pin)
        original = self.service.account(self.owner)
        packet = dict(username='finch')
        self.assertEqual(self.availability(packet), (200, {'available': True}))
        self.call('/users/register', dict(packet, nonce=secrets.token_hex(16)), guest=True)
        with self.assertRaises(ValueError):
            self.call('/users/register', dict(packet, nonce=secrets.token_hex(16)))
        self.assertEqual(self.service.account(self.owner), original)
        self.assertEqual(self.service.account(self.guest), (pin, 'finch'))
        self.assertEqual(self.availability(packet), (200, {'available': False}))

    def test_invitation_signature_window_and_replay(self):
        self.personal()
        now = int(time.time())
        for kind in ('invite', 'session', 'card', 'list'):
            for age in (90, 91, 599, 600, 601):
                with self.subTest(kind=kind, age=age), patch('time.time', return_value=now):
                    path, data = '/intro/list', None
                    if kind != 'list':
                        # Keep the link valid even after the signature expires.
                        claim = dict(address=self.owner, fingerprint=self.fp, key=self.host.export_public(as_dict=True),
                                     kind=kind, aud=Options.origin, id=secrets.token_hex(16), exp=now+3600)
                        path, data = '/intro/create', dict(proof=sign(self.host, 'muninn-link+jws', claim))
                    packet = issue_request(self.owner, self.host, path, data)
                    with patch('time.time', return_value=now+age):
                        allowed = age < 600 if kind in ('invite', 'session') else age <= 90
                        if not allowed:
                            with self.assertRaises(ValueError):
                                self.service.dispatch(packet)
                            continue
                        result = self.service.dispatch(packet)
                        if kind != 'list':
                            self.assertEqual(result['id'], claim['id'])
                        with self.assertRaises(ValueError):
                            self.service.dispatch(packet)
                    if age == 90 and kind in ('invite', 'session'):
                        with patch('time.time', return_value=now+599):
                            self.call('/intro/list')  # Run normal nonce cleanup first.
                            with self.assertRaises(ValueError):
                                self.service.dispatch(packet)
                        self.assertEqual(self.service.db.execute('SELECT count(*) FROM quota_registrations').fetchone(), (0,))

    def test_username_budget_ignores_unused_and_expired_links(self):
        self.personal()
        self.call('/users/register',dict(username='admin',nonce=secrets.token_hex(16)))
        self.service.options = dataclasses.replace(self.service.options,sponsors=(self.fp,),session_owners=(self.fp,))
        for _ in range(7):
            link = self.create()
            self.assertEqual(self.issued['quota']['invites'],dict(remaining=5,limit=5))
        self.assertEqual(self.service.db.execute('SELECT count(*) FROM links').fetchone(),(7,))
        self.create('card')
        self.create('session')
        self.service.db.close()
        self.service = Directory(self.root,Options(self_service=True))
        self.addCleanup(self.service.db.close)
        with patch('time.time',return_value=link['exp']+1):
            self.assertEqual(self.call('/intro/list')['quota']['invites']['remaining'],5)
            self.assertFalse(self.service.db.execute('SELECT 1 FROM links').fetchone())
        config = self.root/'local-options.json'
        config.write_text(json.dumps(dict(self_service=True,username_admin_fp=self.fp)))
        self.service.options = Options.from_file(config)
        for _ in range(7):
            self.create()
            self.assertEqual(self.issued['quota']['invites'],dict(remaining=None,limit=None))
        self.service.options = Options(self_service=True)
        self.assertEqual(self.call('/intro/list')['quota']['invites']['remaining'],5)

    def test_old_link_ledger_ignored_but_permanent_receipt_survives_expiry(self):
        self.personal()
        link = self.create()
        self.transfer()
        self.claim()
        self.call('/intro/approve',self.decision(link))
        self.guest = 'temporary'+DOMAIN
        session = self.create('session')
        self.transfer(session=self.proof)
        self.claim()
        self.call('/intro/approve',self.decision(session))
        with self.service.db as db:
            db.execute('CREATE TABLE IF NOT EXISTS username_invites(link TEXT PRIMARY KEY,owner TEXT NOT NULL)')
            db.executemany('INSERT INTO username_invites VALUES(?,?)',[(secrets.token_hex(16),self.owner) for _ in range(5)])
            db.execute("UPDATE quota_registrations SET source='approval'")
        self.service.db.close()
        self.service = Directory(self.root,Options(self_service=True))
        self.addCleanup(self.service.db.close)
        with patch('time.time',return_value=session['exp']+3600):
            self.assertEqual(self.call('/intro/list')['quota']['invites']['remaining'],4)
            self.assertEqual(self.service.db.execute('SELECT count(*) FROM legacy_username_invites').fetchone(),(5,))
            self.assertEqual(self.service.db.execute('SELECT count(*) FROM username_invites').fetchone(),(1,))

    def test_failed_contact_rolls_back_charge_and_full_mesh_allows_external(self):
        self.personal()
        link = self.create()
        self.transfer()
        self.claim()
        target = self.decision(link)
        with patch.object(self.service.box,'approve',side_effect=ValueError('contact failed')):
            with self.assertRaisesRegex(ValueError,'contact failed'):
                self.call('/intro/approve',target)
            self.assertEqual(self.claim()['stage'],'pending')
            self.assertFalse(self.service.box.approved(self.owner,self.guest))
            self.assertIsNone(self.service.db.execute('SELECT card FROM enrollment WHERE fp=?',(self.pin,)).fetchone()[0])
            self.assertEqual(self.call('/intro/list')['quota']['invites']['remaining'],5)
        with patch.object(self.service.intros.quotas,'AGENTS',0):
            self.call('/intro/approve',target)
            self.assertTrue(self.service.box.approved(self.owner,self.guest))
        self.assertEqual(self.call('/intro/list')['quota']['invites']['remaining'],4)

    def test_short_link_is_an_alias_not_a_second_application(self):
        self.personal()
        self.create('card')
        self.assertNotIn('code', self.issued)
        for kind in ('invite', 'session'):
            with self.subTest(kind=kind):
                link = self.create(kind)
                self.assertIn('code', self.issued)
                code = self.issued['code']
                self.assertRegex(code, r'^[A-Za-z0-9_-]{32}$')
                snapshot = self.service.db.serialize()
                self.assertNotIn(code.encode(), snapshot)
                self.assertNotIn(self.proof.encode(), snapshot)
                self.assertIn(hashlib.sha256(code.encode()).digest(), snapshot)
                packet = dict(code=code)
                for _ in range(2):
                    self.assertEqual(self.resolve(packet), (200, dict(proof=self.proof, stage='waiting')))
                self.assertEqual(self.resolve(dict(packet, approve=True))[0], 403)
                self.assertNotIn(link['id'], [i['id'] for i in self.call('/intro/list')['items']])
                self.guest = kind + DOMAIN
                self.transfer(**({'session':self.proof} if kind=='session' else {}))
                self.assertEqual(self.claim()['stage'], 'pending')
                self.assertEqual(self.resolve(packet), (200, dict(stage='pending')))
                binding = hashlib.sha256((kind+':'+self.proof).encode()).hexdigest()
                self.assertEqual(self.resolve(dict(packet, resume=binding))[1]['proof'], self.proof)
                self.assertNotIn('proof', self.resolve(dict(packet, resume='0'*64))[1])
                self.assertFalse(self.service.box.approved(self.owner, self.guest))
                with patch('time.time', return_value=link['exp']):
                    self.assertEqual(self.resolve(packet)[0], 403)

    def test_short_attempt_limit_counts_misses_not_just_valid_codes(self):
        self.personal()
        self.create()
        for _ in range(20):
            self.assertEqual(self.resolve(dict(code=secrets.token_urlsafe(24)))[0], 403)
        self.assertEqual(self.resolve({})[0], 429)
        good = dict(code=self.issued['code'])
        self.assertEqual(self.resolve(good, '192.0.2.2')[0], 200)
        with patch('time.monotonic', return_value=time.monotonic()+61):
            self.assertEqual(self.resolve(good)[0], 200)

    def transfer(self, **extra):
        h = self.service.handshake.begin(dict(address=self.guest, hello='MUNINN HELLO'))
        self.pin = self.call('/replace', dict(ticket=h['ticket'], recipient=self.recipient, **extra), guest=True)['fingerprint']

    def claim(self):
        return self.call('/intro/claim', dict(owner=self.owner, proof=self.proof, fingerprint=self.pin), guest=True)

    def issue(self, name, key, recipient):
        def call(path, data=None):
            return self.service.dispatch(issue_request(name, key, path, data))
        nonce = call('/issue/challenge', dict(recipient=recipient))['nonce']
        return call('/issue', dict(recipient=recipient, nonce=nonce))['fingerprint'], call

    def personal(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.service = Directory(self.root, Options(self_service=True))
        self.addCleanup(self.service.db.close)
        self.fp, _ = self.issue(self.owner, self.host, generate_identity()[1])

    def decision(self, link):
        item, = [i for i in self.call('/intro/list')['items'] if i['link']==link['id']]
        return dict(id=item['id'], address=self.guest, fingerprint=self.pin,
                    inviter=self.fp, link=link['id'], kind=link['kind'],
                    claim_hash=hashlib.sha256(item['claim'].encode()).hexdigest())

    def test_registration_is_scoped_by_link_not_time_and_never_a_claim(self):
        self.personal()
        _, other = self.issue('other' + DOMAIN, new_key(), generate_identity()[1])
        self.create('session')
        self.transfer(session=self.proof)
        self.assertEqual(other('/intro/list')['items'], [])
        item, = self.call('/intro/list')['items']
        self.assertEqual((item['stage'],item['fingerprint']), ('registered',self.pin))
        self.assertEqual(self.service.intros.progress(dict(proof=self.proof),int(time.time())),
                         dict(stage='registered'))
        with self.assertRaises(ValueError):
            self.call('/intro/approve',dict(id=item['id'],address=self.guest,fingerprint=self.pin))
        self.assertEqual(self.claim()['stage'], 'pending')
        self.assertEqual([i['stage'] for i in self.call('/intro/list')['items']], ['pending'])

    def test_invited_card_is_external_until_separate_device_signatures(self):
        self.personal()
        link = self.create()
        self.transfer()
        self.claim()
        request = dict(peer=self.owner, peer_fp=self.fp, fingerprint=self.pin)
        with self.assertRaises(ValueError):
            self.call('/owner/request', request, guest=True)
        self.call('/intro/approve', self.decision(link))
        self.assertEqual(self.call('/intro/list')['quota']['invites']['remaining'], 4)
        ref = self.call('/owner/request', request, guest=True)['ref']
        self.assertFalse(self.service.box.approved(self.guest,self.owner))
        self.assertEqual(self.call('/intro/list')['quota']['connections'],dict(own=0,external=1))
        self.call('/owner/confirm',dict(peer=self.guest,peer_fp=self.pin,fingerprint=self.fp,ref=ref))
        for guest in (True,False):
            quota = self.call('/intro/list',guest=guest)['quota']
            self.assertEqual(quota['invites']['remaining'], 4)
            self.assertEqual(quota['connections'],dict(own=1,external=0))

    def test_session_cannot_join_or_extend_permanent_mesh(self):
        target = self.first_session()
        self.call('/intro/approve', target)
        with self.assertRaises(ValueError):
            self.call('/owner/request',dict(peer=self.owner,peer_fp=self.fp,fingerprint=self.pin),guest=True)
        with self.assertRaises(ValueError):
            self.call('/owner/request',dict(peer=self.guest,peer_fp=self.pin,fingerprint=self.fp))

    def test_only_inviter_can_approve_exact_personal_claim(self):
        self.personal()
        _, other = self.issue('other' + DOMAIN, new_key(), generate_identity()[1])
        link = self.create()
        self.transfer()
        self.assertEqual(self.claim()['stage'], 'pending')
        target = self.decision(link)
        self.assertEqual(other('/intro/list')['items'], [])
        with self.assertRaises(ValueError):
            other('/intro/approve', target)
        with self.assertRaises(ValueError):
            self.service.approve(self.pin)
        for field, wrong in dict(fingerprint=self.fp, address=self.owner, inviter=self.pin,
                                 kind='card', link='0'*32, id='1'*32, claim_hash='2'*64).items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.call('/intro/approve', dict(target, **{field:wrong}))
        with self.assertRaises(ValueError):
            self.call('/intro/approve', {k:target[k] for k in ('id','address','fingerprint')})
        self.assertEqual(self.claim()['stage'], 'pending')
        self.assertEqual(self.call('/intro/approve', target), {'stage':'approved'})
        self.assertEqual(self.call('/inbox', guest=True), [])
        self.assertTrue(self.service.box.approved(self.owner, self.guest))
        self.assertFalse(self.service.box.approved(self.guest, self.owner))
        self.guest = 'second' + DOMAIN
        self.transfer()
        with self.assertRaises(ValueError):
            self.claim()

    def test_concurrent_decision_is_idempotent_without_replaying_contact(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        self.personal()
        link = self.create()
        self.transfer()
        self.claim()
        target = self.decision(link)
        barrier = Barrier(2)

        def approve(_):
            server = Directory(self.root, self.service.options)
            try:
                barrier.wait(timeout=5)
                return server.dispatch(issue_request(self.owner, self.host, '/intro/approve', target))
            finally:
                server.db.close()

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(list(pool.map(approve, range(2))), [dict(stage='approved')]*2)
        first = dict(id=target['id'], mid=secrets.token_hex(16),
                     body=base64.b64encode(age('age','-r',self.recipient)).decode())
        self.call('/intro/send', first, guest=True)
        with patch.object(self.service, 'activate', side_effect=AssertionError):
            self.assertEqual(self.call('/intro/approve', target), dict(stage='approved'))
        self.assertEqual(self.claim()['stage'], 'sent')
        with self.assertRaises(ValueError):
            self.call('/intro/approve', dict(target, kind='card'))

    def first_session(self):
        self.personal()
        link = self.create('session')
        self.transfer(session=self.proof)
        self.assertEqual(self.claim()['stage'], 'pending')
        return self.decision(link)

    def renewal(self, key, expires):
        proof = sign(key, 'muninn-session-renew+jws', dict(aud=Options.origin, address=self.guest,
                     fingerprint=self.pin, expires=expires))
        return dict(key=key.export_public(as_dict=True), proof=proof)

    def test_renewal_preserves_pin_retires_keys_and_cannot_outlive_approval(self):
        self.service.options = Options(sponsors=(self.fp,),session_owners=(self.fp,))
        link = self.create('session')
        self.transfer(session=self.proof)
        self.claim()
        self.call('/intro/approve', dict(id=link['id'],address=self.guest,fingerprint=self.pin))
        expires = self.claim()['expires']
        start = expires-3600
        identity = self.key
        retired = identity
        self.assertEqual(self.call('/session/lease', guest=True)['expires'], expires)
        for n in range(13):
            with patch('time.time', return_value=start+n*43200):
                new = new_key()
                payload = self.renewal(new, expires)
                for bad in (self.renewal(retired, expires), dict(payload, key=new_key().export_public(as_dict=True)),
                            self.renewal(identity, expires), self.renewal(new, expires+1)):
                    with self.assertRaises(ValueError):
                        self.call('/session/renew', bad, guest=True)
                request = issue_request(self.guest, self.key, '/session/renew', payload)
                rec = self.service.dispatch(request)
                expires = rec['expires']
                self.assertEqual(expires, start+(n+2)*43200)
                with self.assertRaises(ValueError):
                    self.service.dispatch(request)
                with self.assertRaises(ValueError):
                    self.call('/inbox', guest=True)
                retired, self.key = self.key, new
                self.assertEqual(self.call('/inbox', guest=True), [])
                with self.assertRaises(ValueError):
                    self.call('/session/renew', self.renewal(new_key(), expires), guest=True)
                self.assertEqual(self.call('/session/state', {'managed':self.guest})['fingerprint'], self.pin)
        for t in (expires-1, expires):
            with patch('time.time', return_value=t), self.assertRaises(ValueError):
                self.call('/session/renew', self.renewal(new_key(), expires), guest=True)
        with patch('time.time', return_value=expires), self.assertRaises(KeyError):
            self.call('/card/'+self.guest)

    def test_invalid_console_item_keeps_only_public_fields(self):
        from owner_console import Console
        from unittest.mock import Mock
        self.personal()
        link = self.create()
        self.transfer()
        self.claim()
        snapshot = self.call('/intro/list')
        item, = snapshot['items']
        console = Console.__new__(Console)
        console.address = self.owner
        console.device = Mock()
        console.device.api.return_value = snapshot
        snapshot['items'] = [dict(item, claim='bad'), dict(item, fingerprint='0'*64),
                             dict(item, address='<bad>', id='!', fingerprint='!', kind='?')]
        errors = console.state()['items']
        for error, pin, reason in zip(errors, [self.pin, '0'*64], ['claim_invalid','fingerprint_mismatch']):
            self.assertEqual(error, dict(stage='invalid',reason=reason,id=link['id'],
                                         address=self.guest,fingerprint=pin,kind='invite'))
        self.assertEqual(errors[2],dict(stage='invalid',reason='malformed_item'))

    def test_session_console_uses_rotating_auth_and_original_link_signer(self):
        import session_device
        from owner_console import Console
        self.personal()
        with session_device.session(self.guest, self.service.authority.export_public(as_dict=True)) as device:
            self.key = device.signer
            self.recipient = (device.folder/'recipient').read_text()
            link = self.create('session')
            self.transfer(session=self.proof)
            self.claim()
            self.call('/intro/approve', self.decision(link))
            with patch.object(device, 'post', lambda route, packet: self.service.dispatch(packet)):
                self.assertEqual(session_device.verify(device), self.pin)
                prepared = Console(device).create('invite', prepare=True)
                from envelope import parse, verified, public
                key = device.session_key()[0].export_public(as_dict=True)
                req = verified(parse(prepared['signature'], 'muninn-request+jws'), public(key))
                self.assertEqual(req['data']['auth'], key)
                self.assertIn('id',self.service.dispatch(dict(key=key,proof=prepared['signature'])))

    def test_revoke_only_by_inviter_after_link_cleanup(self):
        target = self.first_session()
        self.call('/intro/approve', target)
        expiry = self.claim()['expires']
        _, other = self.issue('other' + DOMAIN, new_key(), generate_identity()[1])
        revoke = dict(address=self.guest, fingerprint=self.pin)
        with patch('time.time', return_value=expiry-1):
            self.call('/intro/list')
            self.assertFalse(self.service.db.execute('SELECT 1 FROM links').fetchone())
            with self.assertRaises(ValueError):
                other('/session/revoke', revoke)
            with self.assertRaises(ValueError):
                self.call('/session/revoke', dict(revoke, fingerprint=self.fp))
            self.assertEqual(self.call('/session/revoke', revoke), {'closed':True})
            for path, data in [('/inbox',None), ('/session/renew',self.renewal(new_key(),expiry))]:
                with self.assertRaises(ValueError):
                    self.call(path, data, guest=True)

    def test_personal_session_without_manager_or_permanent_conversion(self):
        target = self.first_session()
        with self.assertRaises(ValueError):
            self.call('/intro/approve', dict(target, claim_hash='0'*64))
        with self.assertRaises(ValueError):
            self.call('/intro/approve', {k:target[k] for k in ('id','address','fingerprint')})
        with patch.object(Directory, 'MAX_ISSUES', 1), self.assertRaises(ValueError):
            self.call('/intro/approve', target)
        self.assertEqual(self.claim()['stage'], 'pending')
        self.call('/intro/approve', target)
        expires = self.claim()['expires']
        self.assertTrue(time.time() < expires <= time.time()+3600)
        self.assertFalse(self.service.db.execute('SELECT 1 FROM managed_sessions').fetchone())
        self.service = Directory(self.root, Options(self_service=True, device_handoff=True,
            sponsors=(self.fp,), session_owners=(self.fp,self.pin)))
        self.addCleanup(self.service.db.close)
        with patch('time.time', return_value=expires-3500):
            self.call('/intro/approve', target)
            self.assertEqual(self.claim()['expires'], expires)
            self.assertEqual(self.call('/inbox', guest=True), [])
            self.assertIn('card', self.call('/card/'+self.guest))
        for path, data, guest in [('/session/state', {'managed':self.guest}, False),
                                  ('/session/state', None, True), ('/session/start', {}, True),
                                  ('/device/handoff', {}, True)]:
            with self.assertRaises(ValueError):
                self.call(path, data, guest=guest)
        with patch('time.time', return_value=expires):
            with self.assertRaises(ValueError):
                self.call('/inbox', guest=True)
            with self.assertRaises(KeyError):
                self.call('/card/'+self.guest)
            with self.assertRaises(ValueError):
                self.issue(self.guest, new_key(), generate_identity()[1])

    def temporary_inviter(self):
        target = self.first_session()
        self.call('/intro/approve', target)
        expiry = self.claim()['expires']
        self.owner, self.host, self.fp = self.guest, self.key, self.pin
        self.guest, self.key = 'child' + DOMAIN, new_key()
        self.recipient = generate_identity()[1]
        return expiry

    def test_temporary_console_signs_only_for_remaining_lifetime(self):
        import session_device
        from owner_console import Console
        self.personal()
        issuer = self.service.authority.export_public(as_dict=True)
        with session_device.session(self.guest, issuer) as device:
            self.key, self.recipient = device.signer, (device.folder/'recipient').read_text()
            link = self.create('session')
            self.transfer(session=self.proof)
            self.claim()
            self.call('/intro/approve', self.decision(link))
            expiry = self.claim()['expires']
            def api(path, payload=None):
                return self.call(path, payload, guest=True)
            with patch.object(device, 'api', api), patch('time.time', return_value=expiry-45):
                console = Console(device)
                for kind in ('invite','session'):
                    self.assertEqual(console.create(kind)['expires'], expiry)
                session_device.end(device)
                with self.assertRaises(ValueError):
                    console.create('invite')

    def test_temporary_inviter_can_approve_but_not_manage_child(self):
        expiry = self.temporary_inviter()
        with patch('time.time', return_value=expiry-700):
            link = self.create('session')
            self.transfer(session=self.proof)
            self.claim()
            self.call('/intro/approve', self.decision(link))
            self.assertGreater(self.claim()['expires'], expiry)
            with self.assertRaises(ValueError):
                self.call('/session/state', dict(managed=self.guest))
            self.assertTrue(self.service.box.approved(self.owner, self.guest))
        with patch('time.time', return_value=expiry):
            self.assertEqual(self.call('/inbox', guest=True), [])
            with self.assertRaises(KeyError):
                self.call('/card/'+self.owner, guest=True)

    def test_temporary_links_stop_at_expiry_or_early_close(self):
        expiry = self.temporary_inviter()
        with patch('time.time', return_value=expiry-599):
            for kind in ('invite','session','card'):
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    self.create(kind)
        with patch('time.time', return_value=expiry-600):
            link = self.create()
            self.transfer()
            self.claim()
            target = self.decision(link)
            self.assertEqual(self.call('/intro/list')['session_expires'], expiry)
            self.call('/session/end')
            with self.assertRaises(ValueError):
                self.call('/intro/approve', target)
            with self.assertRaises(ValueError):
                self.claim()
            with self.assertRaises(ValueError):
                self.service.intros.progress(dict(proof=self.proof), expiry-600)
            self.assertFalse(self.service.box.approved(self.owner, self.guest))

    def test_temporary_inviter_approves_permanent_guest_once(self):
        self.temporary_inviter()
        link = self.create()
        self.transfer()
        self.claim()
        target = self.decision(link)
        self.service.options = Options()
        with self.assertRaises(ValueError):
            self.call('/intro/approve', target)
        self.service.options = Options(self_service=True)
        self.call('/intro/approve', target)
        self.call('/intro/approve', target)
        self.call('/session/end')
        self.assertEqual(self.call('/inbox', guest=True), [])

    def test_session_request_id_cannot_be_reissued_while_lease_survives(self):
        target = self.first_session()
        self.call('/intro/approve', target)
        with patch('time.time', return_value=self.claim()['expires']-120):
            self.call('/intro/list')  # Original link expired, session is still live.
            with patch('invitations.secrets.token_hex', return_value=target['id']):
                with self.assertRaises(ValueError):
                    self.create('card')

    def test_pre_upgrade_pending_sessions_retain_both_roles(self):
        target = self.first_session()
        # The preceding release stored 'session' and required an allowlisted manager.
        with self.service.db as db:
            db.execute("UPDATE links SET kind='session' WHERE id=?", (target['id'],))
        legacy = {k:target[k] for k in ('id','address','fingerprint')}
        for sponsors, managers in (((),()), ((self.fp,),()), ((),(self.fp,))):
            self.service.options = Options(self_service=True, sponsors=sponsors, session_owners=managers)
            self.assertEqual(self.call('/intro/list')['items'], [])
            with self.assertRaises(ValueError):
                self.call('/intro/approve', legacy)
        self.service.options = Options(self_service=True, sponsors=(self.fp,), session_owners=(self.fp,))
        self.call('/intro/approve', legacy)
        self.assertEqual(self.call('/session/state', dict(managed=self.guest))['owner'], self.fp)
        self.service.options = Options(self_service=True)
        with self.assertRaises(ValueError):
            self.call('/inbox', guest=True)

    def test_personal_card_own_settings_pause_and_expiry(self):
        self.personal()
        self.pin, guest = self.issue(self.guest, self.key, self.recipient)
        self.assertTrue(self.call('/intro/list')['session_invites'])
        link = self.create('card')
        self.assertEqual(self.claim()['stage'], 'pending')
        target = self.decision(link)
        self.assertNotEqual(target['id'], link['id'])
        settings = dict(enabled=False, limit=7, mode='requests')
        with self.assertRaises(ValueError):
            guest('/intro/settings', dict(settings, owner=self.owner))
        for change, other in ((guest, self.call), (self.call, guest)):
            change('/intro/settings', settings)
            self.assertTrue(other('/intro/list')['settings']['enabled'])
            with self.assertRaises(ValueError):
                self.call('/intro/approve', target)
            change('/intro/settings', dict(settings, enabled=True))
        with patch('time.time', return_value=link['exp']):
            with self.assertRaises(ValueError):
                self.call('/intro/approve', target)
        self.assertFalse(self.service.box.approved(self.owner, self.guest))
        self.call('/intro/approve', target)
        self.assertTrue(self.service.box.approved(self.owner, self.guest))

    def test_personal_progress_is_scoped_to_link_not_card_request_id(self):
        self.personal()
        self.pin, guest = self.issue(self.guest, self.key, self.recipient)
        self.create('card')
        request = self.claim()
        # A card applicant knows its request ID. This is not its own link.
        claims = dict(address=self.guest, fingerprint=self.pin, key=self.key.export_public(as_dict=True),
                      kind='invite', aud=Options.origin, id=request['id'], exp=int(time.time())+600)
        proof = sign(self.key, 'muninn-link+jws', claims)
        with self.assertRaises(ValueError):
            guest('/intro/create', dict(proof=proof))
        # Older directories could already contain this collision.
        with self.service.db as db:
            db.execute('INSERT INTO links VALUES(?,?,?,?,?,?)', (claims['id'], self.guest, self.pin,
                       'invite', hashlib.sha256(proof.encode()).hexdigest(), claims['exp']))
        self.assertEqual(self.service.intros.progress(dict(proof=proof), int(time.time())),
                         dict(stage='waiting'))

    def test_personal_pause_never_falls_back_to_pilot_approval(self):
        self.personal()
        link = self.create()
        self.transfer()
        self.claim()
        target = self.decision(link)
        paused = Directory(self.root, Options(sponsors=(self.fp,)))
        self.addCleanup(paused.db.close)
        with self.assertRaises(ValueError):
            paused.approve(self.pin)
        with self.assertRaises(ValueError):
            paused.dispatch(issue_request(self.owner, self.host, '/intro/approve', target))
        self.assertEqual(paused.dispatch(issue_request(self.owner, self.host, '/inbox', None)), [])
        self.assertEqual(self.claim()['stage'], 'pending')
        self.assertEqual(self.call('/intro/approve', target), dict(stage='approved'))

    def test_competing_invitation_cannot_take_reserved_name(self):
        self.personal()
        self.create()
        self.transfer()
        self.assertEqual(self.claim()['stage'], 'pending')
        self.owner, self.host = 'other' + DOMAIN, new_key()
        self.fp, _ = self.issue(self.owner, self.host, generate_identity()[1])
        self.create()
        self.key, self.recipient = new_key(), generate_identity()[1]
        with self.assertRaises(ValueError):
            self.transfer()
        self.assertEqual(self.call('/intro/list')['items'], [])

    def test_invited_personal_issuance_shares_quota_and_rolls_back(self):
        with patch.object(Directory, 'MAX_ISSUES', 1):
            self.personal()
            link = self.create()
            self.transfer()
            self.claim()
            target = self.decision(link)
            with self.assertRaises(ValueError):
                self.call('/intro/approve', target)
            self.assertEqual(self.claim()['stage'], 'pending')
            self.assertFalse(self.service.box.approved(self.owner, self.guest))
            with patch('time.time', return_value=time.time()+61):
                self.call('/intro/approve', target)
                self.assertEqual(self.claim()['stage'], 'approved')
                with self.assertRaises(ValueError):
                    self.issue('other' + DOMAIN, new_key(), generate_identity()[1])

    def test_personal_claim_does_not_follow_changed_device(self):
        self.personal()
        self.pin, _ = self.issue(self.guest, self.key, self.recipient)
        link = self.create()
        self.claim()
        target = self.decision(link)
        # Model the directory's post-handoff pin change on either side.
        for name, pin in ((self.owner, self.fp), (self.guest, self.pin)):
            with self.service.db as db:
                db.execute('UPDATE enrollment SET fp=? WHERE name=?', ('e'*64, name))
            self.assertEqual(self.call('/intro/list')['items'], [])
            with self.assertRaises(ValueError):
                self.call('/intro/approve', target)
            with self.service.db as db:
                db.execute('UPDATE enrollment SET fp=? WHERE name=?', (pin, name))
        self.assertFalse(self.service.box.approved(self.owner, self.guest))

    def test_first_session_requires_both_roles_and_cannot_become_permanent(self):
        sponsor = Options(sponsors=(self.fp,))
        self.service.options = sponsor
        with self.assertRaises(ValueError):
            self.create('session')
        enabled = Options(sponsors=(self.fp,), session_owners=(self.fp,))
        self.service.options = enabled
        link = self.create('session')
        proof = self.proof
        self.transfer(session=proof)
        self.assertEqual(self.claim()['stage'], 'pending')
        target = dict(address=self.guest, fingerprint=self.pin, id=link['id'])
        with self.assertRaises(ValueError):
            self.service.approve(self.pin)
        self.create()
        with self.assertRaises(ValueError):
            self.claim()
        self.proof = proof
        self.service.options = sponsor
        with self.assertRaises(ValueError):
            self.call('/intro/approve', target)
        self.service.options = enabled
        with self.assertRaises(ValueError):
            self.call('/inbox', guest=True)
        self.call('/intro/approve', target)
        self.assertEqual(self.claim()['stage'], 'approved')
        self.assertEqual(self.service.intros.progress({'proof':proof},int(time.time())), {'stage':'approved'})
        self.assertEqual(self.call('/inbox', guest=True), [])
        for path in ('/intro/list','/session/state','/device/handoff'):
            with self.assertRaises(ValueError):
                self.call(path, guest=True)
        self.service.options = sponsor
        with self.assertRaises(ValueError):
            self.call('/inbox', guest=True)
        self.service.options = enabled
        with patch('time.time',return_value=time.time()+3601):
            with self.assertRaises(ValueError):
                self.call('/inbox', guest=True)
            with self.assertRaises(KeyError):
                self.call('/card/'+self.guest)
            self.assertEqual(self.call('/inbox'), [])

    def test_session_link_rejects_regular_device_and_other_claimants(self):
        self.service.options = Options(sponsors=(self.fp,),session_owners=(self.fp,))
        self.create('session')
        self.transfer()
        with self.assertRaises(ValueError):
            self.claim()
        self.service.approve(self.pin)
        with self.assertRaises(ValueError):
            self.claim()
        self.guest = 'new' + DOMAIN
        self.transfer(session=self.proof)
        self.claim()
        self.guest = 'second' + DOMAIN
        with self.assertRaises(ValueError):
            self.transfer(session=self.proof)

    def test_inviter_cannot_restart_expired_invitation(self):
        import session_device
        self.service.options = Options(sponsors=(self.fp,),session_owners=(self.fp,))
        link = self.create('session')
        self.transfer(session=self.proof)
        self.claim()
        self.call('/intro/approve', dict(address=self.guest, fingerprint=self.pin, id=link['id']))
        state = self.call('/session/state', {'managed':self.guest})
        self.assertEqual(state['fingerprint'], self.pin)
        with self.assertRaises(ValueError):
            self.call('/session/state', {'managed':self.owner}, guest=True)
        with self.assertRaises(ValueError):
            self.service.dispatch(issue_request(self.guest,self.host,'/session/state',None))
        with patch('time.time', return_value=state['expires']+1):
            with session_device.session(self.guest,self.service.authority.export_public(as_dict=True)) as d:
                proposal = session_device.offer(d,self.pin)
                with self.assertRaises(ValueError):
                    self.call('/session/start',dict(managed=self.guest,offer=proposal))
                with self.assertRaises(ValueError):
                    self.call('/inbox',guest=True)
                with self.assertRaises(ValueError):
                    self.service.dispatch(issue_request(self.guest,d.signer,'/inbox',None))
        self.assertEqual(self.call('/inbox'),[])

    def test_deployment_requires_explicit_public_pins(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = root/'onboarding.json'
        self.assertEqual(Options.from_file(config), Options())
        config.write_text(json.dumps(dict(sponsors=[self.fp],session_owners=[self.fp])))
        self.assertEqual(Options.from_file(config), Options(sponsors=(self.fp,),session_owners=(self.fp,)))
        for bad in [dict(sponsors=[self.owner]),dict(session_owners=['*']),dict(device_handoff=True)]:
            config.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                Options.from_file(config)

    def test_single_use_and_exact_approval(self):
        with self.assertRaises(ValueError):
            self.create()
        self.service.options = dataclasses.replace(Options(), sponsors=(self.fp,))
        link = self.create()
        self.pin = self.call('/register', dict(recipient=self.recipient), guest=True)['fingerprint']
        with self.assertRaises(ValueError):
            self.claim()
        self.transfer()
        proof = self.proof
        self.proof = sign(new_key(), 'muninn-link+jws', link)
        with self.assertRaises(ValueError):
            self.claim()
        self.proof = proof
        state = self.claim()
        self.assertEqual(state['stage'], 'pending')
        self.assertEqual(state, self.claim())
        with self.assertRaises(ValueError):
            self.call('/inbox', guest=True)
        pending = self.call('/intro/list')['items'][0]
        target = dict(id=pending['id'], address=self.guest, fingerprint=self.pin)
        for bad in [dict(target, fingerprint='0'*64), dict(target, address=self.owner)]:
            with self.assertRaises(ValueError):
                self.call('/intro/approve', bad)
        with self.assertRaises(ValueError):
            self.call('/intro/approve', target, guest=True)
        self.call('/intro/approve', target)
        self.assertEqual(self.claim()['stage'], 'approved')
        self.assertEqual(self.call('/inbox', guest=True), [])
        self.assertTrue(self.service.box.approved(self.owner, self.guest))
        self.assertFalse(self.service.box.approved(self.guest, self.owner))
        self.guest = 'second' + DOMAIN
        self.transfer()
        with self.assertRaises(ValueError):
            self.claim()

    def test_lifecycle(self):
        self.service.options = dataclasses.replace(Options(), sponsors=(self.fp,))
        link = self.create()
        self.transfer()
        ident = self.claim()['id']
        first, reply = secrets.token_hex(16), secrets.token_hex(16)
        send = dict(id=ident, mid=first, body='plaintext')
        with self.assertRaises(ValueError):
            self.call('/intro/send', send, guest=True)
        target = dict(id=ident, address=self.guest, fingerprint=self.pin)
        with patch('time.time',return_value=link['exp']):
            with self.assertRaises(ValueError):
                self.call('/intro/approve', target)
        self.call('/intro/approve', target)
        with self.assertRaises(ValueError):
            self.call('/intro/send', send, guest=True)
        send['body'] = base64.b64encode(age('age','-r',self.recipient)).decode()
        self.call('/intro/send', send, guest=True)
        self.assertEqual(self.claim()['stage'], 'sent')
        self.assertNotIn('body', self.claim())
        self.call('/intro/receive', dict(id=ident, mid=first))
        self.assertEqual(self.claim()['stage'], 'received')
        self.call('/intro/reply', dict(send, mid=reply, parent=first))
        self.assertEqual(self.claim()['stage'], 'reply')
        with self.assertRaises(ValueError):
            self.call('/intro/finish', dict(id=ident, mid=first), guest=True)
        self.call('/intro/finish', dict(id=ident, mid=reply), guest=True)
        self.assertEqual(self.claim()['stage'], 'complete')
        self.assertNotIn('body', self.claim())
        self.assertEqual(self.call('/inbox'), [])

    def test_card_requires_active_and_respects_policy(self):
        self.service.options = dataclasses.replace(Options(), sponsors=(self.fp,))
        self.create('card')
        self.transfer()
        with self.assertRaises(ValueError):
            self.claim()
        self.service.approve(self.pin)
        self.call('/intro/settings', dict(mode='requests', limit=1, enabled=True))
        self.assertEqual(self.claim()['stage'], 'pending')
        with self.assertRaises(ValueError):
            self.service.box.put(self.guest,self.owner,'1',b'opaque',now=0)
        self.call('/intro/settings', dict(mode='open', limit=3, enabled=False))
        with self.assertRaises(ValueError):
            self.claim()
        with self.assertRaises(ValueError):
            self.service.box.put(self.owner,self.guest,'1',b'opaque',now=0)
        self.call('/intro/settings', dict(mode='open', limit=3, enabled=True))
        self.create('card')
        self.assertEqual(self.claim()['stage'], 'approved')
        self.assertFalse(self.service.box.approved(self.owner, self.guest))
