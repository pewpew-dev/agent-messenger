import unittest
import tempfile
import time
from pathlib import Path
from envelope import DEFAULT_ORIGIN, DOMAIN, ORIGIN, new_key, generate_identity, sign


class Network(unittest.TestCase):
    def setUp(self):
        from network import Options, Directory, issue_request
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.server = Directory(self.root, Options())
        self.addCleanup(self.server.db.close)
        self.key = new_key()
        _, self.recipient = generate_identity()
        self.address = 'qa' + DOMAIN
        self.request = lambda path, data=None: issue_request(self.address, self.key, path, data)

    def enroll(self):
        return self.server.dispatch(self.request('/register', {'recipient': self.recipient}))

    def test_legacy_home_and_explicit_transport(self):
        import os
        from unittest.mock import patch
        from device_transition import RelayOnline
        from online import Online, provision
        with patch.dict(os.environ, {'MUNINN_DEVICE_KEY':os.urandom(32).hex()}):
            provision(self.root, self.address)
            marker = self.root / self.address / 'origin'
            self.assertEqual(marker.read_text(), ORIGIN)
            foreign = 'https://other.example.test' if ORIGIN == DEFAULT_ORIGIN else DEFAULT_ORIGIN
            with self.assertRaises(ValueError):
                RelayOnline(self.root, origin=foreign, cafile=None)
            marker.unlink()  # A pre-upgrade home has no origin file.
            if ORIGIN == DEFAULT_ORIGIN:
                Online(self.root).close()
            else:
                with self.assertRaises(ValueError):
                    Online(self.root)
                with self.assertRaises(ValueError):
                    provision(self.root, self.address)
            self.assertFalse(marker.exists())

    def test_alternate_process_binding(self):
        import os
        import subprocess
        import sys
        env = dict(os.environ, MUNINN_ORIGIN='https://mail.example.test:8443')
        subprocess.run([sys.executable, '-B', __file__, str(self.root)], env=env, check=True)

    def test_share_card_round_trip(self):
        import json
        from types import SimpleNamespace
        from online import action, verify_share
        from envelope import public
        record = self.enroll()
        self.server.approve(record['fingerprint'])
        issuer = public(record['issuer'])
        (self.root/'recipient').write_text(self.recipient)
        d = SimpleNamespace(address=self.address, signer=self.key, issuer=issuer, folder=self.root,
                            api=lambda path: self.server.dispatch(self.request(path)))
        shared = action(d, 'share-card', [])
        self.assertEqual(shared['fingerprint'], record['fingerprint'])
        self.assertEqual(shared['routes'], [dict(kind='relay', target='local', priority=10)])
        self.assertEqual(shared['first_contact'], d.api('/card/'+self.address)['first_contact'])
        self.assertNotIn(self.key.export_private(as_dict=True)['d'], json.dumps(shared))
        self.assertEqual(verify_share(shared, issuer, self.address)['address'], self.address)
        for change in (dict(fingerprint='0'*64), dict(routes=[]), dict(first_contact='invalid'),
                       dict(first_contact='open'), dict(address='other' + DOMAIN),
                       dict(proof=sign(new_key(), 'muninn-share+jws', {})), dict(secret='extra')):
            with self.assertRaises(ValueError):
                verify_share(dict(shared, **change), issuer, self.address)
        for key, address in [(new_key(), self.address), (issuer, 'other' + DOMAIN)]:
            with self.assertRaises(ValueError):
                verify_share(shared, key, address)

        import io
        from unittest.mock import patch
        raw = json.dumps(shared)
        with patch('sys.stdin', io.StringIO(raw)):
            result = action(SimpleNamespace(issuer=issuer), 'verify-card', [self.address])
        self.assertEqual(set(result), {'address', 'fingerprint', 'routes', 'first_contact'})
        for bad in ('{"first_contact":"open",' + raw[1:], raw + ' ' * 65537, '[]'):
            with self.assertRaises(ValueError), patch('sys.stdin', io.StringIO(bad)):
                action(d, 'verify-card', [self.address])

    def test_share_card_priorities_and_receiver_binding(self):
        from types import SimpleNamespace
        from online import action, verify_share
        issuer = new_key()
        (self.root/'recipient').write_text(self.recipient)
        routes = [dict(kind='github', target='secondary', priority=20),
                  dict(kind='relay', target='local', priority=5),
                  dict(kind='email', target='backup', priority=20)]
        def directory(path):
            self.assertEqual(path, '/card/' + self.address)
            card = sign(issuer, 'postbox-card+jws', dict(address=self.address, aud=ORIGIN,
                        signing=self.key.export_public(as_dict=True), recipient=self.recipient, routes=routes))
            return dict(card=card, first_contact='contacts')
        d = SimpleNamespace(address=self.address, signer=self.key, issuer=issuer,
                            api=directory, folder=self.root)
        shared = action(d, 'share-card', [])
        self.assertEqual(verify_share(shared, issuer, self.address)['routes'],
                         [routes[1], routes[0], routes[2]])
        with self.assertRaises(ValueError):
            verify_share(dict(shared, routes=routes), issuer, self.address)
        (self.root/'recipient').write_text('different')
        with self.assertRaises(ValueError):
            action(d, 'share-card', [])

    def test_registration_is_not_authority(self):
        record = self.enroll()
        self.assertFalse(record['active'])
        self.assertEqual(record, self.enroll())
        with self.assertRaises(ValueError):
            self.server.dispatch(self.request('/inbox'))
        self.server.approve(record['fingerprint'])
        self.assertTrue(self.enroll()['active'])
        self.assertEqual(self.server.dispatch(self.request('/inbox')), [])

    def test_duplicate_proof_and_forged_address(self):
        from network import issue_request
        self.server.approve(self.enroll()['fingerprint'])
        packet = self.request('/inbox')
        self.server.dispatch(packet)
        with self.assertRaises(ValueError):
            self.server.dispatch(packet)
        with self.assertRaises(ValueError):
            self.server.dispatch(issue_request(self.address, new_key(), '/inbox', None))
        with self.assertRaises(ValueError):
            self.server.dispatch(self.request('/../inbox'))

    def test_untrusted_peer_cannot_dispatch(self):
        from gateway_input import eligible
        valid = dict(sender=self.address, approved=True, mid='0'*32, text='hello', reply_to=None)
        self.assertTrue(eligible(valid, self.address))
        for values in (dict(approved=False), dict(sender='other.test'), dict(reply_to='a'*32)):
            self.assertFalse(eligible({**valid, **values}, self.address))

    def test_encrypted_delivery_acceptance_and_restart(self):
        import os
        from unittest.mock import patch
        from online import Online, provision
        directory=self.server
        def api(device,path,payload=None,headers=None):
            return directory.dispatch(self.request_for(device,path,payload))
        from network import issue_request
        self.request_for=lambda d,p,v: issue_request(d.address,d.signer,p,v)
        with patch.dict(os.environ,{'MUNINN_DEVICE_KEY':os.urandom(32).hex()}),patch.object(Online,'api',api):
            devs=[]
            for label in ('first','second'):
                root=self.root/label
                root.mkdir()
                provision(root,label+DOMAIN)
                dev=Online(root)
                self.addCleanup(dev.close)
                directory.approve(dev.enroll()['fingerprint'])
                self.assertTrue(dev.enroll()['active'])
                devs.append(Online(root))
                self.addCleanup(devs[-1].close)
            a,b=devs
            mid=a.send(b.address,'hello')['accepted']
            self.assertEqual(b.sync()['saved'],1)
            self.assertFalse(b.inbox()[0]['approved'])
            b.accept(a.address)
            b.task_event(a.address,mid,'accept')
            b.task_event(a.address,mid,'start')
            self.assertEqual(a.status(mid)['task']['state'],'running')
            b.send(a.address,'received',mid)
            self.assertEqual(a.sync()['saved'],1)
            self.assertEqual(a.inbox()[0]['text'],'received')
            self.assertEqual(a.sync()['saved'],0)


class IndependentIssue(unittest.TestCase):
    name = 'first' + DOMAIN

    def setUp(self):
        from network import Directory, Options
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config = self.root / 'onboarding.json'
        config.write_text('{"self_service":true}')
        self.options = Options.from_file(config)
        self.server = Directory(self.root, self.options)
        self.addCleanup(self.server.db.close)
        self.key = new_key()
        _, self.recipient = generate_identity()

    def rpc(self, path, data=None, *, name=None, key=None, server=None):
        from network import issue_request
        request = issue_request(name or self.name, key or self.key, path, data)
        return (server or self.server).dispatch(request)

    def challenge(self, **who):
        return self.rpc('/issue/challenge', dict(recipient=self.recipient), **who)['nonce']

    def issue(self, nonce, **who):
        return self.rpc('/issue', dict(recipient=self.recipient, nonce=nonce), **who)

    def test_installed_retry_and_issuer_and_card_checks(self):
        import os
        from unittest.mock import patch
        from network import issue_request
        from online import Online, action, provision
        server = self.server
        class Local(Online):
            fault = 'lost'

            def api(self, path, payload=None, headers=None):
                result = server.dispatch(issue_request(self.address, self.signer, path, payload))
                if self.fault == 'issuer':
                    result['issuer'] = new_key().export_public(as_dict=True)
                if path == '/issue':
                    if self.fault == 'lost':
                        raise TimeoutError()
                    if self.fault == 'card':
                        result['card'] = sign(server.authority, 'postbox-card+jws', dict(
                            address=self.address, aud=ORIGIN, recipient=generate_identity()[1],
                            signing=self.signer.export_public(as_dict=True)))
                return result

        with patch.dict(os.environ, {'MUNINN_DEVICE_KEY': os.urandom(32).hex()}):
            provision(self.root, self.name)
            first = Local(self.root)
            try:
                recipient = first.folder/'recipient'
                original = recipient.read_text()
                recipient.write_text(self.recipient)
                with self.assertRaises(ValueError):
                    action(first, 'issue', [self.name])
                recipient.write_text(original)
                with self.assertRaises(TimeoutError):
                    action(first, 'issue', [self.name])
            finally:
                first.close()
            device = Local(self.root)
            self.addCleanup(device.close)
            pinned = device.pin.read_bytes()
            for device.fault in ('issuer', 'card'):
                with self.assertRaises(ValueError):
                    action(device, 'issue', [self.name])
                self.assertEqual(device.pin.read_bytes(), pinned)
            device.fault = ''
            result = action(device, 'issue', [self.name])
            self.assertIs(result['active'], True)
            self.assertEqual(result, device.enroll())
            self.assertEqual(device.contacts(), [])

    def test_limited_queue_and_issuance_across_restarts(self):
        from unittest.mock import patch
        from network import Directory
        now = int(time.time())
        with patch('time.time', return_value=now), patch.object(Directory, 'MAX_CHALLENGES', 2), \
                patch.object(Directory, 'MAX_ISSUES', 1):
            other = dict(name='other' + DOMAIN)
            nonce = self.challenge()
            second = self.challenge(**other)
            with self.assertRaises(ValueError):
                self.challenge()
            active = self.issue(nonce)
            reopened = Directory(self.root, self.options)
            self.addCleanup(reopened.db.close)
            with self.assertRaises(ValueError):
                self.issue(second, server=reopened, **other)
            self.assertEqual(active, self.issue(self.challenge(), server=reopened))
            with patch('time.time', return_value=now+60):
                with self.assertRaises(ValueError):
                    self.issue(second, **other)
                self.assertTrue(self.issue(self.challenge(**other), **other)['active'])

    def test_pilot_cannot_opt_in_and_pause_preserves_existing_cards(self):
        from network import Directory, Options
        config = self.root / 'onboarding.json'
        config.write_text('{"self_service":1}')
        with self.assertRaises(ValueError):
            Options.from_file(config)
        root = self.root / 'old'
        root.mkdir()
        pilot = Directory(root, Options())
        self.addCleanup(pilot.db.close)
        pending = self.rpc('/register', dict(recipient=self.recipient), server=pilot)
        with self.assertRaises(ValueError):
            self.challenge(server=pilot)
        with self.assertRaises(ValueError):
            Directory(root, self.options)
        self.assertEqual(pending, self.rpc('/register', dict(recipient=self.recipient), server=pilot))
        self.assertFalse(pending['active'])
        active = self.issue(self.challenge())
        paused = Directory(self.root, Options())
        self.addCleanup(paused.db.close)
        with self.assertRaises(ValueError):
            self.challenge(server=paused)
        self.assertEqual(self.rpc('/card/'+self.name, server=paused)['card'], active['card'])

    def test_pilot_independent_issue_preserves_legacy_authority(self):
        import json
        from network import Directory, Options
        root = self.root/'pilot'
        root.mkdir()
        old = Directory(root, Options())
        sponsor = dict(name='owner' + DOMAIN, key=new_key())
        data = dict(recipient=self.recipient)
        pin = self.rpc('/register', data, server=old, **sponsor)['fingerprint']
        old.approve(pin)
        card = self.rpc('/card/'+sponsor['name'], server=old, **sponsor)['card']
        old.db.close()
        config = root/'onboarding.json'
        config.write_text(json.dumps(dict(pilot_issuance=True, sponsors=[pin], session_owners=[pin])))
        options = Options.from_file(config)
        pilot = Directory(root, options)
        self.addCleanup(pilot.db.close)
        self.assertFalse(pilot.personal)
        before = self.rpc('/intro/list', server=pilot, **sponsor)
        self.assertTrue(before['session_invites'] and before['managed_sessions'])
        nonce = self.challenge(server=pilot)
        result = self.issue(nonce, server=pilot)
        self.assertTrue(result['active'])
        self.assertEqual(self.rpc('/card/'+self.name, server=pilot)['card'], result['card'])
        self.assertEqual(before, self.rpc('/intro/list', server=pilot, **sponsor))
        self.assertEqual(card, self.rpc('/card/'+sponsor['name'], server=pilot, **sponsor)['card'])
        self.assertEqual(pilot.owner_members(self.name, int(time.time())), {})
        self.assertFalse(pilot.intros.managed_invites(result['fingerprint']))
        with self.assertRaises(ValueError):
            self.rpc('/intro/list', server=pilot)
        with self.assertRaises(ValueError):
            self.issue(nonce, server=pilot)
        paused = Directory(root, Options(sponsors=(pin,), session_owners=(pin,)))
        self.addCleanup(paused.db.close)
        self.assertFalse(paused.personal)
        with self.assertRaises(ValueError):
            self.challenge(server=paused)
        self.assertEqual(self.rpc('/card/'+self.name, server=paused)['card'], result['card'])
        with self.assertRaises(ValueError):
            Directory(root, self.options)

    def test_pilot_limits_and_reservations_survive_restart(self):
        from network import Directory, Options
        from unittest.mock import patch
        root = self.root/'existing'
        root.mkdir()
        options = Options(pilot_issuance=True)
        for raw in ('{"pilot_issuance":1}', '{"pilot_issuance":true,"self_service":true}'):
            config = self.root/'onboarding.json'
            config.write_text(raw)
            with self.assertRaises(ValueError):
                Options.from_file(config)
        for invalid in (root, self.root):
            with self.assertRaises(ValueError):
                Directory(invalid, options)
        Directory(root, Options()).db.close()
        pilot = Directory(root, options)
        self.addCleanup(pilot.db.close)
        with patch('time.time', return_value=int(time.time())), patch.object(Directory, 'MAX_ISSUES', 1):
            nonce = self.challenge(server=pilot)
            pending = self.rpc('/register', dict(recipient=self.recipient), server=pilot)
            with self.assertRaises(ValueError):
                self.issue(nonce, server=pilot)
            with self.assertRaises(ValueError):
                self.challenge(server=pilot)
            other = dict(name='other' + DOMAIN, server=pilot)
            issued = self.issue(self.challenge(**other), **other)
            other['server'] = restarted = Directory(root, options)
            self.addCleanup(restarted.db.close)
            self.assertEqual(issued, self.issue(self.challenge(**other), **other))
            blocked = dict(name='third' + DOMAIN, server=restarted)
            with self.assertRaises(ValueError):
                self.issue(self.challenge(**blocked), **blocked)
            self.assertIsNone(restarted.db.execute('SELECT 1 FROM enrollment WHERE name=?',
                                                   (blocked['name'],)).fetchone())
            self.assertEqual(restarted.approve(pending['fingerprint']), self.name)
            self.assertFalse(restarted.db.execute('SELECT 1 FROM quota_registrations').fetchone())

    def test_binding_and_rollback(self):
        from network import issue_request
        from unittest.mock import patch
        nonce = self.challenge()
        data = dict(recipient=self.recipient, nonce=nonce)
        host = 'https://' + DOMAIN[1:]
        wrong_port = host + ':8443' if ORIGIN == host else host
        for packet in (issue_request(self.name, self.key, '/issue', data, wrong_port),
                       issue_request(self.name, new_key(), '/issue', data),
                       issue_request(self.name, self.key, '/issue', dict(data, recipient=generate_identity()[1])),
                       issue_request('other' + DOMAIN, self.key, '/issue', data),
                       issue_request(self.name, self.key, '/register', data)):
            with self.assertRaises(ValueError):
                self.server.dispatch(packet)
        with patch('network.sign', side_effect=OSError), self.assertRaises(OSError):
            self.issue(nonce)
        self.assertFalse(self.server.db.execute('SELECT 1 FROM enrollment').fetchone())
        self.assertTrue(self.issue(nonce)['active'])
        with self.assertRaises(ValueError):
            self.challenge(key=new_key())

    def test_pending_transfer_reserves_name_even_after_challenge(self):
        nonce = self.challenge()
        hello = self.server.handshake.begin(dict(address=self.name, hello='MUNINN HELLO'))
        rec = self.rpc('/replace', dict(ticket=hello['ticket'], recipient=self.recipient))
        self.assertFalse(rec['active'])
        with self.assertRaises(ValueError):
            self.issue(nonce)
        for key in (self.key, new_key()):
            with self.assertRaises(ValueError):
                self.challenge(key=key)
        with self.assertRaises(ValueError):
            self.rpc('/inbox')

    def test_live_claim_outlasts_pending_transfer(self):
        from unittest.mock import patch
        owner = dict(name='owner' + DOMAIN, key=new_key())
        pin = self.issue(self.challenge(**owner), **owner)['fingerprint']
        start = int(time.time())
        with patch('time.time', return_value=start):
            hello = self.server.handshake.begin(dict(address=self.name, hello='MUNINN HELLO'))
            rec = self.rpc('/replace', dict(ticket=hello['ticket'], recipient=self.recipient))
        with patch('time.time', return_value=start+3500):
            claims = dict(kind='invite', id='c'*32, address=owner['name'], aud=self.options.origin,
                          fingerprint=pin, key=owner['key'].export_public(as_dict=True), exp=start+7100)
            proof = sign(owner['key'], 'muninn-link+jws', claims)
            self.rpc('/intro/create', dict(proof=proof), **owner)
            rec = self.rpc('/intro/claim', dict(owner=owner['name'], proof=proof, fingerprint=rec['fingerprint']))
            self.assertEqual(rec['stage'], 'pending')
        other = new_key()
        with patch('time.time', return_value=start+3601):
            self.rpc('/inbox', **owner)  # Commit expiry cleanup before the competing request.
            for key in (other, self.key):
                with self.assertRaises(ValueError):
                    self.challenge(key=key)
        with patch('time.time', return_value=start+7100):
            self.assertTrue(self.issue(self.challenge(key=other), key=other)['active'])

    def test_session_reservation_and_active_session_are_not_personal(self):
        from invitations import personal_decision
        from network import Options
        owner = dict(name='owner' + DOMAIN, key=new_key())
        pin = self.issue(self.challenge(**owner), **owner)['fingerprint']
        claims = dict(kind='session', id='b'*32, address=owner['name'], aud=Options.origin,
                      fingerprint=pin, key=owner['key'].export_public(as_dict=True), exp=int(time.time())+300)
        proof = sign(owner['key'], 'muninn-link+jws', claims)
        self.rpc('/intro/create', dict(proof=proof), **owner)
        hello = self.server.handshake.begin(dict(address=self.name, hello='MUNINN HELLO'))
        rec = self.rpc('/replace', dict(ticket=hello['ticket'], recipient=self.recipient, session=proof))
        claim = self.rpc('/intro/claim', dict(owner=owner['name'], proof=proof, fingerprint=rec['fingerprint']))
        self.assertEqual(claim['stage'], 'pending')
        with self.assertRaises(ValueError):
            self.challenge()
        item, = self.rpc('/intro/list', **owner)['items']
        target = dict(address=self.name, id=claim['id'], fingerprint=rec['fingerprint'])
        self.rpc('/intro/approve', personal_decision(target, pin, item['link'], 'session', item['claim']), **owner)
        self.assertEqual(self.rpc('/inbox'), [])
        with self.assertRaises(ValueError):
            self.challenge()
        self.rpc('/session/end')
        with self.assertRaises(ValueError):
            self.challenge(key=new_key())

    def test_concurrent_signers_only_one_wins(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from network import Directory
        gate = Barrier(2, timeout=10)
        def compete(key):
            server = Directory(self.root, self.options)
            try:
                nonce = self.challenge(key=key, server=server)
                gate.wait()
                try:
                    return self.issue(nonce, key=key, server=server)
                except ValueError:
                    return None
            finally:
                server.db.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            winners = [result for result in pool.map(compete, (self.key, new_key())) if result]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.server.db.execute('SELECT fp,card FROM enrollment').fetchall(),
                         [(winners[0]['fingerprint'], winners[0]['card'])])

    def test_first_and_next_are_ordinary_active_devices(self):
        from envelope import check_card, public
        from network import fingerprint
        for who in ({}, dict(name='other' + DOMAIN, key=new_key())):
            name = who.get('name', self.name)
            nonce = self.challenge(**who)
            with self.assertRaises(ValueError):
                self.rpc('/inbox', **who)
            result = self.issue(nonce, **who)
            self.assertIs(result['active'], True)
            card = check_card(result['card'], public(result['issuer']), name)
            key = who.get('key', self.key).export_public(as_dict=True)
            self.assertEqual((card['signing'], card['recipient']), (key, self.recipient))
            self.assertEqual(result['fingerprint'], fingerprint(name, key, self.recipient))
            self.assertEqual(self.rpc('/inbox', **who), [])
            own = self.rpc('/intro/list', **who)
            self.assertEqual(own['items'], [])
            self.assertTrue(own['session_invites'])
            with self.assertRaises(ValueError):
                self.issue(nonce, **who)
            self.assertEqual(result, self.issue(self.challenge(**who), **who))
        self.assertFalse(self.server.db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='issued_addresses'").fetchone())
        self.assertEqual(self.server.db.execute('SELECT count(*) FROM contact_state').fetchone(), (0,))


if __name__ == '__main__':
    # Run with isolated process startup configuration. No outside network.
    import dataclasses
    import json
    import os
    import sys
    from unittest.mock import patch
    from envelope import check_card
    from network import Directory, Options
    from online import Online, provision

    from connect_agent import main

    case = unittest.TestCase()
    origin = os.environ['MUNINN_ORIGIN']
    case.assertEqual(Options.origin, origin)
    home = Path(sys.argv[1]) / 'alt'
    home.mkdir()
    directory = Directory(home, Options())
    os.environ['MUNINN_DEVICE_KEY'] = os.urandom(32).hex()
    name, peer = 'host.mail.example.test', 'other.mail.example.test'
    provision(home, name)
    with patch('sys.argv', ['connect','host',peer]), patch('subprocess.run', side_effect=InterruptedError) as call:
        with case.assertRaises(InterruptedError):
            main()
        case.assertEqual(call.call_args.args[0][-2:], ['join',name])
    with patch('urllib.request.build_opener') as http:
        def dispatch(request, timeout):
            case.assertEqual(request.full_url, origin+'/v1/rpc')
            result = directory.dispatch(json.loads(request.data))
            response = http.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = json.dumps(result).encode()
            return http.return_value.open.return_value
        http.return_value.open.side_effect = dispatch
        d = Online(home)
        fp = d.enroll()['fingerprint']
        d.close()
        directory.approve(fp)
        directory.options = dataclasses.replace(directory.options, sponsors=(fp,))
        d = Online(home)
        raw = d.api('/card/'+name)['card']
        card = check_card(raw, d.issuer, name)
        case.assertEqual(card['aud'], origin)
        for aud in (None, origin[:-1]+'4'):
            fields = dict(card, aud=aud)
            if aud is None:
                del fields['aud']
            with case.assertRaises(ValueError):
                check_card(sign(directory.authority,'postbox-card+jws',fields), d.issuer, name)
        claims = dict(kind='invite', id='b'*32, address=name, aud=origin, fingerprint=fp,
                      key=d.signer.export_public(as_dict=True), exp=int(time.time())+300)
        proof = sign(d.signer, 'muninn-link+jws', claims)
        case.assertEqual(d.api('/intro/create', {'proof':proof})['id'], claims['id'])
        bad = sign(d.signer, 'muninn-link+jws', dict(claims, aud=origin[:-1]+'4', id='a'*32))
        with case.assertRaises(ValueError):
            d.api('/intro/create', {'proof':bad})
        d.close()
        directory.db.close()
        pin = d.pin.read_bytes()
        for value in (origin[:-1]+'4', ''):
            (home/name/'origin').write_text(value)
            with case.assertRaises(ValueError):
                Online(home)
            with case.assertRaises(ValueError):
                provision(home, name)
            case.assertEqual(d.pin.read_bytes(), pin)
