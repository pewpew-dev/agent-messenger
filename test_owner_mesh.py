"""Owner contact fan-out is not a grant, a quota group, or a new identity."""
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from envelope import DOMAIN, new_key, parse, verified
from network import Directory, Options, SessionExpired, issue_request
from online import Online, action, provision


class IndependentDevices(unittest.TestCase):
    def open_relay(self):
        return Directory(self.root, Options(self_service=True))

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.d = self.open_relay()
        self.addCleanup(self.d.db.close)
        self.enterContext(patch.object(Online, 'post', lambda _, route, packet: self.d.dispatch(packet)))
        self.pins = {}
        self.a, self.b, self.c = [self.issue(label) for label in ('a','b','c')]

    def issue(self, label):
        home = self.root / label
        home.mkdir()
        cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        provision(home, label+DOMAIN, cipher=cipher)
        device = Online(home, cipher=cipher)
        self.addCleanup(device.close)
        self.pins[device] = device.enroll(independent=True)['fingerprint']
        return device

    def request(self, new, existing):
        return action(new, 'owner-request', [existing.address, self.pins[existing]])['ref']

    def confirm(self, existing, new, ref):
        return action(existing, 'owner-confirm', [new.address, self.pins[new], ref])

    def payload(self, sender, peer, **extra):
        return dict(fingerprint=self.pins[sender], peer=peer.address, peer_fp=self.pins[peer], **extra)


class SelfServiceMesh(IndependentDevices):
    def test_username_groups_and_pinned_contact(self):
        a,b,c = self.a,self.b,self.c
        identify = lambda device: action(device,'username',[])['username']
        self.assertNotEqual(identify(a),identify(b))
        self.assertEqual(action(a,'username',['alice'])['username'],'alice')
        self.assertEqual(action(c,'username',['bob'])['username'],'bob')
        for device, username in ((b,'alice'),(c,'alice'),(b,'A!'),(a,'change')):
            with self.assertRaises(ValueError):
                action(device,'username',[username])
        self.confirm(a,b,self.request(b,a))
        self.assertEqual(identify(b),'alice')
        with self.assertRaises(ValueError):
            self.request(c,a)
        self.d.db.close()
        self.d = self.open_relay()
        self.addCleanup(self.d.db.close)
        roster = action(c,'lookup',['alice'])
        self.assertEqual(roster['agents'], [dict(handle='alice/'+d.address.split('.')[0],
            address=d.address,fingerprint=self.pins[d]) for d in (a,b)])
        self.assertEqual(c.contacts(),[])
        with self.assertRaises(ValueError):
            action(c,'user-connect',['alice/b',self.pins[a]])
        self.assertFalse(self.d.box.approved(c.address,b.address))
        action(c,'user-connect',['alice/b',self.pins[b]])
        self.assertTrue(self.d.box.approved(c.address,b.address))
        self.assertFalse(self.d.box.approved(b.address,c.address))
        self.assertFalse(self.d.box.approved(c.address,a.address))
        action(b,'user-connect',['bob/c',self.pins[c]])
        with patch('sys.stdin.read',return_value='hello'):
            with self.assertRaises(ValueError):
                action(c,'send',['alice/a'])
            mid = action(c,'send',['alice/b'])['accepted']
        self.assertEqual(b.sync()['saved'],1)
        self.assertEqual(b.inbox()[0]['mid'],mid)
        self.assertFalse(self.d.db.execute('SELECT 1 FROM tasks').fetchone())

    def test_existing_cohort_can_register_but_lookup_is_not_authority(self):
        a,b,c = self.a,self.b,self.c
        self.confirm(a,b,self.request(b,a))
        action(b,'username',['team'])
        self.assertEqual(action(a,'username',[])['username'],'team')
        ref = self.request(c,a)
        action(c,'username',['another'])
        with self.assertRaises(ValueError):
            self.confirm(a,c,ref)
        prior = c.api('/users/lookup',dict(username='team',nonce=secrets.token_hex(16)))
        with patch.object(c,'api',return_value=prior), self.assertRaises(ValueError):
            action(c,'lookup',['team'])
        with self.assertRaises(ValueError):
            c.api('/users/connect',dict(username='team',sender=b.address,fingerprint=self.pins[a]))
        self.assertEqual(c.contacts(),[])
        self.assertEqual(c.owner_contacts(),[])

    def test_forgery_wrong_signer_and_cross_owner_takeover(self):
        a,b,c = self.a,self.b,self.c
        request = self.payload(b,a)
        fake = issue_request(b.address, c.signer, '/owner/request', request)
        with self.assertRaises(ValueError):
            self.d.dispatch(fake)
        ref = self.request(b,a)
        confirm = self.payload(a,b,ref=ref)
        forged = issue_request(a.address, c.signer, '/owner/confirm', confirm)
        forged['key'] = a.signer.export_public(as_dict=True)
        with self.assertRaisesRegex(ValueError,'invalid signature'):
            self.d.dispatch(forged)
        with self.assertRaises(ValueError):
            self.confirm(c,b,ref)
        with self.assertRaises(ValueError):
            self.confirm(a,c,ref)
        with self.assertRaises(ValueError):
            a.api('/owner/confirm',dict(confirm,peer_fp=self.pins[c]))
        self.assertEqual(b.owner_contacts(), [])
        self.confirm(a,b,ref)
        with self.assertRaises(ValueError):
            self.request(b,c)
        self.assertEqual(c.owner_contacts(), [])
        self.assertEqual(b.owner_contacts(), [a.address])

    def test_replay_expiry_reissue_and_changed_anchor(self):
        a,b,c = self.a,self.b,self.c
        packet = issue_request(b.address,b.signer,'/owner/request',self.payload(b,a))
        old = self.d.dispatch(packet)['ref']
        with self.assertRaises(ValueError):
            self.d.dispatch(packet)
        ref = self.request(b,a)
        with self.assertRaises(ValueError):
            self.confirm(a,b,old)
        with patch('time.time',return_value=time.time()+601), self.assertRaises(ValueError):
            self.confirm(a,b,ref)
        other = self.request(c,a)
        decision = issue_request(a.address,a.signer,'/owner/confirm',self.payload(a,b,ref=ref))
        self.d.dispatch(decision)
        with self.assertRaises(ValueError):
            self.d.dispatch(decision)
        with self.assertRaises(ValueError):
            self.confirm(a,b,ref)
        with self.assertRaises(ValueError):
            self.confirm(a,c,other)
        self.assertEqual(c.owner_contacts(), [])

    def test_shared_invitation_budget_and_ten_other_devices(self):
        a,b,c = self.a,self.b,self.c
        self.confirm(a,b,self.request(b,a))
        ledger = self.d.intros.quotas
        self.assertEqual(ledger.principal(a.address),ledger.principal(b.address))
        for i in range(9):
            new = self.issue('extra'+str(i))
            self.confirm(b,new,self.request(new,b))
        self.assertEqual(len(a.owner_contacts()),10)
        with self.assertRaisesRegex(ValueError,'agent_limit'):
            self.confirm(a,c,self.request(c,a))
        self.assertNotEqual(ledger.principal(a.address),ledger.principal(c.address))
        self.assertEqual(c.owner_contacts(), [])
        a.api('/contact/accept',dict(sender=c.address))
        self.assertTrue(self.d.box.approved(a.address,c.address))
        self.assertFalse(self.d.box.approved(b.address,c.address))
        self.assertEqual(ledger.status(a.address)['connections'],dict(own=10,external=1))
        self.assertEqual(ledger.status(a.address)['agents'],dict(limit=10,used=10,remaining=0))
        self.assertEqual(ledger.status(a.address)['invites'],dict(limit=5,remaining=5))

    def test_external_contacts_neither_use_slots_nor_propagate(self):
        a,b,c = self.a,self.b,self.c
        action(a,'username',['alice'])
        action(c,'username',['carol'])
        self.confirm(a,b,self.request(b,a))
        ledger = self.d.intros.quotas
        for i in range(9):
            x = self.issue('outside'+str(i))
            (a if i%2 else b).api('/contact/accept',dict(sender=x.address))
        self.assertEqual(ledger.status(b.address)['agents'],dict(limit=10,remaining=9,used=1))
        for d in (a,b):
            d.api('/contact/accept',dict(sender=x.address))
            self.assertFalse(self.d.box.approved(d.address,c.address))
            self.assertNotIn(c.address,[item['address'] for item in d.contacts()])
            action(d,'user-connect',['carol/c',self.pins[c]])
            self.assertTrue(self.d.box.approved(d.address,c.address))
            self.assertEqual(ledger.status(d.address)['agents'],dict(limit=10,remaining=9,used=1))
        self.assertEqual(ledger.status(c.address)['agents']['used'],0)

    def test_two_decisions_make_full_mesh_before_any_pickup(self):
        a,b,c = self.a,self.b,self.c
        ref = self.request(b,a)
        self.assertEqual(a.owner_contacts(), [])
        self.assertEqual(self.confirm(a,b,ref)['owner'], [b.address])
        self.confirm(b,c,self.request(c,b))
        self.assertEqual(self.d.db.execute('SELECT count(*) FROM owner_edges').fetchone(), (6,))
        for device in (a,b,c):
            self.assertCountEqual(device.owner_contacts(), [x.address for x in (a,b,c) if x!=device])
            self.assertEqual(self.d.intros.quotas.status(device.address)['connections'], dict(own=2,external=0))
        self.assertFalse(self.d.db.execute('SELECT 1 FROM tasks').fetchone())


class PilotGroups(SelfServiceMesh):
    def open_relay(self):
        if not (self.root/'mail.db').exists():
            Directory(self.root, Options()).db.close()
        self.config = self.root/'onboarding.json'
        self.config.write_text('{"pilot_owner_groups":true,"pilot_issuance":true}')
        return Directory(self.root, Options.from_file(self.config))

    def test_pairing_independent_of_address_issuance(self):
        a,b = self.a,self.b
        self.d.options = Options(pilot_issuance=True)
        with self.assertRaises(ValueError):
            self.request(b,a)
        self.assertFalse(self.d.db.execute('SELECT 1 FROM owner_requests').fetchone())
        self.d.db.close()
        self.config.write_text('{"pilot_owner_groups":true}')
        self.d = Directory(self.root, Options.from_file(self.config))
        self.addCleanup(self.d.db.close)
        self.assertFalse(self.d.personal)
        self.assertIsNone(self.d.challenges)
        with self.assertRaisesRegex(ValueError,'independent issuance disabled'):
            a.enroll(independent=True)
        ref = self.request(b,a)
        self.d.options = Options()
        with self.assertRaises(ValueError):
            self.confirm(a,b,ref)
        self.assertEqual(b.owner_contacts(), [])
        self.d.options = Options.from_file(self.config)
        self.confirm(a,b,ref)
        self.assertEqual(b.owner_contacts(), [a.address])

    def test_legacy_unscoped_ref_cannot_cross_policies(self):
        a,b = self.a,self.b
        ref = self.request(b,a)
        # A previous pilot pair policy recorded a NULL cohort for two singletons.
        with self.d.db as db:
            db.execute('UPDATE owner_requests SET cohort=NULL WHERE ref=?',(ref,))
        with self.assertRaises(ValueError):
            self.confirm(a,b,ref)
        self.assertEqual(a.owner_contacts(), [])

    def test_different_addresses_with_one_signer_are_not_two_devices(self):
        a = self.a
        alias = 'alias'+DOMAIN

        def issue(path, **extra):
            payload = dict(recipient=(a.folder/'recipient').read_text(), **extra)
            return self.d.dispatch(issue_request(alias,a.signer,path,payload))

        challenge = issue('/issue/challenge')
        pin = issue('/issue', nonce=challenge['nonce'])['fingerprint']
        self.assertNotEqual(pin,self.pins[a])
        with self.assertRaises(ValueError):
            a.api('/owner/request',dict(peer=alias,peer_fp=pin,fingerprint=self.pins[a]))
        self.assertFalse(self.d.db.execute('SELECT 1 FROM owner_requests').fetchone())

    def test_disabled_device_session_and_mismatched_card(self):
        a,b,c = self.a,self.b,self.c
        ref = self.request(b,a)
        with self.d.db as db:
            db.execute('INSERT INTO connection_settings(recipient,enabled,quota) VALUES(?,0,3)',(b.address,))
        with self.assertRaises(ValueError):
            self.confirm(a,b,ref)
        with self.d.db as db:
            db.execute('UPDATE connection_settings SET enabled=1 WHERE recipient=?',(b.address,))
            db.execute('INSERT INTO sessions VALUES(?,?,NULL,?)',(b.address,self.pins[b],int(time.time())+60))
        with self.assertRaises(ValueError):
            a.api('/owner/confirm',self.payload(a,b,ref=ref))
        with self.d.db as db:
            db.execute('UPDATE enrollment SET card=(SELECT card FROM enrollment WHERE name=?) WHERE name=?',
                       (b.address,c.address))
        with self.assertRaises(ValueError):
            c.api('/owner/request',self.payload(c,a))
        self.assertFalse(self.d.db.execute('SELECT 1 FROM owner_devices').fetchone())

    def test_pilot_policy_is_strict_and_requires_an_existing_pilot(self):
        for invalid in ('1','"true"','null','[]'):
            self.config.write_text('{"pilot_owner_groups":'+invalid+'}')
            with self.assertRaises(ValueError):
                Options.from_file(self.config)
        with self.assertRaises(ValueError):
            Options(self_service=True, pilot_owner_groups=True)
        root = self.root/'empty'
        root.mkdir()
        with self.assertRaises(ValueError):
            Directory(root, Options(pilot_owner_groups=True))
        Directory(root, Options(self_service=True)).db.close()
        with self.assertRaises(ValueError):
            Directory(root, Options(pilot_owner_groups=True))

    def test_authority_stays_with_the_original_manager(self):
        a,b = self.a,self.b
        managers = (self.pins[a],)
        self.d.options = Options(pilot_owner_groups=True, sponsors=managers, session_owners=managers)
        self.confirm(a,b,self.request(b,a))
        self.assertTrue(self.d.intros.managed_invites(self.pins[a]))
        self.assertFalse(self.d.intros.managed_invites(self.pins[b]))
        a.api('/intro/list')
        with self.assertRaises(ValueError):
            b.api('/intro/list')
        self.assertFalse(self.d.db.execute('SELECT 1 FROM tasks').fetchone())


class Mesh(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.open()
        self.enterContext(patch.object(Online, 'post', lambda _, route, packet: self.d.dispatch(packet)))
        self.pins = {}
        self.a, self.b, self.c, self.x = [self.agent(label) for label in ('a','b','c','external')]

    def open(self):
        self.d = Directory(self.root, Options())
        self.addCleanup(self.d.db.close)

    def agent(self, label, owner=None):
        root = self.root / label
        root.mkdir()
        cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        provision(root, label+DOMAIN, cipher=cipher)
        d = Online(root, cipher=cipher)
        self.addCleanup(d.close)
        pin = d.enroll()['fingerprint']
        self.pins[d.address] = pin
        self.d.approve(pin, owner_pin=self.pins[owner.address] if owner else None)
        return d

    def bind(self, *agents):
        self.d.bind_owner({a.address:self.pins[a.address] for a in agents})

    def roster(self, agent):
        nonce = secrets.token_hex(16)
        rec = agent.api('/contacts/owner', dict(nonce=nonce))
        claims = verified(parse(rec['proof'],'muninn-contacts+jws'),agent.issuer)
        self.assertEqual((claims['address'],claims['fingerprint'],claims['nonce'],claims['aud']),
                         (agent.address,self.pins[agent.address],nonce,Options.origin))
        return [p['address'] for p in claims['peers']]

    def test_four_legacy_peers_keep_queued_mail_and_reply_after_opening_registration(self):
        peers = [self.a, self.b, self.c, self.x]
        self.bind(*peers)
        for agent in peers:
            agent.owner_contacts()
        mids = [a.send(b.address, 'before upgrade')['accepted']
                for a,b in zip(peers,peers[1:]+peers[:1])]
        self.d.db.close()
        self.d = Directory(self.root, Options(pilot_issuance=True))
        self.addCleanup(self.d.db.close)
        for a,b,mid in zip(peers,peers[1:]+peers[:1],mids):
            self.assertCountEqual(self.roster(a), [p.address for p in peers if p != a])
            self.assertEqual(b.sync()['saved'],1)
            self.assertEqual(b.inbox()[0]['mid'],mid)
            self.assertTrue(b.inbox()[0]['approved'])
            self.assertEqual(a.status(mid)['status'],'acknowledged')
        for a,b,mid in zip(peers,peers[1:]+peers[:1],mids):
            reply = b.send(a.address, 'after upgrade', mid)['accepted']
            self.assertEqual(a.sync()['saved'],1)
            received, = [m for m in a.inbox() if m['mid']==reply]
            self.assertEqual((received['reply_to'],received['text']), (mid,'after upgrade'))
            self.assertEqual(b.status(reply)['status'],'acknowledged')
        self.assertFalse(self.d.db.execute('SELECT 1 FROM tasks').fetchone())

    def test_one_verified_pair_extends_group_without_inheriting_external_contacts(self):
        a,b,c,x = self.a,self.b,self.c,self.x
        b.api('/contact/accept',dict(sender=x.address))
        self.d.intros.quotas.group_existing({i.address:self.pins[i.address] for i in (a,x)})
        self.assertEqual(self.roster(x), [])
        self.bind(a,b)
        self.bind(c,b)
        fourth = self.agent('fourth',owner=c)
        self.open()
        agents = [a,b,c,fourth]
        for i in agents:
            self.assertCountEqual(self.roster(i), [j.address for j in agents if j!=i])
            for j in agents:
                self.assertEqual(i.api('/card/'+j.address)['approved'],i!=j)
        self.assertEqual(self.roster(x), [])
        self.assertFalse(x.api('/card/'+a.address)['approved'])
        self.assertTrue(x.api('/card/'+b.address)['approved'])
        self.assertFalse(b.api('/card/'+x.address)['approved'])
        self.assertFalse(self.d.db.execute('SELECT 1 FROM tasks').fetchone())
        with self.assertRaises(ValueError):
            x.api('/contacts/owner',dict(nonce='1'*32,owner=a.address))
        with self.assertRaises(ValueError):
            self.d.dispatch(issue_request(a.address,new_key(),'/contacts/owner',dict(nonce='1'*32)))

    def test_interrupted_session_keeps_request_checks_but_wakes_and_acks_once(self):
        a,b,c = self.a,self.b,self.c
        now = int(time.time())
        with self.d.db as db:
            db.execute('INSERT INTO sessions VALUES(?,?,NULL,?)',(b.address,self.pins[b.address],now+3600))
        self.d.personal = True
        self.bind(a,c)
        mids = [a.send(b.address,'ping')['accepted'] for _ in range(2)]
        self.assertFalse(b.wake()['wake'])
        self.bind(a,b)
        self.assertTrue(b.wake()['wake'])
        self.assertEqual([row['pending'] for row in b.api('/inbox')],[True,True])
        self.assertEqual(action(b,'contacts',[]),[dict(address=i.address,state='accepted') for i in (a,c)])
        self.assertEqual(b.sync(),dict(saved=2,rejected=0))
        self.assertEqual(b.sync(),dict(saved=0,rejected=0))
        self.assertFalse(b.wake()['wake'])
        self.assertEqual([a.status(mid)['status'] for mid in mids],['acknowledged']*2)
        with patch('time.time',return_value=now+3601):
            self.assertEqual(self.roster(c), [a.address])
            self.assertEqual(self.d.intros.quotas.status(c.address)['connections'],dict(own=1,external=0))
            self.assertNotIn(b.address,[r['address'] for r in action(c,'contacts',[]) if r['state']=='accepted'])
            with self.assertRaises(SessionExpired):
                self.roster(b)

    def test_expired_member_frees_slot_at_deadline_without_detaching_pin(self):
        a,b,c = self.a,self.b,self.c
        owner = self.pins[a.address]
        self.d.options = Options(sponsors=(owner,),session_owners=(owner,))
        expiry = int(time.time())+600
        with self.d.db as db:
            db.execute('INSERT INTO sessions VALUES(?,?,?,?)',
                       (b.address,owner,json.dumps(a.signer.export_public(as_dict=True)),expiry))
        self.bind(a,b,c,self.agent('third'))
        def check(own, external):
            quota = a.api('/intro/list')['quota']
            self.assertEqual(quota['connections'],dict(own=own,external=external))
            self.assertEqual(quota['agents'],dict(limit=10,used=own,remaining=10-own))
            self.assertEqual(len(self.roster(a)),own)
        with patch('time.time',return_value=expiry-1):
            check(3,0)
        with patch('time.time',return_value=expiry):
            check(2,0)
            for i in range(8):
                self.agent('member'+str(i),a)
            check(10,0)
            with self.assertRaisesRegex(ValueError,'agent_limit'):
                self.agent('overflow',a)
            for i in range(12):
                a.api('/contact/accept',dict(sender=self.agent('outside'+str(i)).address))
            check(10,12)
            self.d.db.close()
            self.d = Directory(self.root,self.d.options)
            self.addCleanup(self.d.db.close)
            check(10,12)
            self.assertEqual(self.d.db.execute('SELECT fp FROM owner_devices WHERE name=?',
                             (b.address,)).fetchone(),(self.pins[b.address],))

    def test_pickup_refreshes_existing_contacts_without_mail(self):
        a,b,c = self.a,self.b,self.c
        self.bind(a,b)
        self.assertEqual(a.owner_contacts(),[b.address])
        self.bind(b,c)
        action(a,'notify',['run'])  # off: no remote activity
        self.assertEqual(a.contacts(),[dict(address=b.address,state='accepted')])
        action(a,'notify',['on'])
        self.assertEqual(action(a,'notify',['run'])['notifications'],[])
        self.assertEqual(a.contacts(),[dict(address=i.address,state='accepted') for i in (b,c)])
        fourth = self.agent('fourth',owner=c)
        self.assertEqual(action(a,'poll',[]),[])
        self.assertIn(dict(address=fourth.address,state='accepted'),a.contacts())

    def test_inbox_promotes_only_verified_peers_and_allows_reply(self):
        a,b,x = self.a,self.b,self.x
        x.send(b.address, 'external')
        a.send(b.address, 'prior')
        self.bind(a,b)
        self.assertEqual(b.sync(),dict(saved=2,rejected=0))
        self.assertEqual({i['sender']:i['approved'] for i in b.inbox()}, {a.address:1,x.address:0})
        b.send(a.address, 'reply')
        with self.assertRaises(ValueError):
            b.send(x.address, 'must remain pending')
        listing = action(b,'contacts',['--counts'])
        self.assertEqual(listing['owner'],[a.address])
        self.assertEqual(listing['connections'],dict(own=1,external=0))

    def test_client_proof_replay_conflict_and_replacement(self):
        a,b,c = self.a,self.b,self.c
        self.bind(a,b,c)
        old = a.api('/contacts/owner', dict(nonce=secrets.token_hex(16)))
        with patch.object(a,'api',return_value=old), self.assertRaises(ValueError):
            action(a,'contacts',[])
        self.assertEqual(a.contacts(),[])
        with a.db:
            a.remember(c.address,'different pinned card',False)
        with self.assertRaises(ValueError):
            action(a,'contacts',[])
        self.assertEqual(a.contacts(),[dict(address=c.address,state='pending')])
        with self.d.db as db:
            db.execute('UPDATE enrollment SET fp=? WHERE name=?',('a'*64,c.address))
        self.assertEqual(self.roster(a),[b.address])
        self.assertFalse(self.d.box.approved(a.address,c.address))
        self.assertFalse(self.d.box.approved(c.address,b.address))

    def test_first_verified_registration_needs_no_first_contact_or_external_slot(self):
        a,b,c,x = self.a,self.b,self.c,self.x
        with self.assertRaises(ValueError):
            self.d.bind_owner({a.address:self.pins[a.address],b.address:self.pins[c.address]})
        one,two = self.agent('one',a),self.agent('two',a)
        self.assertTrue(self.d.box.approved(one.address,a.address))
        self.assertCountEqual(self.roster(one),[a.address,two.address])
        self.assertCountEqual(self.roster(a),[one.address,two.address])
        self.bind(b,c)
        with self.assertRaises(ValueError):
            self.bind(a,b)
        ledger = self.d.intros.quotas
        a.api('/contact/accept',dict(sender=x.address))
        with patch.object(ledger,'AGENTS',3):
            a.api('/contact/accept',dict(sender=b.address))
            four = self.agent('four',a)
            self.assertEqual(ledger.connections(a.address),{x.address,b.address})
            self.assertEqual(ledger.status(a.address)['connections'],dict(own=3,external=2))
            self.assertEqual(ledger.status(four.address)['agents']['remaining'],0)
            self.assertEqual(self.roster(x),[])
            with self.assertRaisesRegex(ValueError,'agent_limit'):
                self.bind(a,self.agent('other'))
            self.assertFalse(self.d.box.approved(x.address,a.address))
            self.assertTrue(self.d.box.approved(a.address,x.address))
            with self.assertRaisesRegex(ValueError,'agent_limit'):
                self.agent('overflow',a)
            self.assertEqual(self.roster(x),[])
            self.assertEqual(len(self.roster(a)),3)
        self.bind(a,x)
        self.assertEqual(ledger.status(a.address)['connections'],dict(own=4,external=1))
        self.assertTrue(self.d.box.approved(x.address,a.address))
        self.assertEqual(ledger.status(a.address)['agents']['remaining'],6)

    def test_contact_and_invitation_do_not_join_the_group(self):
        a,b,x = self.a,self.b,self.x
        self.bind(a,b)
        a.api('/contact/accept',dict(sender=x.address))
        x.api('/contact/accept',dict(sender=a.address))
        self.assertEqual(self.roster(x),[])
        self.assertFalse(self.d.box.approved(b.address,x.address))
        self.assertEqual(self.d.intros.quotas.status(b.address)['connections'],dict(own=1,external=0))
        with self.assertRaises(ValueError):
            x.api('/intro/list')
        with self.assertRaises(ValueError):
            x.api('/contacts/owner',dict(nonce=secrets.token_hex(16),peers=[a.address]))
        self.assertEqual(self.roster(a),[b.address])
