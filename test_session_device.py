"""Disposable devices only. The stable owner is not an agent session."""
import dataclasses
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from envelope import DOMAIN, check_card, new_key
from network import Directory, Options, issue_request
from online import Online, provision


class SessionTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        service = self.service = Directory(self.home, Options())
        self.addCleanup(service.db.close)
        self.address = 'guest' + DOMAIN
        self.other = 'other' + DOMAIN

        class Local(Online):
            def api(self, path, payload=None, headers=None):
                return service.dispatch(issue_request(self.address, self.signer, path, payload))

        def device(address):
            folder = self.home/address
            folder.mkdir(mode=0o700)
            with patch.dict(os.environ, {'MUNINN_DEVICE_KEY':os.urandom(32).hex()}):
                provision(folder,address)
                d = Local(folder)
                try:
                    fp = d.enroll()['fingerprint']
                    service.approve(fp)
                finally:
                    d.close()
                d = Local(folder)
            self.addCleanup(d.close)
            return d, fp
        self.owner, self.pin = device(self.address)
        self.peer, self.peer_pin = device(self.other)
        self.assertTrue(hasattr(Options(), 'session_owners'))
        import session_device
        self.module = session_device

    def fresh(self):
        d = self.enterContext(self.module.session(self.address,self.owner.issuer.export_public(as_dict=True)))
        d.api = lambda path, payload=None, headers=None: self.service.dispatch(issue_request(d.address,d.signer,path,payload))
        from transport import SelfHostedRelay
        d.transports = {'local':SelfHostedRelay(d.api)}
        return d

    def enable(self):
        self.service.options = dataclasses.replace(Options(),session_owners=(self.pin,),device_handoff=True)

    def start(self, d):
        old = self.module.status(self.owner)['fingerprint']
        offer = self.module.offer(d, old)
        pin = self.module.pin(d)
        self.assertEqual(self.module.approve(self.owner,offer,confirmed_pin=pin)['fingerprint'],pin)
        self.assertEqual(self.module.verify(d),pin)
        return offer

    def test_repeated_session_without_previous_session_and_encrypted_exchange(self):
        self.enable()
        a = self.fresh()
        self.start(a)
        with self.assertRaises(ValueError):self.owner.api('/inbox')
        with self.assertRaises(ValueError):self.module.status(a)
        with self.assertRaises(ValueError):self.module.approve(a,self.module.offer(self.fresh(),self.module.pin(a)),confirmed_pin='0'*64)
        mid = a.send(self.other,'session hello')['accepted']
        self.assertEqual(self.peer.sync()['saved'],1)
        self.peer.accept(self.address)
        a.accept(self.other)
        self.peer.send(self.address,'private reply',mid)
        b = self.fresh()
        with self.assertRaises(ValueError):self.start(b)  # undelivered ciphertext
        self.assertEqual(a.sync()['saved'],1)
        self.assertEqual(a.inbox()[-1]['text'],'private reply')
        prior = self.module.pin(a)
        old_request = issue_request(a.address,a.signer,'/inbox',None)
        self.start(b)
        self.assertNotEqual(prior,self.module.pin(b))
        self.assertEqual(b.address,a.address)
        self.assertEqual(b.inbox(),[])
        self.assertEqual(b.contacts(),[])
        with self.assertRaises(ValueError):self.service.dispatch(old_request)
        with self.assertRaises(ValueError):self.peer.address_card(self.address)
        with self.assertRaises(ValueError):self.start(a)
        with self.assertRaises(ValueError):self.start(self.owner)
        self.assertEqual(self.module.verify(b),self.module.pin(b))

    def test_owner_only_fresh_proof_and_expiry(self):
        d = self.fresh()
        offer = self.module.offer(d,self.pin)
        pin = self.module.pin(d)
        with self.assertRaises(ValueError):self.module.approve(self.owner,offer,confirmed_pin=pin)
        self.enable()
        with self.assertRaises(ValueError):self.module.approve(self.owner,offer,confirmed_pin=self.pin)
        with self.assertRaises(ValueError):self.module.approve(self.peer,offer,confirmed_pin=pin)
        with self.assertRaises(ValueError):self.module.approve(self.owner,dict(offer,signing=new_key().export_public(as_dict=True)),confirmed_pin=pin)
        with patch('time.time',return_value=time.time()+100):
            with self.assertRaises(ValueError):self.module.approve(self.owner,offer,confirmed_pin=pin)
        result = self.module.approve(self.owner,offer,confirmed_pin=pin)
        with self.assertRaises(ValueError):self.owner.api('/session/start',{'offer':offer})
        with patch('time.time',return_value=result['expires']):
            with self.assertRaises(ValueError):d.api('/inbox')
            with self.assertRaises((ValueError,KeyError)):self.peer.api('/card/'+d.address)
            self.assertFalse(self.module.status(self.owner)['active'])
            self.start(self.fresh())

    def test_session_cannot_handoff_or_reactivate_after_feature_disabled(self):
        self.enable()
        d = self.fresh()
        self.start(d)
        import device_transition
        another = self.fresh()
        proposal = device_transition.propose(another,self.module.pin(d))
        with self.assertRaises(ValueError):device_transition.handoff(d,proposal,confirmed_pin=self.module.pin(another))
        self.service.options = Options()
        with self.assertRaises(ValueError):d.api('/inbox')
        with self.assertRaises(ValueError):self.module.status(self.owner)
        self.assertTrue(check_card(self.peer.api('/card/'+self.other)['card'], self.peer.issuer,self.other))

    def test_explicit_peer_check_and_early_close(self):
        self.enable()
        self.owner.send(self.other,'first')
        self.peer.sync()
        self.peer.accept(self.address)
        d = self.fresh()
        proposal = self.module.offer(d,self.pin)
        pin = self.module.pin(d)
        result = self.module.approve(self.owner,proposal,confirmed_pin=pin)
        with self.assertRaises(ValueError):self.peer.address_card(self.address)
        self.assertIn('approval',result)
        def recheck(confirmed):
            self.module.repin(self.peer,self.address,proposal,result['approval'],owner_pin=self.pin,confirmed_pin=confirmed)
        with self.assertRaises(ValueError):recheck(self.pin)
        recheck(pin)
        self.peer.send(self.address,'session')
        with self.assertRaises(ValueError):self.module.end(d)
        self.assertEqual(d.sync()['saved'],1)
        self.module.end(d)
        with self.assertRaises(ValueError):d.api('/inbox')
        self.assertFalse(self.module.status(self.owner)['active'])
        next_device = self.fresh()
        proposal = self.module.offer(next_device,pin)
        pin = self.module.pin(next_device)
        result = self.module.approve(self.owner,proposal,confirmed_pin=pin)
        recheck(pin)
        self.peer.send(self.address,'next')
        self.assertEqual(next_device.sync()['saved'],1)
