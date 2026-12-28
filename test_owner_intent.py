"""One-time, named, key-bound owner invitations never approve a device."""
import json
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from network import Directory, Options, issue_request
from online import action
from test_owner_mesh import IndependentDevices


class OwnerIntent(IndependentDevices):
    def setUp(self):
        super().setUp()
        action(self.a,'username',['sample-team'])
        action(self.c,'username',['other-team'])

    def create(self,name='new'):
        return action(self.a,'owner-intent-create',['sample-team',name])

    def claim(self,new,intent,anchor=None):
        anchor=anchor or self.a
        with patch('sys.stdin.read',return_value=intent['token']+'\n'):
            return action(new,'owner-intent-claim',[anchor.address,self.pins[anchor]])

    def pending(self,anchor=None):
        return action(anchor or self.a,'owner-pending',[])['pending']

    def test_claim_is_not_approval_and_exact_name_key_binding(self):
        with self.assertRaises(ValueError): action(self.a,'owner-intent-create',['other-team','new'])
        with self.assertRaises(ValueError): self.create('b')  # address collision is not replacement
        intent=self.create()
        self.assertIn(intent['expires']-int(time.time()),range(597,601))
        self.assertNotIn(intent['token'],json.dumps(action(self.a,'owner-intent-list',[])))
        self.assertEqual(action(self.c,'owner-intent-list',[])['intents'],[])
        with self.assertRaises(ValueError): self.create()
        with self.assertRaises(ValueError): self.claim(self.b,intent)
        self.assertEqual(self.pending(),[])
        new=self.issue('new')
        with self.assertRaises(ValueError): self.claim(new,intent,self.c)
        claim=self.claim(new,intent)
        self.assertEqual(claim['state'],'pending')
        self.assertEqual(new.owner_contacts(),[])
        self.assertTrue(action(new,'username',[])['username'].startswith('auto-'))
        row,=self.pending()
        self.assertEqual(row['fingerprint'],self.pins[new])
        self.assertEqual(row['expires'],intent['expires'])
        self.assertNotIn(intent['token'],json.dumps(row))
        with self.assertRaises(ValueError): self.claim(new,intent)
        # No alternative request may replace the claimed intent pending row.
        with self.assertRaises(ValueError): self.request(new,self.a)
        with self.assertRaises(ValueError): action(self.a,'owner-approve',[new.address,self.pins[self.b],row['id']])
        with self.assertRaises(ValueError): action(self.c,'owner-approve',[new.address,self.pins[new],row['id']])
        action(self.a,'owner-approve',[new.address,self.pins[new],row['id']])
        self.assertEqual(action(new,'username',[])['username'],'sample-team')
        self.assertEqual(action(self.a,'owner-intent-list',[])['intents'][0]['state'],'approved')
        with self.assertRaises(ValueError): self.claim(new,intent)
        self.assertEqual(self.pending(),[])

    def test_cancel_claim_and_expiry_cannot_be_approved(self):
        intent=self.create('cancelled')
        with self.assertRaises(ValueError): action(self.c,'owner-intent-cancel',[intent['id']])
        action(self.a,'owner-intent-cancel',[intent['id']]); new=self.issue('cancelled')
        with self.assertRaises(ValueError): self.claim(new,intent)
        intent=self.create('later'); later=self.issue('later'); self.claim(later,intent)
        row,=self.pending(); action(self.a,'owner-intent-cancel',[intent['id']])
        self.assertEqual(self.pending(),[])
        with self.assertRaises(ValueError): action(self.a,'owner-approve',[later.address,self.pins[later],row['id']])
        self.assertEqual(later.owner_contacts(),[])
        expire=self.create('expired'); expired=self.issue('expired')
        with patch('time.time',return_value=expire['expires']+1):
            with self.assertRaises(ValueError): self.claim(expired,expire)
        reject=self.create('rejected'); rejected=self.issue('rejected');self.claim(rejected,reject)
        row,=self.pending(); action(self.a,'owner-reject',[rejected.address,self.pins[rejected],row['id']])
        self.assertEqual(next(i for i in action(self.a,'owner-intent-list',[])['intents'] if i['id']==reject['id'])['state'],'rejected')
        with self.assertRaises(ValueError): self.claim(rejected,reject)
        self.assertEqual(rejected.owner_contacts(),[])

    def test_key_or_group_change_invalidates_intent(self):
        intent=self.create('rotated'); new=self.issue('rotated'); self.claim(new,intent); row,=self.pending()
        with self.d.db:
            self.d.db.execute('UPDATE enrollment SET fp=? WHERE name=?',(secrets.token_hex(32),new.address))
        self.assertEqual(self.pending(),[])
        with self.assertRaises(ValueError): action(self.a,'owner-approve',[new.address,self.pins[new],row['id']])
        # Anchor scope changes when another independently verified member joins.
        intent=self.create('scope-change'); target=self.issue('scope-change')
        self.confirm(self.a,self.b,self.request(self.b,self.a))
        with self.assertRaises(ValueError): self.claim(target,intent)
        self.assertEqual(target.owner_contacts(),[])

    def test_concurrent_claim_has_one_winner(self):
        intent=self.create('race'); new=self.issue('race'); gate=Barrier(2,timeout=8)
        packets=[issue_request(new.address,new.signer,'/owner/intent/claim',dict(token=intent['token'],
            anchor=self.a.address,anchor_fingerprint=self.pins[self.a],nonce=secrets.token_hex(16))) for _ in range(2)]
        def worker(packet):
            relay=Directory(self.root,Options(self_service=True))
            try:
                gate.wait()
                try: return relay.dispatch(packet)
                except ValueError: return None
            finally: relay.db.close()
        with ThreadPoolExecutor(2) as pool: results=list(pool.map(worker,packets))
        self.assertEqual(sum(r is not None for r in results),1)
        self.assertEqual(len(self.pending()),1)
        self.assertEqual(new.owner_contacts(),[])
