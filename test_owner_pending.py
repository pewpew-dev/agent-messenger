"""Authenticated owner-request discovery, opaque IDs and one-time decisions."""
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from test_owner_mesh import IndependentDevices
from network import Directory, Options, issue_request
from online import action


class OwnerPending(IndependentDevices):
    def pending(self, d):
        return action(d,'owner-pending',[])['pending']

    def decision(self, anchor, peer, row, operation='owner-approve'):
        return action(anchor,operation,[peer.address,self.pins[peer],row['id']])

    def test_only_anchor_can_see_and_accept(self):
        a,b,c=self.a,self.b,self.c
        ref=self.request(b,a)
        self.assertEqual(self.pending(b),[])
        self.assertEqual(self.pending(c),[])
        row,=self.pending(a)
        self.assertEqual(row['address'],b.address)
        self.assertEqual(row['fingerprint'],self.pins[b])
        self.assertNotIn(ref,str(row))
        forged=issue_request(a.address,c.signer,'/owner/pending',dict(nonce=secrets.token_hex(16)))
        forged['key']=a.signer.export_public(as_dict=True)
        with self.assertRaises(ValueError): self.d.dispatch(forged)
        with self.assertRaises(ValueError): self.decision(c,b,row)
        with self.assertRaises(ValueError): action(a,'owner-approve',[b.address,self.pins[c],row['id']])
        self.assertEqual(self.decision(a,b,row)['owner'],[b.address])
        self.assertEqual(self.pending(a),[])
        with self.assertRaises(ValueError): self.decision(a,b,row)

    def test_pending_proof_cannot_be_replayed_or_substituted(self):
        a,b,c=self.a,self.b,self.c
        self.request(b,a)
        old=a.api('/owner/pending',dict(nonce=secrets.token_hex(16)))
        with patch.object(a,'api',return_value=old),self.assertRaises(ValueError): self.pending(a)
        with patch.object(c,'api',return_value=old),self.assertRaises(ValueError): self.pending(c)

    def test_reject_expire_reissue_and_stale_cohort(self):
        a,b,c=self.a,self.b,self.c
        self.request(b,a); old,=self.pending(a)
        self.request(b,a); row,=self.pending(a)
        self.assertNotEqual(old['id'],row['id'])
        with self.assertRaises(ValueError): self.decision(a,b,old)
        self.assertEqual(self.decision(a,b,row,'owner-reject'),dict(rejected=b.address))
        with self.assertRaises(ValueError): self.decision(a,b,row)
        self.request(b,a); row,=self.pending(a)
        with patch('time.time',return_value=time.time()+601):
            self.assertEqual(self.pending(a),[])
            with self.assertRaises(ValueError): self.decision(a,b,row)
        self.confirm(a,c,self.request(c,a))
        self.assertEqual(self.pending(a),[])
        self.assertEqual(self.pending(c),[])
        with self.assertRaises(ValueError): self.decision(a,b,row)

    def test_concurrent_approve_and_reject_exactly_one(self):
        a,b=self.a,self.b
        self.request(b,a); row,=self.pending(a)
        barrier=Barrier(2)
        packets=[issue_request(a.address,a.signer,'/owner/decision',dict(id=row['id'],peer=b.address,
            peer_fp=self.pins[b],fingerprint=self.pins[a],decision=decision)) for decision in ('approve','reject')]
        def worker(packet):
            relay=Directory(self.root,Options(self_service=True))
            try:
                barrier.wait(timeout=5)
                try: return relay.dispatch(packet)
                except ValueError: return None
            finally: relay.db.close()
        with ThreadPoolExecutor(2) as pool:
            results=list(pool.map(worker,packets))
        self.assertEqual(sum(result is not None for result in results),1)
        self.assertEqual(self.pending(a),[])
        self.assertEqual(b.address in a.owner_contacts(), results[0] is not None)
