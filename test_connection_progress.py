"""Connection progress is signed and scoped; polling cannot grant or renew."""
import json
import secrets
import time
from unittest.mock import patch
from urllib.error import URLError

from connection_progress import TYPE
from envelope import parse, verified, new_key
from network import issue_request, LEASE
from online import action
from test_owner_mesh import IndependentDevices
from test_session_visibility import Visibility


class Progress(IndependentDevices):
    def test_intent_approval_and_exact_encrypted_roundtrip(self):
        a,b,c=self.a,self.b,self.c
        action(a,'username',['example-team'])
        intent=action(a,'owner-intent-create',['example-team','sample-agent'])
        new=self.issue('sample-agent')
        status=action(a,'connection-progress',[])
        self.assertEqual(status['state'],'verified')
        self.assertEqual(status['pairs'][0]['state'],'open')
        self.assertNotIn(intent['token'],json.dumps(status))
        self.assertEqual(action(c,'connection-progress',[])['pairs'],[])
        with patch('sys.stdin.read',return_value=intent['token']):
            action(new,'owner-intent-claim',[a.address,self.pins[a]])
        self.assertEqual(action(new,'connection-progress',[])['pairs'][0]['state'],'claimed')
        self.assertEqual(action(new,'connection-progress',[])['roster'],[])
        row,=action(a,'owner-pending',[])['pending']
        action(a,'owner-approve',[new.address,self.pins[new],row['id']])
        status=action(new,'connection-progress',[])
        self.assertEqual(status['pairs'][0]['state'],'approved')
        self.assertTrue(status['roster'][0]['connected'])
        self.assertFalse(status['roster'][0]['roundTrip'])
        status=action(a,'connection-probe',[new.address,'send'])
        self.assertFalse(status['roster'][0]['roundTrip'])
        # Explicit retry doesn't produce another PING.
        action(a,'connection-probe',[new.address,'send'])
        self.assertEqual(len(a.outbox()),1)
        new.owner_contacts()
        item,=new.api('/inbox')
        new.store(item)
        new.api('/ack',dict(sender=a.address,mid=item['mid']))
        ping,=new.inbox()
        self.assertEqual(ping['text'],'MUNINN PING')
        self.assertTrue(action(a,'connection-progress',[])['roster'][0]['pingAck'])
        wrong=new.send(a.address,'not a PONG',ping['mid'])['accepted']
        unrelated=new.send(a.address,'unrelated message')['accepted']
        self.assertFalse(action(a,'connection-probe',[new.address,'check'])['roster'][0]['roundTrip'])
        self.assertEqual(new.status(wrong)['status'],'waiting')
        self.assertEqual(new.status(unrelated)['status'],'waiting')
        self.assertEqual(a.inbox(),[])
        new.send(a.address,'MUNINN PONG',ping['mid'])
        status=action(a,'connection-probe',[new.address,'check'])
        self.assertTrue(status['roster'][0]['roundTrip'])
        self.assertTrue(status['roster'][0]['pongVerified'])
        self.assertEqual(new.status(wrong)['status'],'waiting')
        self.assertEqual(new.status(unrelated)['status'],'waiting')
        self.assertEqual([m['text'] for m in a.inbox()],['MUNINN PONG'])
        # Historical proof cannot certify a re-keyed identity.
        self.d.box.settings(new.address)
        self.d.db.execute('UPDATE contact_state SET approved=0 WHERE recipient=? AND sender=?',(new.address,a.address))
        self.d.db.commit()
        self.assertFalse(action(a,'connection-progress',[])['roster'][0]['roundTrip'])

    def test_rejected_expired_and_cancelled_are_not_pending(self):
        a=self.a
        action(a,'username',['example-team'])
        for name,state in (('reject-me','rejected'),('cancel-me','cancelled'),('expire-me','expired')):
            intent=action(a,'owner-intent-create',['example-team',name]);new=self.issue(name)
            with patch('sys.stdin.read',return_value=intent['token']):
                action(new,'owner-intent-claim',[a.address,self.pins[a]])
            if state=='rejected':
                row,=action(a,'owner-pending',[])['pending']
                action(a,'owner-reject',[new.address,self.pins[new],row['id']])
            elif state=='cancelled':
                action(a,'owner-intent-cancel',[intent['id']])
            with patch('time.time',return_value=intent['expires']+1 if state=='expired' else int(time.time())):
                self.assertEqual(action(new,'connection-progress',[])['pairs'][0]['state'],state)
                self.assertEqual(action(new,'connection-progress',[])['roster'],[])

    def test_signed_nonce_identity_and_no_unauthenticated_query(self):
        a,c=self.a,self.c
        data=dict(nonce=secrets.token_hex(16),checks=[])
        proof=a.api('/connection/progress',data)
        claims=verified(parse(proof['proof'],TYPE),a.issuer)
        self.assertEqual(claims['nonce'],data['nonce'])
        self.assertEqual(claims['fingerprint'],self.pins[a])
        with patch.object(a,'_rpc',return_value=proof):
            self.assertEqual(action(a,'connection-progress',[])['state'],'verification_failed')
        with patch.object(c,'_rpc',return_value=proof):
            self.assertEqual(action(c,'connection-progress',[])['state'],'verification_failed')
        with patch.object(a,'_rpc',side_effect=URLError('offline')):
            result=action(a,'connection-progress',[])
            self.assertEqual(result['host'],'relay_unreachable')
            self.assertEqual(result['state'],'unknown')
        with self.assertRaises(ValueError):
            self.d.dispatch(issue_request(a.address,new_key(),'/connection/progress',data))


class LeaseProgress(Visibility):
    def test_read_only_poll_does_not_rotate_due_session(self):
        _,old=self.guest.session_key()
        after=old['expires']-LEASE//2
        with patch('time.time',return_value=after):
            lease=action(self.guest,'connection-progress',[])['lease']
            self.assertEqual(lease['expires'],old['expires'])
            self.assertEqual(lease['last_renewal'],self.now)
            self.assertEqual(lease['kind'],'session')
            # Deliberately fail the separate renewal; failure is retained locally.
            original=self.guest._rpc
            def fault(signer,path,payload=None):
                if path=='/session/renew': raise URLError('offline')
                return original(signer,path,payload)
            with patch.object(self.guest,'_rpc',side_effect=fault):
                with self.assertRaises(URLError): action(self.guest,'session-status',[])
            failed=action(self.guest,'connection-progress',[])['lease']
            self.assertEqual(failed['renewal_failed'],after)
            def recovery(signer,path,payload=None):
                try: return original(signer,path,payload)
                except ValueError:
                    if path=='/session/lease':
                        from urllib.error import HTTPError
                        raise HTTPError('https://example.invalid',403,'unauthorized',None,None)
                    raise
            with patch.object(self.guest,'_rpc',side_effect=recovery):
                _,new=self.guest.session_key(check=True)
            self.assertGreater(new['expires'],old['expires'])
            recovered=action(self.guest,'connection-progress',[])['lease']
            self.assertEqual(recovered['last_renewal'],after)
            self.assertIsNone(recovered['renewal_failed'])
        with patch('time.time',return_value=new['expires']):
            self.assertEqual(action(self.guest,'connection-progress',[])['state'],'expired')
