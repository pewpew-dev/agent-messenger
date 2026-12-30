"""Real encrypted Python device state and local synthetic relay only."""
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bird_cli import NAME, BoundSession, command, read_state, local_pin
from device_storage import StorageError
from envelope import DOMAIN, generate_identity, new_key
from network import Directory, Options, issue_request
from online import Online, provision


class BirdPythonCLI(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        relay=self.root/'relay'
        relay.mkdir()
        self.relay=Directory(relay,Options(self_service=True,bird_delegation=True))
        self.addCleanup(self.relay.db.close)
        self.muse=self.device('muse')
        self.peer=self.device('peer')
        self.relay.bind_owner({d.address:local_pin(d) for d in (self.muse,self.peer)})

    def device(self,name):
        root=self.root/name
        root.mkdir(mode=0o700)
        cipher=AESGCM(secrets.token_bytes(32))
        provision(root,name+DOMAIN,cipher=cipher)
        d=Online(root,cipher=cipher)
        self.addCleanup(d.close)
        d.api=lambda path,data=None:self.relay.dispatch(issue_request(d.address,d.signer,path,data))
        self.assertTrue(d.enroll(independent=True)['active'])
        return d

    def session(self):
        c=command(self.muse,['challenge'],json.dumps(dict(peers=[dict(address=self.peer.address,pin=local_pin(self.peer))])))
        key=new_key()
        identity,recipient=generate_identity()
        data={k:c[k] for k in ('id','nonce','sponsor','sponsor_pin','owner_id','scope')}
        data['recipient']=recipient
        result=self.relay.dispatch(issue_request(c['address'],key,'/delegation/claim',data))
        pin=result['fingerprint']
        command(self.muse,['approve',c['id'],pin,'600','APPROVE'])
        return c,key,identity,pin

    def bind(self,c,pin):
        return command(self.peer,['bind',c['id'],local_pin(self.muse),pin,'ACCEPT'],json.dumps(c))

    def test_encrypted_queue_expiry_and_storage_failure(self):
        c,key,identity,pin=self.session()
        with self.assertRaises(ValueError):
            command(self.peer,['queue',c['id']], 'pre-bind denied')
        self.bind(c,pin)
        command(self.muse,['revoke',c['id'],pin,'REVOKE'])
        text='PYTHON-OFFLINE-QUEUE-SYNTHETIC'
        q=command(self.peer,['queue',c['id']],text)
        self.assertEqual(q['expires']-q['created'],3600)
        q2=command(self.peer,['queue',c['id'],'86400'],'second')
        self.assertEqual(q2['expires']-q2['created'],86400)
        state=read_state(self.peer)
        self.assertNotIn(text,json.dumps(state))
        self.assertNotIn(text.encode(),(self.peer.folder/NAME).read_bytes())
        self.assertEqual(len(command(self.peer,['queue-list',c['id']])['messages']),2)
        for bad in ('0','86401','+3600'):
            with self.assertRaises(ValueError):
                command(self.peer,['queue',c['id'],bad],'bad ttl')
        with patch('bird_cli.save_state',side_effect=OSError('synthetic disk failure')):
            with self.assertRaises(StorageError):
                command(self.peer,['queue',c['id']],'must not persist')
        self.assertEqual(len(read_state(self.peer)['queue']),2)
        with patch('bird_cli.now',return_value=q['expires']):
            remaining=command(self.peer,['queue-list',c['id']])['messages']
        self.assertEqual([m['queue_id'] for m in remaining],[q2['queue_id']])
        self.assertEqual(command(self.peer,['queue-drop',c['id'],q2['queue_id'],'DROP']),dict(dropped=q2['queue_id']))
        self.assertEqual(read_state(self.peer)['queue'],[])
        self.assertEqual(self.relay.db.execute('SELECT count(*) FROM bird_messages').fetchone()[0],0)

    def test_fresh_binding_scope_and_retry_failure_preserves_prior_attempt(self):
        c,key,identity,pin=self.session()
        self.bind(c,pin)
        q=command(self.peer,['queue',c['id']],'queued')
        original=BoundSession.retry_packet
        def lose_response(session,packet,expires=None):
            original(session,packet,expires)
            raise OSError('synthetic lost response after relay acceptance')
        with patch.object(BoundSession,'retry_packet',lose_response):
            r0=command(self.peer,['queue-flush',c['id'],pin,'FLUSH'])['messages'][0]
        self.assertEqual(r0['state'],'retry_same_session')
        first=read_state(self.peer)['queue'][0]['attempt']['packet']
        r=command(self.peer,['queue-flush',c['id'],pin,'FLUSH'])['messages'][0]
        self.assertEqual(r['state'],'awaiting_ack')
        self.assertEqual(r['mid'],r0['mid'])
        self.assertEqual(read_state(self.peer)['queue'][0]['attempt']['packet'],first)
        self.assertEqual(self.relay.db.execute('SELECT count(*) FROM bird_messages WHERE mid=?',(r['mid'],)).fetchone()[0],1)
        old=read_state(self.peer)['queue'][0]['attempt']
        command(self.muse,['revoke',c['id'],pin,'REVOKE'])
        c2,k2,i2,p2=self.session()
        self.assertNotEqual(pin,p2)
        with self.assertRaises(ValueError):
            self.bind(c2,'0'*64)
        self.bind(c2,p2)
        self.assertEqual(command(self.peer,['queue-flush',c2['id'],p2,'FLUSH'])['messages'][0]['state'],
                         'previous_session_unconfirmed')
        with patch('bird_cli.BoundSession.prepare',side_effect=ValueError('synthetic interrupted preparation')):
            command(self.peer,['queue-retry',c2['id'],q['queue_id'],p2,'RETRY_UNCONFIRMED'])
        self.assertEqual(read_state(self.peer)['queue'][0]['attempt'],old)
        r2=command(self.peer,['queue-retry',c2['id'],q['queue_id'],p2,'RETRY_UNCONFIRMED'])['messages'][0]
        self.assertEqual(r2['queue_id'],q['queue_id'])
        self.assertNotEqual(r2['mid'],r['mid'])


if __name__=='__main__':
    unittest.main()
