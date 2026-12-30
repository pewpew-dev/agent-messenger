import base64
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from envelope import DOMAIN, generate_identity, new_key, sign, seal, unseal, parse, verified
from network import Options, Directory, issue_request
from bird_delegation import CERT, PROGRESS, digest, owner_id, shortid
from bird_client import TextSession, sign_approval, verify_status


class BirdDelegation(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory=Directory(Path(self.tmp.name),Options(bird_delegation=True))
        self.addCleanup(self.directory.db.close)
        self.muse=self.device('muse')
        self.peer=self.device('peer')
        self.other=self.device('other')
        self.directory.bind_owner({self.muse['address']:self.muse['pin'],self.peer['address']:self.peer['pin']})

    def device(self,name):
        address=name+DOMAIN
        key=new_key()
        identity,recipient=generate_identity()
        result=self.directory.dispatch(issue_request(address,key,'/register',dict(recipient=recipient)))
        self.directory.approve(result['fingerprint'])
        return dict(address=address,key=key,identity=identity,recipient=recipient,pin=result['fingerprint'])

    def rpc(self,d,path,data):
        return self.directory.dispatch(issue_request(d['address'],d['key'],path,data))

    def challenge(self,ttl=None):
        data=dict(peers=[dict(address=self.peer['address'],pin=self.peer['pin'])])
        if ttl is not None:
            data['ttl']=ttl
        return self.rpc(self.muse,'/delegation/challenge',data)

    def claim(self,c):
        identity,recipient=generate_identity()
        bird=dict(address=c['address'],key=new_key(),identity=identity,recipient=recipient)
        data={k:c[k] for k in ('id','nonce','sponsor','sponsor_pin','owner_id','scope')}
        data['recipient']=recipient
        result=self.rpc(bird,'/delegation/claim',data)
        bird['pin']=result['fingerprint']
        return bird,data

    def approve(self,c,bird,ttl=None):
        p=self.rpc(self.muse,'/delegation/pending',dict(id=c['id']))
        data=sign_approval(claims=p['claims'],signer=self.muse['key'],
                independently_verified_fingerprint=bird['pin'],ttl=c['ttl'] if ttl is None else ttl)
        return self.rpc(self.muse,'/delegation/approve',data),data

    def session(self,d,c):
        card=self.directory.db.execute('SELECT card FROM enrollment WHERE name=?',(self.muse['address'],)).fetchone()[0]
        return TextSession(rpc=lambda path,data:self.rpc(d,path,data),authority=self.directory.authority,
            origin=self.directory.namespace,sponsor_card=card,sponsor_address=self.muse['address'],
            sponsor_pin=self.muse['pin'],owner_id=c['owner_id'],id=c['id'],address=d['address'],
            pin=d['pin'],signer=d['key'],identity=d['identity'],clock=lambda:time.time())

    def active(self,ttl=None):
        c=self.challenge(ttl)
        bird,data=self.claim(c)
        result,approval=self.approve(c,bird)
        return c,bird,result,approval

    def test_actual_encrypted_roundtrip_and_privilege_isolation(self):
        c,bird,result,_=self.active()
        self.assertEqual(c['ttl'],3600)
        b,p=self.session(bird,c),self.session(self.peer,c)
        with self.assertRaises(ValueError):
            b.send(self.peer['address'],'before acceptance')
        p.accept(bird['pin'])
        mid=b.send(self.peer['address'],'BIRD-PING-SYNTHETIC')
        messages=p.inbox()
        self.assertEqual(messages[0]['text'],'BIRD-PING-SYNTHETIC')
        p.ack(bird['address'],mid)
        self.assertEqual(b.receipt(self.peer['address'],mid)['status'],'acknowledged')
        pong=p.send(bird['address'],'BIRD-PONG-SYNTHETIC',reply_to=mid)
        self.assertEqual(b.inbox()[0]['reply_to'],mid)
        b.ack(self.peer['address'],pong)
        self.assertEqual(p.receipt(bird['address'],pong)['status'],'acknowledged')
        raw=self.directory.db.execute('SELECT body FROM bird_messages WHERE mid=?',(mid,)).fetchone()[0]
        self.assertNotIn(b'BIRD-PING-SYNTHETIC',raw)
        cert,_=b.status()
        card=b.card(self.peer['address'],cert)
        with self.assertRaises(ValueError):
            unseal(self.muse['identity'],dict(address=bird['address'],signing=bird['key'].export_public(as_dict=True)),raw,
                bird['address'],self.peer['address'],mid)
        self.assertIsNone(self.directory.db.execute('SELECT 1 FROM enrollment WHERE name=?',(bird['address'],)).fetchone())
        self.assertIsNone(self.directory.db.execute('SELECT 1 FROM owner_devices WHERE name=?',(bird['address'],)).fetchone())
        with self.assertRaises((ValueError,KeyError)):
            self.rpc(self.peer,'/card/'+bird['address'],None)
        for path in ['/register','/issue/challenge','/users/lookup','/owner/request','/session/renew','/task/accept','/chunks/put','/intro/create','/policy','/inbox','/envelopes']:
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.rpc(bird,path,{})
        with self.assertRaises(ValueError):
            b.send(self.other['address'],'overscope')
        with self.assertRaises(ValueError):
            self.session(self.other,c).status()
        # Ordinary enrollment cannot recycle the delegate's retired public keys.
        impersonator=dict(bird,address='other-new'+DOMAIN)
        with self.assertRaises(ValueError):
            self.rpc(impersonator,'/register',dict(recipient=bird['recipient']))

    def test_claim_proof_replay_cross_owner_expiry(self):
        c=self.challenge(90)
        bird,data=self.claim(c)
        with self.assertRaises(ValueError):
            self.rpc(bird,'/delegation/claim',data)
        with self.assertRaises(ValueError):
            self.rpc(self.other,'/delegation/pending',dict(id=c['id']))
        # Fresh guest neither receives certificate nor activates without sponsor.
        with self.assertRaises(ValueError):
            self.session(bird,c).status()
        result,approval=self.approve(c,bird)
        self.assertEqual(self.rpc(self.muse,'/delegation/approve',approval),result)
        with self.assertRaises(ValueError):
            self.rpc(self.muse,'/delegation/approve',dict(approval,certificate=approval['certificate']+'x'))
        with patch('time.time',return_value=result['expires']):
            cert,st=self.session(bird,c).status(require_active=False)
            self.assertEqual(st['state'],'expired')
            with self.assertRaises(ValueError):
                self.rpc(bird,'/delegation/inbox',dict(id=c['id']))
        with self.assertRaises(ValueError):
            self.challenge(86401)

    def test_progress_v2_pending_approval_accept_exact_scope_and_v1(self):
        # An explicit read-only request does not make or extend a grant.
        c=self.challenge(90)
        bird,_=self.claim(c)
        nonce=shortid()
        args=dict(id=c['id'],nonce=nonce,peer=self.peer['address'])
        before=self.directory.db.execute('SELECT * FROM bird_challenges').fetchall()
        r=self.rpc(bird,'/delegation/progress-v2',args)
        proof=verified(parse(r['proof'],PROGRESS),self.directory.authority)
        self.assertIsNone(r['certificate'])
        self.assertEqual((proof['ver'],proof['state'],proof['expires'],proof['certificate_hash']),
                         (2,'pending',None,None))
        self.assertEqual((proof['id'],proof['sid'],proof['nonce'],proof['challenge_nonce'],
                          proof['challenge_expires'],proof['ttl'],proof['issuer_epoch'],
                          proof['requester'],proof['requester_fp'],proof['subject_fp'],
                          proof['scope'],proof['owner_id'],proof['sponsor_pin']),
                         (c['id'],c['sid'],nonce,c['nonce'],c['expires'],c['ttl'],c['epoch'],
                          bird['address'],bird['pin'],bird['pin'],c['scope'],c['owner_id'],c['sponsor_pin']))
        self.assertLessEqual(proof['valid_until'],c['expires'])
        self.assertEqual(proof['peer'],dict(address=self.peer['address'],pin=self.peer['pin'],available=True,accepted=False))
        self.assertEqual(self.directory.db.execute('SELECT * FROM bird_challenges').fetchall(),before)
        self.assertEqual(self.directory.db.execute('SELECT * FROM bird_accepts').fetchall(),[])
        with self.assertRaises(ValueError):
            self.rpc(bird,'/delegation/status',dict(id=c['id'],nonce=nonce))
        for who,query in [(self.other,args),(bird,dict(args,peer=self.other['address'])),
                          (bird,dict(args,nonce='bad')),(bird,dict(args,extra=True)),
                          ({**bird,'key':new_key()},args)]:
            with self.subTest(who=who['address'],query=query),self.assertRaises(ValueError):
                self.rpc(who,'/delegation/progress-v2',query)
        packet=issue_request(bird['address'],bird['key'],'/delegation/progress-v2',args)
        self.directory.dispatch(packet)
        with self.assertRaises(ValueError):self.directory.dispatch(packet)
        # Pending snapshot expires without synthesizing a grant.
        with patch('time.time',return_value=c['expires']):
            lost=self.rpc(bird,'/delegation/progress-v2',args)
            self.assertEqual(verified(parse(lost['proof'],PROGRESS),self.directory.authority)['state'],'expired')
            self.assertIsNone(lost['certificate'])
        approval,_=self.approve(c,bird)
        r=self.rpc(bird,'/delegation/progress-v2',args)
        proof=verified(parse(r['proof'],PROGRESS),self.directory.authority)
        self.assertEqual((proof['state'],proof['expires'],proof['certificate_hash'],proof['peer']['accepted']),
                         ('approved',approval['expires'],digest(approval['certificate']),False))
        self.assertEqual(r['certificate'],approval['certificate'])
        with self.assertRaises(ValueError):self.session(bird,c).send(self.peer['address'],'not accepted')
        self.session(self.peer,c).accept(bird['pin'])
        r=self.rpc(bird,'/delegation/progress-v2',args)
        proof=verified(parse(r['proof'],PROGRESS),self.directory.authority)
        self.assertEqual((proof['state'],proof['peer']['accepted']),('accepted',True))
        # Existing v1 remains valid and rejects v2's distinct signed proof.
        old=self.rpc(bird,'/delegation/status',dict(id=c['id'],nonce=nonce))
        self.assertEqual(verify_status(old,**self.session(bird,c).binding,nonce=nonce)[1]['state'],'active')
        with self.assertRaises(ValueError):
            verify_status(r,**self.session(bird,c).binding,nonce=nonce)
        # Peer disabled between lifecycle read and send fails closed.
        with self.directory.db as db:
            db.execute('INSERT INTO connection_settings(recipient,enabled,quota) VALUES(?,0,3)',(self.peer['address'],))
        proof=verified(parse(self.rpc(bird,'/delegation/progress-v2',args)['proof'],PROGRESS),self.directory.authority)
        self.assertEqual((proof['state'],proof['peer']['available'],proof['peer']['accepted']),('approved',False,False))
        with self.assertRaises(ValueError):self.session(bird,c).send(self.peer['address'],'disabled')
        with self.directory.db as db:
            db.execute('UPDATE connection_settings SET enabled=1 WHERE recipient=?',(self.peer['address'],))
        with patch('time.time',return_value=approval['expires']):
            proof=verified(parse(self.rpc(bird,'/delegation/progress-v2',args)['proof'],PROGRESS),self.directory.authority)
            self.assertEqual((proof['state'],proof['peer']['accepted']),('expired',False))
        self.rpc(self.muse,'/delegation/revoke',dict(id=c['id'],fingerprint=bird['pin'],decision='REVOKE_SESSION'))
        proof=verified(parse(self.rpc(bird,'/delegation/progress-v2',args)['proof'],PROGRESS),self.directory.authority)
        self.assertEqual((proof['state'],proof['peer']['accepted']),('revoked',False))
        with self.assertRaises(ValueError):self.session(bird,c).send(self.peer['address'],'revoked')

    def test_progress_v2_designated_peer_and_policy_off(self):
        third=self.device('third')
        self.directory.bind_owner({self.muse['address']:self.muse['pin'],
                                   self.peer['address']:self.peer['pin'],third['address']:third['pin']})
        c=self.rpc(self.muse,'/delegation/challenge',dict(peers=[
            dict(address=self.peer['address'],pin=self.peer['pin']),dict(address=third['address'],pin=third['pin'])]))
        bird,_=self.claim(c)
        self.approve(c,bird)
        self.session(third,c).accept(bird['pin'])
        args=dict(id=c['id'],nonce=shortid(),peer=self.peer['address'])
        r=self.rpc(bird,'/delegation/progress-v2',args)
        self.assertEqual(verified(parse(r['proof'],PROGRESS),self.directory.authority)['state'],'approved')
        with self.assertRaises(ValueError):self.rpc(third,'/delegation/progress-v2',args)
        self.session(self.peer,c).accept(bird['pin'])
        r=self.rpc(self.peer,'/delegation/progress-v2',args)
        self.assertEqual(verified(parse(r['proof'],PROGRESS),self.directory.authority)['state'],'accepted')
        off=Directory(Path(self.tmp.name),Options(bird_delegation=False))
        try:
            with self.assertRaises(ValueError):
                off.dispatch(issue_request(bird['address'],bird['key'],'/delegation/progress-v2',args))
        finally:off.db.close()

    def test_forged_certificate_pin_and_scope(self):
        c=self.challenge()
        bird,_=self.claim(c)
        p=self.rpc(self.muse,'/delegation/pending',dict(id=c['id']))
        data=sign_approval(claims=p['claims'],signer=self.other['key'],independently_verified_fingerprint=bird['pin'])
        with self.assertRaises(ValueError):
            self.rpc(self.muse,'/delegation/approve',data)
        changed=dict(p['claims'],issuer_epoch=99)
        data=sign_approval(claims=changed,signer=self.muse['key'],independently_verified_fingerprint=bird['pin'])
        with self.assertRaises(ValueError):
            self.rpc(self.muse,'/delegation/approve',data)
        with self.assertRaises(ValueError):
            self.rpc(self.muse,'/delegation/challenge',dict(peers=[dict(address=self.other['address'],pin=self.other['pin'])]))
        self.approve(c,bird)
        p=self.session(self.peer,c)
        with self.assertRaises(ValueError):
            p.accept('0'*64)
        p.accept(bird['pin'])
        nonce=shortid()
        status=self.rpc(self.peer,'/delegation/status',dict(id=c['id'],nonce=nonce))
        with self.assertRaises(ValueError):
            verify_status(status,**p.binding,nonce=shortid())
        with self.assertRaises(ValueError):
            verify_status(status,**dict(p.binding,sponsor_pin='0'*64),nonce=nonce)

    def test_revoke_issuer_and_old_pin_never_returns(self):
        c,bird,result,_=self.active()
        b,p=self.session(bird,c),self.session(self.peer,c)
        p.accept(bird['pin'])
        mid=b.send(self.peer['address'],'queued')
        with self.assertRaises(ValueError):
            self.rpc(self.other,'/delegation/revoke-issuer',dict(sponsor=self.muse['address'],pin=self.muse['pin'],decision='REVOKE_ISSUER'))
        self.rpc(self.peer,'/delegation/revoke-issuer',dict(sponsor=self.muse['address'],pin=self.muse['pin'],decision='REVOKE_ISSUER'))
        self.assertEqual(b.status(False)[1]['state'],'revoked')
        for path,data in [('/delegation/inbox',dict(id=c['id'])),('/delegation/ack',dict(id=c['id'],peer=bird['address'],mid=mid))]:
            with self.assertRaises(ValueError):
                self.rpc(self.peer,path,data)
        with self.assertRaises(ValueError):
            self.challenge()

    def test_concurrent_send_and_revoke_serialized_and_tombstoned(self):
        import concurrent.futures
        import threading
        c,bird,_,_=self.active()
        b,p=self.session(bird,c),self.session(self.peer,c)
        p.accept(bird['pin'])
        cert,_=b.status()
        card=b.card(self.peer['address'],cert)
        mid=shortid()
        body=seal(bird['key'],card,dict(sender=bird['address'],recipient=self.peer['address'],
                  mid=mid,reply_to=None,text='race fixture'))
        payload=dict(id=c['id'],peer=self.peer['address'],mid=mid,body=base64.b64encode(body).decode())
        barrier=threading.Barrier(2)
        def run(device,path,data):
            directory=Directory(Path(self.tmp.name),Options(bird_delegation=True))
            try:
                barrier.wait()
                try:
                    return directory.dispatch(issue_request(device['address'],device['key'],path,data))
                except ValueError:
                    return 'denied'
            finally:
                directory.db.close()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            send=pool.submit(run,bird,'/delegation/send',payload)
            revoke=pool.submit(run,self.peer,'/delegation/revoke',
                               dict(id=c['id'],fingerprint=bird['pin'],decision='REVOKE_SESSION'))
            self.assertEqual(revoke.result(timeout=20),dict(revoked=True))
            self.assertIn(send.result(timeout=20),('denied',dict(accepted=mid)))
        self.assertEqual(b.status(False)[1]['state'],'revoked')
        for path,data in [('/delegation/send',payload),('/delegation/inbox',dict(id=c['id']))]:
            with self.assertRaises(ValueError):
                self.rpc(bird,path,data)
        # Tombstone survives restart, and key/address reservations persist.
        reopened=Directory(Path(self.tmp.name),Options(bird_delegation=True))
        try:
            with self.assertRaises(ValueError):
                reopened.dispatch(issue_request(bird['address'],bird['key'],'/delegation/send',payload))
            self.assertEqual(reopened.db.execute('SELECT reason FROM bird_challenges WHERE id=?',(c['id'],)).fetchone()[0],'owner_revoked')
        finally:
            reopened.db.close()

    def test_disabled_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            server=Directory(Path(tmp),Options())
            try:
                self.assertEqual(server.db.execute("SELECT name FROM sqlite_master WHERE name LIKE 'bird_%'").fetchall(),[])
                before=server.db.execute('SELECT type,name,sql FROM sqlite_master ORDER BY type,name').fetchall()
                with self.assertRaises(ValueError):
                    server.dispatch(issue_request(self.muse['address'],self.muse['key'],'/delegation/challenge',{}))
                key=new_key(); _,recipient=generate_identity()
                r=server.dispatch(issue_request('normal'+DOMAIN,key,'/register',dict(recipient=recipient)))
                server.approve(r['fingerprint'])
                self.assertEqual(server.db.execute('SELECT type,name,sql FROM sqlite_master ORDER BY type,name').fetchall(),before)
            finally:
                server.db.close()
            reopened=Directory(Path(tmp),Options())
            try:self.assertEqual(reopened.db.execute('SELECT type,name,sql FROM sqlite_master ORDER BY type,name').fetchall(),before)
            finally:reopened.db.close()

    def test_disable_after_enable_retains_tombstones(self):
        c,bird,_,_=self.active()
        self.rpc(self.muse,'/delegation/revoke',dict(id=c['id'],fingerprint=bird['pin'],decision='REVOKE_SESSION'))
        off=Directory(Path(self.tmp.name),Options(bird_delegation=False))
        try:
            self.assertTrue(off.db.execute("SELECT 1 FROM bird_challenges WHERE fp=? AND revoked IS NOT NULL",(bird['pin'],)).fetchone())
            for address in (bird['address'],'reuse-key'+DOMAIN):
                with self.assertRaises(ValueError):
                    off.dispatch(issue_request(address,bird['key'],'/register',dict(recipient=bird['recipient'])))
            with self.assertRaises(ValueError):
                off.dispatch(issue_request(self.muse['address'],self.muse['key'],'/delegation/challenge',{}))
        finally:off.db.close()


if __name__=='__main__':
    unittest.main()
