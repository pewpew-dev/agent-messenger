"""One registration boundary scenario for independent SQLite writers and pilot HTTPS."""
import json
import secrets
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
from urllib.error import HTTPError

from envelope import DOMAIN, generate_identity, new_key, sign
from invitations import QuotaReached, personal_decision
from network import Directory, Options, issue_request


def identities(rpc):
    devices = []
    for label in ('budget', 'partner', 'contact'):
        address, key, recipient = label+DOMAIN, new_key(), generate_identity()[1]
        nonce = rpc(issue_request(address,key,'/issue/challenge',dict(recipient=recipient)))['nonce']
        pin = rpc(issue_request(address,key,'/issue',dict(recipient=recipient,nonce=nonce)))['fingerprint']
        devices.append((address,key,pin))
    return devices


def exercise_budget(devices, rpc, hello, db, *, personal=False, open_writer=None):
    check = unittest.TestCase()
    a,b,external = devices

    def call(device, path, data=None):
        return rpc(issue_request(*device[:2],path,data))

    def remaining(device=a):
        return call(device,'/intro/list')['quota']['invites']['remaining']

    def link(device, left):
        name,key,pin = device
        claims = dict(address=name,fingerprint=pin,key=key.export_public(as_dict=True),
                      kind='invite',aud=Options.origin,id=secrets.token_hex(16),exp=int(time.time())+600)
        proof = sign(key,'muninn-link+jws',claims)
        result = call(device,'/intro/create',dict(proof=proof))
        check.assertEqual(result['quota']['invites'],dict(limit=5,remaining=left))
        return proof,claims['id']

    def apply(device, invitation, label, existing=None):
        proof,ident = invitation
        if existing:
            guest,key,pin = existing
        else:
            guest,key = label+DOMAIN,new_key()
            ticket = hello(dict(address=guest,hello='MUNINN HELLO'))['ticket']
            data = dict(ticket=ticket,recipient=generate_identity()[1],invitation=proof)
            pin = call((guest,key),'/replace',data)['fingerprint']
        packet = issue_request(guest,key,'/intro/claim',dict(owner=device[0],proof=proof,fingerprint=pin))
        check.assertEqual(rpc(packet)['stage'],'pending')
        target = dict(id=ident,address=guest,fingerprint=pin)
        if personal:
            target = personal_decision(target,device[2],ident,'invite',packet['proof'])
        return device,target

    def approve(pair, send=rpc):
        device,target = pair
        try:
            result = send(issue_request(*device[:2],'/intro/approve',target))
        except HTTPError as err:
            with err:
                check.assertEqual(err.code,409)
                result = json.load(err)
        except QuotaReached as err:
            result = err.result
        if 'error' in result:
            check.assertEqual(result['error'],'invite_limit')
            check.assertEqual(result['quota']['invites'],dict(limit=5,remaining=0))
            return False
        check.assertEqual(result,dict(stage='approved'))
        return True

    # Abandon unused links and a pending application, then expire both.
    unused = [link(a,5) for _ in range(7)]
    apply(a,unused[0],'abandoned')
    check.assertEqual(remaining(),5)
    with patch('time.time',return_value=time.time()+601):
        check.assertEqual(remaining(),5)
        check.assertEqual(call(a,'/intro/list')['items'],[])
    ref = call(b,'/owner/request',dict(peer=a[0],peer_fp=a[2],fingerprint=b[2]))['ref']
    call(a,'/owner/confirm',dict(peer=b[0],peer_fp=b[2],fingerprint=a[2],ref=ref))
    call(a,'/contact/accept',dict(sender=external[0]))
    check.assertEqual(call(a,'/intro/list')['quota']['connections'],dict(own=1,external=1))
    check.assertEqual((remaining(),remaining(b)),(5,5))
    pending = [apply(d,link(d,5),'applicant'+str(i)) for i,d in enumerate((a,b,a,b,a,b,a))]
    check.assertEqual((remaining(),remaining(b)),(5,5))
    for left,pair in zip((4,3,2,1),pending):
        check.assertTrue(approve(pair))
        check.assertEqual((remaining(),remaining(b)),(left,left))
    if personal:
        check.assertTrue(approve(pending[0]))
        check.assertEqual(remaining(),1)

    def snapshot():
        return (set(db.execute('SELECT name,fp,card FROM enrollment WHERE card IS NOT NULL')),
                set(db.execute('SELECT recipient,sender FROM contact_state WHERE approved=1')),
                set(db.execute('SELECT guest,owner FROM quota_registrations')))

    before = snapshot()
    barrier = Barrier(2,timeout=10)

    def compete(pair):
        if open_writer:
            writer = open_writer()
            with closing(writer.db):
                barrier.wait()
                return approve(pair,writer.dispatch)
        barrier.wait()
        return approve(pair)

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(compete,pending[4:6]))
    check.assertCountEqual(results,[True,False])
    owner,winner = pending[4+results.index(True)]
    after = snapshot()
    check.assertEqual({(n,fp) for n,fp,_ in after[0]-before[0]},
                      {(winner['address'],winner['fingerprint'])})
    check.assertTrue(before[0] <= after[0])
    receipt = (winner['address'],owner[0])
    check.assertEqual(after[1],before[1] | {receipt[::-1]})
    check.assertEqual(after[2],before[2] | {receipt})
    check.assertEqual(len(after[2]),5)
    check.assertEqual((remaining(),remaining(b)),(0,0))
    if personal:
        check.assertTrue(approve((owner,winner)))
    check.assertFalse(approve(pending[6]))
    check.assertEqual(snapshot(),after)
    # An already registered address is only a contact, even at zero remaining.
    check.assertTrue(approve(apply(b,link(b,0),None,existing=external)))
    check.assertEqual(snapshot()[2],after[2])
    check.assertIn((b[0],external[0]),snapshot()[1])
    with patch('time.time',return_value=time.time()+601):
        check.assertEqual(remaining(),0)
        check.assertEqual(snapshot()[2],after[2])


class InviteBudget(unittest.TestCase):
    def test_last_slot_across_independent_writers(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        def open_writer():
            return Directory(root,Options(self_service=True))
        relay = open_writer()
        with closing(relay.db):
            devices = identities(relay.dispatch)
            exercise_budget(devices,relay.dispatch,relay.handshake.begin,relay.db,
                            personal=True,open_writer=open_writer)
        reopened = open_writer()
        with closing(reopened.db):
            for name,key,_ in devices[:2]:
                quota = reopened.dispatch(issue_request(name,key,'/intro/list',None))['quota']
                self.assertEqual(quota['invites'],dict(limit=5,remaining=0))
