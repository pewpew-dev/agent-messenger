"""Synthetic devices only: exact pin, permission, replay, notices and reissue."""
import secrets
import time
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from envelope import new_key, sign
from network import issue_request
from online import Online, action, provision
from test_owner_mesh import IndependentDevices


class DeviceUnregister(IndependentDevices):
    def preview(self, actor, target):
        return action(actor,'unregister-preview',[target.address,self.pins[target]])
    def remove(self, actor, target):
        p=self.preview(actor,target)
        return action(actor,'unregister',[target.address,self.pins[target],p['intent'],'UNREGISTER'])
    def reissue(self, old):
        home=self.root/'fresh'
        home.mkdir()
        cipher=AESGCM(AESGCM.generate_key(bit_length=256))
        provision(home,old.address,cipher=cipher)
        d=Online(home,cipher=cipher)
        self.addCleanup(d.close)
        self.pins[d]=d.enroll(independent=True)['fingerprint']
        return d

    def test_self_remove_last_username_fresh_reissue(self):
        a,b=self.a,self.b
        action(a,'username',['synthetic-owner'])
        old=a.signer.export_public(as_dict=True)
        old_recipient=(a.folder/'recipient').read_text()
        result=self.remove(a,a)
        self.assertTrue(result['unregistered'])
        self.assertFalse(self.d.db.execute('SELECT 1 FROM enrollment WHERE name=?',(a.address,)).fetchone())
        with self.assertRaises(ValueError):action(a,'username',[])
        with self.assertRaises(ValueError):action(b,'lookup',['synthetic-owner'])
        with self.assertRaises(ValueError):
            a.api('/issue/challenge',dict(recipient=old_recipient))
        with self.assertRaises(ValueError):
            self.d.dispatch(issue_request(a.address,new_key(),'/issue/challenge',dict(recipient=old_recipient)))
        d=self.reissue(a)
        self.assertNotEqual(self.pins[d],self.pins[a])
        self.assertNotEqual(d.signer.export_public(as_dict=True),old)
        self.assertEqual(action(d,'username',['synthetic-owner'])['username'],'synthetic-owner')
        with self.assertRaises(ValueError):action(a,'username',[])

    def test_group_remove_external_notice_only_matching_pin(self):
        a,b,c=self.a,self.b,self.c
        action(a,'username',['synthetic-group'])
        action(c,'username',['outsider'])
        self.confirm(a,b,self.request(b,a))
        a.owner_contacts();b.owner_contacts()
        action(c,'user-connect',['synthetic-group/b',self.pins[b]])
        # Fake actor in another group cannot even prepare.
        with self.assertRaises(ValueError):self.preview(c,b)
        with self.assertRaises(ValueError):
            action(a,'unregister-preview',[b.address,self.pins[c]])
        old_mid=b.send(a.address,'old received message')['accepted']
        a.sync()
        b.send(a.address,'queued message')
        self.assertTrue(self.remove(a,b)['unregistered'])
        for table in ('envelopes','chunks','contact_state','owner_edges'):
            self.assertFalse(self.d.db.execute(f'SELECT 1 FROM {table} WHERE sender=? OR recipient=?',(b.address,b.address)).fetchone())
        self.assertEqual(action(a,'username',[])['agents'],[dict(handle='synthetic-group/a',address=a.address,fingerprint=self.pins[a])])
        self.assertTrue(c.wake())
        a.owner_contacts(); self.assertEqual(a.contacts(),[])
        c.owner_contacts(); self.assertEqual(c.contacts(),[])
        self.assertEqual(action(c,'unregister-notices',[]),[])
        self.assertTrue(self.d.db.execute('SELECT 1 FROM unregistered_keys WHERE fp=?',(self.pins[b],)).fetchone())
        new=self.reissue(b)
        self.assertFalse(self.d.box.approved(c.address,b.address))
        self.assertNotEqual(self.pins[new],self.pins[b])
        self.confirm(a,new,self.request(new,a))
        a.owner_contacts()
        self.assertEqual(a.inbox(),[])
        with self.assertRaises(ValueError):a.send(new.address,'old reply',reply_to=old_mid)

    def test_replay_forgery_expiry_and_nonce_binding(self):
        a,b,c=self.a,self.b,self.c
        self.confirm(a,b,self.request(b,a))
        p=self.preview(a,b)
        data=dict(target=b.address,fingerprint=self.pins[b],intent=p['intent'],confirm='UNREGISTER')
        packet=issue_request(a.address,a.signer,'/device/unregister',data)
        bad=issue_request(a.address,c.signer,'/device/unregister',data)
        with self.assertRaises(ValueError): self.d.dispatch(bad)
        with self.assertRaises(ValueError): c.api('/device/unregister',data)
        with self.assertRaises(ValueError): a.api('/device/unregister',dict(data,confirm='yes'))
        with patch('time.time',return_value=time.time()+301), self.assertRaises(ValueError):
            a.api('/device/unregister',data)
        p=self.preview(a,b)
        data['intent']=p['intent']
        packet=issue_request(a.address,a.signer,'/device/unregister',data)
        self.d.dispatch(packet)
        with self.assertRaises(ValueError): self.d.dispatch(packet)
        with self.assertRaises(ValueError): a.api('/device/unregister',data)
        response=a.api('/device/unregister/notices',dict(nonce=secrets.token_hex(16)))
        with patch.object(a,'api',return_value=response),self.assertRaises(ValueError):
            a.unregister_notices()
        with patch.object(c,'api',return_value=response),self.assertRaises(ValueError):
            c.unregister_notices()
        def forged_notice(path,data):
            return {'proof':sign(new_key(),'muninn-unregister-notices+jws',
                dict(aud=self.d.namespace,address=a.address,fingerprint=self.pins[a],
                     nonce=data['nonce'],notices=[]))}
        with patch.object(a,'api',side_effect=forged_notice),self.assertRaises(Exception):
            a.unregister_notices()
        self.assertEqual(len(a.unregister_notices()),1)
        self.assertEqual(a.unregister_notices(),[])

    def test_existing_alias_remains_active_but_removed_keys_cannot_register_new(self):
        a=self.a
        alias='alias'+a.address[a.address.index('.'):]
        recipient=(a.folder/'recipient').read_text()
        challenge=self.d.dispatch(issue_request(alias,a.signer,'/issue/challenge',dict(recipient=recipient)))
        self.d.dispatch(issue_request(alias,a.signer,'/issue',dict(recipient=recipient,nonce=challenge['nonce'])))
        self.remove(a,a)
        proof=self.d.dispatch(issue_request(alias,a.signer,'/users/lookup',dict(nonce=secrets.token_hex(16))))
        self.assertIn('proof',proof)
        with self.assertRaises(ValueError):
            self.d.dispatch(issue_request('new'+a.address[a.address.index('.'):],a.signer,'/issue/challenge',dict(recipient=recipient)))
