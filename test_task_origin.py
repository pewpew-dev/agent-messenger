"""Task results go to the original verified sender, never the latest peer."""
import secrets
from io import StringIO
from unittest.mock import patch
from attachments import FileError
from online import action
from test_owner_mesh import IndependentDevices


class TaskOrigin(IndependentDevices):
    def setUp(self):
        super().setUp()
        a,b,c=self.a,self.b,self.c
        self.confirm(a,b,self.request(b,a))
        self.confirm(a,c,self.request(c,a))
        for dev in (a,b,c): dev.owner_contacts()
        self.first=b.send(a.address,'synthetic task from B')['accepted']
        self.second=c.send(a.address,'synthetic task from C')['accepted']
        self.assertEqual(a.sync()['saved'],2)

    def result(self, mid, text='synthetic result', key=None):
        with patch('sys.stdin.read',return_value=text):
            return action(self.a,'task-result',[mid,key or secrets.token_hex(16)])

    def test_origin_different_from_most_recent_peer(self):
        a,b,c=self.a,self.b,self.c
        key=secrets.token_hex(16)
        receipt=self.result(self.first,key=key)
        self.assertEqual(receipt['recipient'],b.address)
        self.assertEqual(receipt['recipientFingerprint'],self.pins[b])
        self.assertEqual(receipt['reply_to'],self.first)
        self.assertEqual(self.result(self.first,key=key),receipt)
        self.assertEqual(b.sync()['saved'],1)
        self.assertEqual(c.sync()['saved'],0)
        self.assertEqual(b.inbox()[0]['reply_to'],self.first)
        self.assertEqual(b.inbox()[0]['text'],'synthetic result')
        with self.assertRaises(ValueError): self.result(self.second,key=key)
        with self.assertRaises(ValueError): self.result(self.first,text='changed',key=key)
        self.assertEqual(c.sync()['saved'],0)
        other=self.result(self.second,text='other result')
        self.assertEqual(other['recipient'],c.address)
        self.assertEqual(c.sync()['saved'],1)

    def test_result_rejects_truncated_input_and_preserves_exact_retry_body(self):
        key=secrets.token_hex(16)
        with patch('sys.stdin',StringIO('x'*8192+'\nmore')), self.assertRaises(FileError):
            action(self.a,'task-result',[self.first,key])
        self.assertEqual(self.b.sync()['saved'],0)
        text='  result\n'
        receipt=self.result(self.first,text,key)
        self.assertEqual(self.result(self.first,text,key),receipt)
        with self.assertRaises(FileError): self.result(self.first,text.strip(),key)
        self.assertEqual(self.b.sync()['saved'],1)
        self.assertEqual(self.b.inbox()[0]['text'],text)

    def test_attachment_stays_with_original_requester(self):
        a,b,c=self.a,self.b,self.c
        f=self.root/'synthetic-result.txt'
        f.write_text('synthetic file content')
        with patch('sys.stdin.read',return_value='synthetic attachment'):
            receipt=action(a,'task-result',[self.first,secrets.token_hex(16),'--file',str(f)])
        self.assertEqual(receipt['recipient'],b.address)
        self.assertEqual(b.sync()['saved'],1)
        self.assertEqual(c.sync()['saved'],0)
        row,=b.inbox()
        self.assertEqual(row['reply_to'],self.first)
        self.assertEqual(row['attachment']['name'],f.name)
        self.assertEqual(row['attachment']['sha256'],__import__('hashlib').sha256(f.read_bytes()).hexdigest())

    def test_unknown_ambiguous_noninitial_and_unverified_blocked(self):
        a,b,c=self.a,self.b,self.c
        with self.assertRaises(FileError): self.result('0'*32)
        with self.assertRaises(FileError):
            action(a,'task-result',[self.first,secrets.token_hex(16),c.address])
        diagnostic=a.send(c.address,'synthetic question')['accepted']
        c.sync()
        reply=c.send(a.address,'synthetic diagnostic reply',reply_to=diagnostic)['accepted']
        a.sync()
        with self.assertRaises(FileError): self.result(reply)
        # Simulate an ambiguous local index (before any evidence is decrypted).
        with a.db:
            a.db.execute('INSERT INTO received(sender,mid,reply_to,text) SELECT ?,mid,reply_to,text FROM received WHERE sender=? AND mid=?',(c.address,b.address,self.first))
        with self.assertRaises(FileError): self.result(self.first)
        with a.db:
            a.db.execute('DELETE FROM received_evidence WHERE sender=? AND mid=?',(c.address,self.second))
        with self.assertRaises(FileError): self.result(self.second)
        self.assertEqual(b.sync()['saved'],0)
        self.assertEqual(c.sync()['saved'],0)

    def test_retired_origin_cannot_follow_reused_address(self):
        a,b,c=self.a,self.b,self.c
        p=action(a,'unregister-preview',[b.address,self.pins[b]])
        action(a,'unregister',[b.address,self.pins[b],p['intent'],'UNREGISTER'])
        with self.assertRaises(FileError): self.result(self.first)
        self.assertEqual(c.sync()['saved'],0)
