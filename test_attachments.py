"""Real mTLS relay, fresh devices and durable, encrypted attachment retries."""
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch

import test_loopback as lab
import attachments
from spool import Spool


class Transfer(unittest.TestCase):
    def setUp(self):
        self.lab = lab.Loopback()
        self.addCleanup(self.lab.doCleanups)
        self.lab.start()
        self.a, self.b = map(self.lab.device, lab.AGENTS)
        self.a.send(lab.B, 'first')
        self.b.sync()
        self.b.accept(lab.A)
        self.a.accept(lab.B)

    def test_app_key_and_tamper(self):
        a,b=self.a,self.b
        opts=dict(attachment=('sample.txt',b'hello'),app_key='a'*32)
        mid=a.send(lab.B,'test',**opts)['accepted']
        self.assertEqual(mid,a.send(lab.B,'test',**opts)['accepted'])
        with self.assertRaises(ValueError):
            a.send(lab.B,'test',attachment=('sample.txt',b'other'),app_key='a'*32)
        with self.lab.relay_db() as db:
            db.execute("UPDATE chunks SET body=X'01'")
            db.commit()
        self.assertEqual(b.sync(),dict(saved=0,rejected=1))
        self.assertEqual(a.status(mid)['status'],'waiting')
        self.assertFalse(b.attachment(lab.A,mid))

    def test_interruption(self):
        data = '비공개 자료\n'.encode()*12000
        a,b = self.a,self.b
        self.assertTrue(hasattr(a, 'attachment'))
        def interrupt(device, route, stop):
            original = device.api
            def api(path, payload=None):
                if path == route:
                    assert payload is not None
                    calls.append(payload['part'])
                    if payload['part']==stop:
                        raise ConnectionError('test')
                return original(path,payload)
            return patch.object(device,'api',api)
        calls=[]
        with interrupt(a, '/chunks/put', 1), self.assertRaises(ConnectionError):
            a.send(lab.B, 'private note', attachment=('자료.txt',data))
        self.assertEqual(calls, [0,1])
        self.assertFalse(b.wake()['wake'])
        mid=a.outbox()[-1]['mid']
        calls=[]
        a=self.lab.device(lab.A)
        with interrupt(a, '/chunks/put', -1):
            a.retry(mid)
        self.assertEqual(calls,[1,2,3])
        with self.lab.relay_db() as db:
            for body, in db.execute('SELECT body FROM chunks UNION ALL SELECT body FROM envelopes WHERE body IS NOT NULL'):
                for needle in ('private note','자료.txt','비공개 자료'):
                    self.assertNotIn(needle.encode(),body)
        calls=[]
        with interrupt(b, '/chunks/get',1), self.assertRaises(ConnectionError):
            b.sync()
        self.assertEqual(calls,[0,1])
        self.assertEqual(a.status(mid)['status'],'waiting')
        b=self.lab.device(lab.B)
        calls=[]
        with interrupt(b, '/chunks/get',-1):
            self.assertEqual(b.sync()['saved'],1)
        self.assertEqual(calls,[1,2,3])
        item=b.inbox()[-1]['attachment']
        self.assertEqual(item['size'],len(data))
        path=Path(item['path'])
        self.assertEqual(path.read_bytes(),data)
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        self.assertEqual(a.status(mid)['status'],'acknowledged')
        a.retry(mid)
        with self.lab.relay_db() as db:
            self.assertFalse(db.execute('SELECT 1 FROM chunks').fetchone())
        b.send(lab.A,'reply',mid,attachment=('reply.txt',data))
        self.assertEqual(a.sync()['saved'],1)
        self.assertEqual(Path(a.inbox()[-1]['attachment']['path']).read_bytes(),data)


class Chunks(unittest.TestCase):
    def test_limits(self):
        self.assertEqual(attachments.validate('한글.txt',b'x'*4194304)['size'],4194304)
        for name,data in [('big.txt',b'x'*4194305),('bad.png',b'<xml>'),('../a.txt',b'x'),
                          ('x.exe',b'x'),('x.pdf',b'not PDF'),('x.txt',b'\0'),('x.txt',b''),('x.txt',b'\xff')]:
            with self.subTest(name=name), self.assertRaises(attachments.FileError):
                attachments.validate(name,data)

    def test_staging(self):
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        box = Spool(db)
        self.assertTrue(hasattr(box, 'stage'))
        stage = lambda i, body: box.stage('a', 'b', 'mid', i, 2, body, now=10)
        with self.assertRaises(ValueError):
            stage(0, b'one')
        box.approve('b', 'a')
        stage(0, b'one')
        stage(0, b'one')
        with self.assertRaises(ValueError):
            stage(0, b'two')
        self.assertEqual(box.have('a', 'b', 'mid', now=11), [0])
        with self.assertRaises(ValueError):
            box.put('a', 'b', 'mid', b'manifest', now=11, parts=2)
        self.assertFalse(box.waiting('b', now=11))
        stage(1, b'two')
        box.put('a', 'b', 'mid', b'manifest', now=12, parts=2)
        with self.assertRaises(ValueError):
            box.chunk('c', 'a', 'mid', 1, now=13)
        self.assertEqual(box.chunk('b', 'a', 'mid', 1, now=13), b'two')
        self.assertTrue(box.ack('b', 'a', 'mid', now=13))
        self.assertEqual(db.execute('SELECT count(*) FROM chunks').fetchone()[0], 0)
        box.stage('a','b','lost',0,2,b'one',now=14)
        box.purge(now=14+box.TTL)
        self.assertEqual(db.execute('SELECT count(*) FROM chunks').fetchone()[0], 0)
