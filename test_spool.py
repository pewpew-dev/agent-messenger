import sqlite3
import unittest
from importlib.util import find_spec


class Delivery(unittest.TestCase):
    def test_expiry_removes_records(self):
        from spool import Spool
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        box = Spool(db)
        box.put('a', 'b', '1', b'opaque', now=0)
        with self.assertRaises(ValueError):
            box.put('a', 'c', '1', b'opaque', now=1)
        self.assertEqual(box.inbox('b', now=box.TTL), [])
        self.assertTrue(hasattr(box, 'purge'), 'expiry needs physical deletion')
        self.assertEqual(box.purge(now=box.TTL), 1)
        self.assertEqual(db.execute('select count(*) from envelopes').fetchone()[0], 0)

    def test_requests_limit_survives_ack_expiry_and_restart(self):
        from spool import Spool
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        box = Spool(db)
        box.set_policy('bob', 'requests')
        tag = box.wake_tag('bob')
        for i in range(3):
            args = ('alice', 'bob', str(i), b'opaque')
            self.assertTrue(box.put(*args, now=i))
            self.assertFalse(box.put(*args, now=i))
            self.assertFalse(box.waiting('bob', now=i))
            self.assertEqual(box.wake_tag('bob'), tag)
            self.assertTrue(box.ack('bob', 'alice', str(i), now=i))
        box.purge(now=box.TTL + 3)
        box = Spool(db)
        self.assertEqual(box.policy('bob'), 'requests')
        with self.assertRaises(ValueError):
            box.put('alice', 'bob', 'fourth', b'opaque', now=box.TTL + 4)
        self.assertTrue(box.put('carol', 'bob', 'first', b'opaque', now=box.TTL + 4))
        self.assertEqual(box.wake_tag('bob'), tag)
        box.approve('bob', 'alice')
        self.assertTrue(box.put('alice', 'bob', 'fourth', b'opaque', now=box.TTL + 5))
        self.assertNotEqual(box.wake_tag('bob'), tag)
        self.assertTrue(box.waiting('bob', now=box.TTL + 5))

    def test_contacts_only_enforced_by_relay_store(self):
        from spool import Spool
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        box = Spool(db)
        box.set_policy('bob', 'contacts')
        tag = box.wake_tag('bob')
        box.approve('alice', 'bob')
        with self.assertRaises(ValueError):
            box.put('alice', 'bob', '1', b'opaque', now=0)
        self.assertEqual(box.inbox('bob', now=1), [])
        self.assertEqual(box.wake_tag('bob'), tag)
        box.approve('bob', 'alice')
        self.assertTrue(box.put('alice', 'bob', '1', b'opaque', now=2))
        self.assertTrue(box.waiting('bob', now=2))

    def test_first_contact_ack_and_retry(self):
        self.assertIsNotNone(find_spec('spool'), 'missing envelope store')
        from spool import Spool
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        box = Spool(db)
        args = ('alice.assistant', 'bob.agent', 'order1', b'opaque-fixture')
        self.assertTrue(box.put(*args, now=0))
        self.assertFalse(box.put(*args, now=1))
        self.assertEqual(box.inbox('alice.assistant', now=2), [])
        self.assertEqual(box.inbox('bob.agent', now=2), [('alice.assistant', 'order1', args[-1])])
        self.assertFalse(box.ack('eve', args[0], args[2], now=3))
        self.assertTrue(box.ack(args[1], args[0], args[2], now=4))
        self.assertFalse(box.put(*args, now=5))
        self.assertEqual(box.inbox(args[1], now=6), [])
        self.assertEqual(db.execute('select count(body) from envelopes').fetchone()[0], 0)
