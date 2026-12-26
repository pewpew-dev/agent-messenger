import secrets
import unittest
from unittest.mock import patch

from envelope import (BIN, age, check_card, generate_identity, inspect_body, new_key,
                      seal, sign, unseal)


class Envelope(unittest.TestCase):
    def setUp(self):
        self.identity, recipient = generate_identity()
        self.sender = new_key()
        self.a = {'address': 'a.test', 'signing': self.sender.export_public(as_dict=True)}
        self.b = {'address': 'b.test', 'recipient': recipient}
        self.mid = secrets.token_hex(16)
        self.message = dict(sender='a.test', recipient='b.test', mid=self.mid,
                            text='test fixture 안녕', reply_to=None)

    def test_instance_origin_is_canonical(self):
        from envelope import origin_host
        for value in ('', 'http://relay.test', 'https://user@relay.test', 'https://relay.test/',
                      'https://Relay.test', 'https://relay.test:443', 'https://relay.test:080',
                      'https://relay.test:65536', 'https://relay.test#', 'https://a..test',
                      'https://127.0.0.1', 'https://a.-b.test', 'https://a.test\n'):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'invalid MUNINN_ORIGIN'):
                origin_host(value)

    def test_signed_route_priority_and_validation(self):
        from envelope import ordered_routes
        issuer = new_key()
        base = dict(self.b, signing=self.a['signing'])
        routes = [dict(kind='relay', target='backup', priority=20),
                  dict(kind='relay', target='local', priority=10)]
        def checked(items):
            raw = sign(issuer, 'postbox-card+jws', dict(base, routes=items))
            return check_card(raw, issuer, 'b.test')
        self.assertEqual(ordered_routes(checked(routes)), routes[::-1])
        for invalid in [[], routes * 2, [dict(routes[0], priority=True)],
                        [dict(routes[0], priority=-1)], [dict(routes[0], target='https://bad')]]:
            with self.assertRaises(ValueError):
                checked(invalid)
        legacy = sign(issuer, 'postbox-card+jws', base)
        self.assertEqual(ordered_routes(check_card(legacy, issuer, 'b.test'))[0]['target'], 'local')

    def test_hybrid_and_sender_binding(self):
        body = seal(self.sender, self.b, self.message)
        self.assertNotIn('test fixture 안녕'.encode(), body)
        args = ('a.test', 'b.test', self.mid)
        self.assertEqual(unseal(self.identity, self.a, body, *args), self.message)
        for bad in [('a.test', 'c.test', self.mid), ('a.test', 'b.test', secrets.token_hex(16)),
                    ('c.test', 'b.test', self.mid)]:
            with self.assertRaises(ValueError):
                unseal(self.identity, self.a, body, *bad)
        wrong, _ = generate_identity()
        with self.assertRaises(ValueError):
            unseal(wrong, self.a, body, *args)
        for invalid in [body[:-1], seal(new_key(), self.b, self.message),
                        age('age', '-r', self.b['recipient'], data=b'unsigned')]:
            with self.assertRaises(ValueError):
                unseal(self.identity, self.a, invalid, *args)

    def test_only_hybrid_and_authorized_cards(self):
        with patch('envelope.BIN', BIN / 'missing'), self.assertRaises(ValueError):
            seal(self.sender, self.b, self.message)
        classic = age('age-keygen', '-y', data=age('age-keygen', '-pq=false')).decode().strip()
        for invalid in [b'plaintext', age('age', '-r', classic, data=b'test')]:
            with self.assertRaises(ValueError):
                inspect_body(invalid)
        with self.assertRaises(ValueError):
            seal(self.sender, dict(self.b, recipient=classic), self.message)
        issuer = new_key()
        card = sign(issuer, 'postbox-card+jws', dict(self.b, signing=self.a['signing']))
        for key, address in [(new_key(), 'b.test'), (issuer, 'a.test')]:
            with self.assertRaises(ValueError):
                check_card(card, key, address)
