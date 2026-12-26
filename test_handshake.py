import asyncio
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from envelope import DOMAIN, new_key, generate_identity, verified, public, parse
from network import Directory, Options, issue_request, fingerprint


class Handshake(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.server = Directory(Path(tmp.name), Options())
        self.addCleanup(self.server.db.close)
        self.name = 'portable' + DOMAIN
        self.key = new_key()
        self.recipient = generate_identity()[1]

    def hello(self):
        return self.server.handshake.begin({'address': self.name,'hello': 'MUNINN HELLO'})

    def replace(self, ticket, **extra):
        payload = dict(ticket=ticket['ticket'], recipient=self.recipient, **extra)
        return self.server.dispatch(issue_request(self.name,self.key,'/replace',payload))

    def test_longest_portable_greeting_through_asgi(self):
        import json
        from network import create_app
        host = ('a'*63+'.')*3+'b'*28
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        service = Directory(root, Options(origin='https://'+host+':65535'))
        self.addCleanup(service.db.close)
        app = create_app(service=service)
        body = json.dumps(dict(address='z'*32+'.'+host, hello='MUNINN HELLO'), separators=(',',':')).encode()

        async def status(payload):
            events = []
            async def receive():
                return dict(type='http.request', body=payload)
            async def send(event):
                events.append(event)
            await app(dict(type='http',method='POST',path='/v1/hello',query_string=b''),receive,send)
            return events[0]['status']

        self.assertEqual(asyncio.run(status(body)), 200)
        self.assertEqual(asyncio.run(status(body.ljust(513))), 403)

    def test_instance_limits_greeting_and_registration(self):
        origin = 'https://relay.example.test:8443'
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        service = Directory(root, Options(origin=origin))
        self.addCleanup(service.db.close)
        name = 'portable.relay.example.test'
        foreign = 'portable.foreign.example.test'
        with self.assertRaises(ValueError):
            service.handshake.begin(dict(address=foreign, hello='MUNINN HELLO'))
        ticket = service.handshake.begin(dict(address=name, hello='MUNINN HELLO'))
        data = dict(ticket=ticket['ticket'], recipient=self.recipient)
        for address, aud in [(foreign, origin), (name, origin[:-1]+'4')]:
            with self.assertRaises(ValueError):
                service.dispatch(issue_request(address, self.key, '/replace', data, aud))
        rec = service.dispatch(issue_request(name, self.key, '/replace', data, origin))
        self.assertEqual(service.approve(rec['fingerprint']), name)
        card = service.dispatch(issue_request(name, self.key, '/card/'+name, None, origin))
        self.assertEqual(verified(parse(card['card'], 'postbox-card+jws'), public(rec['issuer']))['aud'], origin)
        with self.assertRaises(ValueError):
            Directory(root, Options(origin=origin[:-1]+'4'))

    def test_real_key_only(self):
        ticket = self.hello()
        self.assertEqual(self.server.db.execute('SELECT count(*) FROM enrollment').fetchone()[0],0)
        result = self.replace(ticket)
        self.assertFalse(result['active'])
        self.assertNotIn(ticket['ticket'], self.server.handshake.pending)
        claims = verified(parse(result['transfer'],'muninn-transfer+jws'),public(ticket['temporary']))
        fp = fingerprint(self.name,self.key.export_public(as_dict=True),self.recipient)
        self.assertEqual(claims,dict(address=self.name,ticket=ticket['ticket'],fingerprint=fp))
        self.assertEqual(result['fingerprint'],fp)
        with self.assertRaises(ValueError): self.replace(ticket)
        with self.assertRaises(ValueError): self.server.dispatch(issue_request(self.name,self.key,'/inbox',None))
        self.server.approve(fp)
        with self.assertRaises(ValueError): self.hello()
        self.assertEqual(self.server.dispatch(issue_request(self.name,self.key,'/inbox',None)),[])

    def test_idle_asgi_expiry_without_a_second_request(self):
        async def run():
            loop = asyncio.get_running_loop()
            later = loop.call_later
            def short_timer(delay, callback, *args):
                self.assertEqual(delay, 120)
                return later(0, callback, *args)
            with patch.object(loop, 'call_later', side_effect=short_timer):
                ticket = self.hello()['ticket']
            self.assertIn(ticket, self.server.handshake.pending)
            await asyncio.sleep(.02)
            self.assertNotIn(ticket, self.server.handshake.pending)
        asyncio.run(run())

    def test_reject_unbounded_text_expiry_and_other_identity(self):
        for text in ['secret','MUNINN HELLO\n']:
            with self.assertRaises(ValueError): self.server.handshake.begin(dict(address=self.name,hello=text))
        ticket = self.hello()
        with self.assertRaises(ValueError): self.replace(ticket,text='never')
        with self.assertRaises(ValueError):
            self.server.dispatch(issue_request('other'+DOMAIN,self.key,'/replace',
                                              dict(ticket=ticket['ticket'], recipient=self.recipient)))
        with patch('time.monotonic',return_value=time.monotonic()+500):
            with self.assertRaises(ValueError): self.replace(ticket)
        self.assertEqual(len(self.server.handshake.pending),0)
        self.assertNotIn(ticket['ticket'],str(list(self.server.db.iterdump())))
