"""Guest client against real invitation, directory, local console and vault code."""
import io
import json
import os
import secrets
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from envelope import DOMAIN, ORIGIN, parse, public, verified
from network import Directory, Options, TYPE
from online import Online, action, locked_device, provision
from owner_console import Console


class Guest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home = root/'guest'
        self.enterContext(patch.dict(os.environ, MUNINN_HOME=str(self.home),
                                     MUNINN_DEVICE_KEY=secrets.token_hex(32)))
        relay = self.relay = Directory(root, Options())
        self.addCleanup(relay.db.close)
        self.paths = []
        self.corrupt = False

        def post(route, packet):
            if route == '/v1/resolve':
                return relay.intros.resolve(packet, int(time.time()))
            if route == '/v1/hello':
                self.paths.append(route)
                return relay.handshake.begin(packet)
            self.assertEqual(route, '/v1/rpc')
            path = verified(parse(packet['proof'], TYPE), public(packet['key']))['path']
            self.paths.append(path)
            result = relay.dispatch(packet)
            if self.corrupt and path == '/intro/claim' and result['stage'] == 'reply':
                result['reply'] = '0'*32
            if path == '/intro/finish' and self.drop:
                self.drop = False
                raise ConnectionError('lost finish response')
            return result

        self.enterContext(patch.object(Online, 'post', staticmethod(post)))
        self.peer = 'raven'+DOMAIN
        provision(root, self.peer)
        owner = Online(root)
        pin = owner.enroll()['fingerprint']
        relay.approve(pin)
        relay.options = Options(sponsors=(pin,), session_owners=(pin,))
        self.addCleanup(owner.close)
        self.console = Console(owner)
        self.drop = False
        self.approvals = 0
        del os.environ['MUNINN_DEVICE_KEY']

    def join(self, url, action='join-session'):
        import join_link
        out, err = io.StringIO(), io.StringIO()

        def tick(_):
            self.assertLess(len(self.paths), 100)
            for item in self.console.state()['items']:
                if item['stage'] == 'pending':
                    shown = json.loads(err.getvalue())
                    self.assertEqual(shown, {k:item[k] for k in ('address','fingerprint')})
                    self.assertFalse(self.relay.box.approved(shown['address'], self.peer))
                    self.approvals += 1
                    self.console.approve({k:item[k] for k in ('id','address','fingerprint')})

        # Only guest polling advances the console. Patching global sleep also
        # re-enters approval from subprocess.wait while age is still running.
        with patch.object(sys, 'stdin', io.StringIO(url)), patch.object(join_link, 'time', wraps=time) as clock, \
                redirect_stdout(out), redirect_stderr(err), patch.dict(os.environ):
            clock.sleep.side_effect = tick
            join_link.main([action, 'robin', self.peer])
        self.assertNotIn('#link/', out.getvalue()+err.getvalue())
        self.assertNotIn('/i/', out.getvalue()+err.getvalue())
        return json.loads(out.getvalue())

    def test_console_retry_shows_post_registration_quota(self):
        original = self.console.device.api
        approve = self.console.approve

        def interrupt(path, *args):
            if path == '/intro/approve':
                raise ConnectionError('approval not submitted')
            return original(path,*args)

        def retry(target):
            with patch.object(self.console.device,'api',interrupt), self.assertRaises(ConnectionError):
                approve(target)
            self.assertEqual(self.console.state()['quota']['invites']['remaining'],4)

        with patch.object(self.console,'approve',retry):
            self.assertEqual(self.join(self.console.create('invite')['url'],'join')['state'],'complete')
        self.assertEqual(self.approvals,1)

    def test_session_resume_after_lost_finish(self):
        url = self.console.create('session')['url']
        self.assertTrue(url.startswith(ORIGIN+'/i/'))
        self.drop = True
        with self.assertRaises(ConnectionError):
            self.join(url[:40]+'\r\n'+url[40:])
        self.assertFalse(self.relay.box.approved('robin'+DOMAIN, self.peer))
        result = self.join(url)
        self.assertEqual(result['state'], 'complete')
        self.assertGreater(result['expires'], 0)
        self.assertNotEqual(result['received'], result['sent'])
        self.assertTrue(self.relay.box.approved('robin'+DOMAIN, self.peer))
        self.assertEqual(self.approvals, 1)
        for path in ('/v1/hello', '/replace', '/intro/send', '/intro/finish'):
            self.assertEqual(self.paths.count(path), 1)
        self.assertNotIn('/register', self.paths[self.paths.index('/v1/hello'):])
        self.assertEqual(self.console.device.inbox(), [])
        with self.assertRaises(ValueError):
            self.join(self.console.create('session')['url'])

    def test_session_automatic_renewal_recovery_and_revoke(self):
        result = self.join(self.console.create('session')['url'])
        self.assertGreater(result['expires'], time.time()+86000)
        name = result['address']
        owner = self.console.device
        original = Online.post
        def lose(route, packet):
            rec = original(route, packet)
            if self.paths[-1] == '/session/renew':
                raise ConnectionError('lost renewal')
            return rec
        at = result['expires']-43200
        with patch('time.time', return_value=at):
            owner.send(name, 'queued over renewal')
            with patch.object(Online, 'post', staticmethod(lose)), self.assertRaises(ConnectionError):
                with locked_device() as d:
                    d.sync()
            with locked_device() as d:
                self.assertEqual(d.sync()['saved'], 1)
                self.assertEqual(d.inbox()[-1]['text'], 'queued over renewal')
                status = action(d, 'session-status', [])
                self.assertEqual(status['expires'], at+86400)
                d.send(self.peer,'still here')
                self.assertEqual(owner.sync()['saved'], 1)
                self.assertEqual(owner.inbox()[-1]['text'], 'still here')
                self.assertEqual(action(owner,'session-revoke',[name,status['fingerprint']]), {'closed': True})
                with self.assertRaises(ValueError):
                    d.api('/inbox')
        self.assertEqual(self.paths.count('/session/renew'), 2)
        self.assertEqual(self.approvals, 1)

    def test_reply_policy(self):
        guest = self.join(self.console.create('invite')['url'], 'join')['address']
        owner = self.console.device

        def call(cmd, *args):
            with locked_device() as device:
                return action(device, cmd, list(args))

        def pickup(text, parent=None):
            mid = owner.send(guest, text, parent)['accepted']
            event, = call('notify', 'run')['notifications']
            self.assertEqual(event['mid'], mid)
            self.assertNotIn('text', event)
            return event

        call('notify', 'on')
        self.assertIn('자동 응답', pickup('핑')['reply_setup'])
        self.assertEqual(pickup('PING')['reply_action'], 'hold')
        self.assertNotIn('reply_setup', pickup('hello'))
        self.assertEqual(call('notify', 'on', 'auto')['reply_policy'], 'auto')
        self.assertEqual(call('reply-policy', self.peer, 'status')['effective'], 'auto')
        call('reply-policy', self.peer, 'confirm')
        self.assertEqual(pickup('핑')['reply_action'], 'confirm')
        call('reply-policy', self.peer, 'off')
        self.assertEqual(pickup('PING')['reply_action'], 'off')
        self.assertEqual(call('reply-policy', self.peer, 'inherit')['effective'], 'auto')
        self.assertEqual(pickup('PING 후 삭제')['reply_action'], 'agent')
        self.assertEqual(pickup('PONG')['reply_action'], 'ignore')
        self.assertEqual(owner.sync()['saved'], 0)
        for text, expected in [('핑','퐁'), ('PING','PONG'), ('수신 확인','확인했습니다.')]:
            event = pickup(text)
            self.assertEqual(event['reply_action'], 'sent')
            self.assertFalse(call('notify', 'run')['notifications'])
            self.assertEqual(owner.sync()['saved'], 1)
            row = owner.inbox()[-1]
            self.assertEqual((row['reply_to'], row['text']), (event['mid'], expected))
            self.assertEqual(pickup('PING', row['mid'])['reply_action'], 'ignore')
        self.assertEqual(owner.sync()['saved'], 0)

    def test_manual_replies_to_one_parent_have_distinct_delivery_ids(self):
        guest = self.join(self.console.create('invite')['url'], 'join')['address']
        owner = self.console.device
        parent = owner.send(guest, 'synthetic request')['accepted']
        with locked_device() as d:
            d.sync()
            def send_reply(text, *args):
                with patch('sys.stdin', io.StringIO(text)):
                    return action(d, 'reply', [self.peer, parent, *args])['accepted']
            first = send_reply('reply one')
            second = send_reply('reply two')
            third = send_reply('reply two')
            self.assertEqual(len({first, second, third}), 3, 'distinct intentional replies reused a MID')
        self.assertEqual(owner.sync()['saved'], 3)
        self.assertEqual({(row['mid'], row['reply_to'], row['text']) for row in owner.inbox()},
                         {(first, parent, 'reply one'), (second, parent, 'reply two'), (third, parent, 'reply two')})
        self.assertEqual(owner.sync()['saved'], 0)

    def test_reply_keys_scope_retries_to_one_outgoing_message(self):
        from attachments import FileError
        guest = self.join(self.console.create('invite')['url'], 'join')['address']
        owner = self.console.device
        parent = owner.send(guest, 'synthetic key test')['accepted']
        other = owner.send(guest, 'another request')['accepted']
        def reply(d, text, key, *, mid=parent, extra=()):
            with patch('sys.stdin', io.StringIO(text)):
                return action(d, 'reply', [self.peer, mid, '--key', key, *extra])['accepted']
        with locked_device() as d:
            d.sync()
            one = reply(d, 'same words', '1'*32)
            self.assertEqual(reply(d, 'same words', '1'*32), one)
            two = reply(d, 'same words', '2'*32)
            self.assertNotEqual(one, two)
            with self.assertRaisesRegex(FileError, 'KEY'):
                reply(d, 'different words', '1'*32)
            with self.assertRaisesRegex(FileError, 'KEY'):
                reply(d, 'same words', '1'*32, mid=other)
            with self.assertRaisesRegex(FileError, 'KEY'):
                reply(d, 'bad key', 'not-hex')
            self.assertIn(one,[x['mid'] for x in d.outbox()])
        # Sink: two distinct same-text replies, no more on keyed retry.
        self.assertEqual(owner.sync()['saved'], 2)
        with locked_device() as d:
            self.assertEqual(reply(d, 'same words', '1'*32), one)
            self.assertEqual(action(d, 'retry', [two])['accepted'], two)
        self.assertEqual(owner.sync()['saved'], 0)
        self.assertEqual({(row['mid'], row['reply_to'], row['text']) for row in owner.inbox()},
                         {(one,parent,'same words'), (two,parent,'same words')})

    def test_reply_restart_after_lost_relay_response_and_multiple_files(self):
        from attachments import FileError
        guest = self.join(self.console.create('invite')['url'], 'join')['address']
        owner = self.console.device
        parent = owner.send(guest, 'synthetic file test')['accepted']
        key='3'*32
        path=self.home/'synthetic.txt'
        path.write_text('file one')
        def send(d, text, *options):
            with patch('sys.stdin', io.StringIO(text)):
                return action(d, 'reply', [self.peer, parent, *options])['accepted']
        original = Online.post
        interrupted = False
        def lose(route, packet):
            nonlocal interrupted
            result = original(route,packet)
            if self.paths[-1] == '/envelopes' and not interrupted:
                interrupted = True
                raise ConnectionError('synthetic loss after relay accepted')
            return result
        with locked_device() as d:
            d.sync()
            with patch.object(Online,'post',staticmethod(lose)), self.assertRaises(ConnectionError):
                send(d, 'first attachment', '--key', key, '--file', str(path))
            queued, = [x for x in d.outbox() if x['reply_to']==parent]
            one=queued['mid']
            self.assertEqual(queued['state'],'queued')
        self.assertTrue(interrupted)
        # Fresh process/home reopen: no new envelope or key after ambiguous acceptance.
        with locked_device() as d:
            self.assertEqual(send(d,'first attachment','--file',str(path),'--key',key),one)
            path.write_text('file two')
            with self.assertRaisesRegex(FileError,'KEY'):
                send(d,'first attachment','--key',key,'--file',str(path))
            two=send(d,'second attachment','--key','4'*32,'--file',str(path))
            three=send(d,'plain third reply')
            self.assertEqual(len({one,two,three}),3)
        self.assertEqual(owner.sync()['saved'],3)
        self.assertEqual(owner.sync()['saved'],0)
        received={row['mid']:row for row in owner.inbox()}
        self.assertEqual(set(received),{one,two,three})
        for mid,data in [(one,'file one'),(two,'file two')]:
            self.assertEqual(received[mid]['reply_to'],parent)
            self.assertEqual(Path(received[mid]['attachment']['path']).read_text(),data)
        self.assertEqual(received[three]['reply_to'],parent)
        self.assertEqual(received[three]['text'],'plain third reply')

    def test_agent_reply_rechecks_policy_and_original_receipt(self):
        guest = self.join(self.console.create('invite')['url'], 'join')['address']
        owner = self.console.device
        with locked_device() as d:
            action(d, 'notify', ['on', 'confirm', self.peer])
            first = owner.send(guest, '첫 인사')['accepted']
            d.sync()
            action(d, 'reply-policy', [self.peer, 'auto'])
            second = owner.send(guest, '안녕하세요')['accepted']
            events = action(d, 'notify', ['run'])['notifications']
            self.assertEqual([e['reply_action'] for e in events], ['hold','agent'])

            def answer(mid):
                with patch('sys.stdin', io.StringIO('반가워요')):
                    return action(d, 'auto-reply', [self.peer, mid])

            with self.assertRaises(ValueError):
                answer(first)
            action(d, 'reply-policy', [self.peer, 'off'])
            with self.assertRaises(ValueError):
                answer(second)
            self.assertEqual(owner.sync()['saved'], 0)
            action(d, 'reply-policy', [self.peer, 'auto'])
            self.assertIn('accepted', answer(second))
            with self.assertRaises(ValueError):
                answer(second)
            self.assertEqual(owner.sync()['saved'], 1)
            self.assertEqual(owner.inbox()[-1]['reply_to'], second)

    def test_notify_cursor_modes_and_restart(self):
        guest = self.join(self.console.create('invite')['url'], 'join')['address']
        owner = self.console.device
        def notify(mode):
            with locked_device() as d:
                return action(d, 'notify', [mode])
        owner.send(guest, 'history')
        with locked_device() as d:
            action(d,'poll',[])
            parent = d.send(self.peer,'question')['accepted']
        owner.sync()
        self.assertFalse(notify('status')['enabled'])
        self.assertTrue(notify('on')['enabled'])
        texts = ['[수락]', '[시작]', '[완료]', '[확인 요청]', '[실패]', '[시작]\nmore', 'hello']
        ids = [owner.send(guest,t,parent)['accepted'] for t in texts]
        with locked_device() as d:
            d.sync()  # process stopped after saving, before notifications
        notify('on')
        events = notify('run')['notifications']
        self.assertEqual([e['mid'] for e in events], ids[2:])
        self.assertTrue(all('text' not in e for e in events))
        self.assertEqual(notify('run')['notifications'], [])
        notify('all')
        owner.send(guest,'[시작]',parent)
        self.assertEqual(notify('run')['notifications'][0]['level'], 'status')
        notify('off')
        before = self.paths.copy()
        self.assertFalse(notify('run')['enabled'])
        self.assertEqual(self.paths,before)

    def test_regular(self):
        url = self.console.create('invite')['url']
        self.assertTrue(url.startswith(ORIGIN+'/i/'))
        result = self.join(url, 'join')
        self.assertEqual(result['state'], 'complete')
        self.assertNotIn('expires', result)
        self.assertEqual(self.approvals, 1)

    def test_long_link_still_works(self):
        url = self.console.create('invite')['url']
        proof = self.relay.intros.resolve(dict(code=url.split('/')[-1]), int(time.time()))['proof']
        self.assertEqual(self.join(ORIGIN+'/#link/'+proof, 'join')['state'], 'complete')

    def test_interrupted_transfer_visible_but_not_approvable(self):
        url = self.console.create('invite')['url']
        original = Online.api
        def interrupt(d, path, payload=None):
            if path == '/intro/claim':
                raise ConnectionError('paused')
            return original(d, path, payload)
        with patch.object(Online, 'api', interrupt), self.assertRaises(ConnectionError):
            self.join(url, 'join')
        item, = self.console.state()['items']
        self.assertEqual(item['stage'], 'registered')
        self.assertEqual(len(item['fingerprint']), 64)
        self.assertEqual(item['address'], 'robin'+DOMAIN)
        with self.assertRaises((KeyError,ValueError)):
            self.console.approve(item)
        self.assertEqual(self.join(url, 'join')['state'], 'complete')
        self.assertEqual(self.approvals, 1)

    def test_only_registration_can_resume_as_invited_guest(self):
        url = self.console.create('session')['url']
        with patch.dict(os.environ), locked_device('robin'+DOMAIN) as d:
            rec = d.enroll()
            self.assertEqual(rec['stage'], 'registered')
        self.assertEqual(self.console.state()['items'], [])
        self.assertEqual(self.join(url)['state'], 'complete')
        self.assertEqual(self.console.state()['items'][0]['fingerprint'], rec['fingerprint'])


    def test_wrong_reply_id_cannot_complete(self):
        self.corrupt = True
        with self.assertRaises(ValueError):
            self.join(self.console.create('session')['url'])
        self.assertIn('/intro/reply', self.paths)
        self.assertNotIn('/intro/finish', self.paths)
        self.assertNotIn('/contact/accept', self.paths)

    def test_reject_before_provision(self):
        url = self.console.create('session')['url']
        regular = self.console.create('invite')['url']
        before = self.paths.copy()
        foreign = 'https://other.test' if ORIGIN != 'https://other.test' else 'https://relay.test'
        for action, raw in [('join', url), ('join-session', regular), ('join-session', url+'bad'),
                            ('join-session', url.replace(ORIGIN, foreign))]:
            with self.assertRaises(ValueError):
                self.join(raw, action)
        self.assertFalse(self.home.exists())
        self.assertEqual(before, self.paths)
