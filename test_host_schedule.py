import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import host_schedule as h
from online import action
from test_owner_mesh import IndependentDevices


class ScheduleFixture(unittest.TestCase):
    def test_install_update_manual_and_first_check(self):
        # No real crontab and no user credential touched; executable fixtures
        # stand in for host crontab and the actual client result.
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw); root.chmod(0o700)
            home=root/'private';home.mkdir(mode=0o700)
            (home/'address').write_text('sample.relay.test')
            (home/'unlock').touch(mode=0o600) # stand-in only; not key material
            client=root/'client'
            client.write_text('#!/usr/bin/env python3\nimport json,time\nprint(json.dumps({"page":"inbox_check","address":"sample.relay.test","checkedAt":int(time.time()),"peers":1,"messages":[{"peer":"other.relay.test","mid":"a"*32}]}))\n')
            client.chmod(0o700)
            state=root/'crontab.txt';state.write_text('7 * * * * echo unrelated\n')
            # Mock current OS cron executable, but subprocess executes it.
            cron=root/'crontab'
            cron.write_text('#!/bin/sh\nif [ "$1" = -l ]; then cat '+str(state)+'; else cat > '+str(state)+'; fi\n');cron.chmod(0o700)
            args=['host_schedule.py','configure','--method','python','--home',str(home),'--client',str(client),'--name','sample','--origin','https://relay.test']
            with patch.object(sys,'platform','linux'),patch.dict(os.environ,{'PATH':str(root)+':'+os.environ['PATH']}):
                for cadence in (5,1,15,15,0):
                    with patch.object(sys,'argv',args+['--minutes',str(cadence)]):
                        result=h.main()
                    self.assertTrue(result['verified_crontab'])
                    self.assertTrue(result['first_check']['ok'])
                    self.assertEqual(state.read_text().count('# muninn-inbox:'),bool(cadence))
                    self.assertIn('7 * * * * echo unrelated',state.read_text())
                    if cadence:self.assertIn('*/'+str(cadence),state.read_text())
                    self.assertNotIn('other.relay.test',json.dumps(result))
                    self.assertIn('last_success',json.loads(next(home.glob('.muninn-check-*.json')).read_text()))
                # Failure is not success: existing last success survives.
                client.write_text('#!/bin/sh\nexit 1\n');client.chmod(0o700)
                with patch.object(sys,'argv',[args[0],'run']+args[2:]),self.assertRaises(RuntimeError):h.main()
                check=json.loads(next(home.glob('.muninn-check-*.json')).read_text())
                self.assertFalse(check['ok']);self.assertIsNotNone(check['last_success'])
    def test_remove_only_exact_device_even_after_local_purge(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);root.chmod(0o700)
            a=root/'a';b=root/'b'
            a.mkdir(mode=0o700);b.mkdir(mode=0o700)
            state=root/'crontab.txt'
            key_a=h.device_key('python',a,'sample','https://relay.test')
            key_b=h.device_key('python',b,'other','https://relay.test')
            line_a=h.cron_line(5,['echo','a'],key_a)
            line_b=h.cron_line(15,['echo','b'],key_b)
            state.write_text(line_a+'\n'+line_b+'\n')
            cron=root/'crontab'
            cron.write_text('#!/bin/sh\nif [ "$1" = -l ]; then cat '+str(state)+'; else cat > '+str(state)+'; fi\n')
            cron.chmod(0o700)
            args=['host_schedule.py','remove','--method','python','--home',str(a),'--name','sample','--origin','https://relay.test']
            with patch.object(sys,'platform','linux'),patch.dict(os.environ,{'PATH':str(root)+':'+os.environ['PATH']}):
                with patch.object(sys,'argv',args),patch.object(h,'check_once',side_effect=AssertionError('must not poll removed device')):
                    self.assertEqual(h.main()['removed_jobs'],1)
                    self.assertEqual(h.main()['removed_jobs'],0)
                    self.assertEqual(state.read_text(),line_b+'\n')
    def test_cron_args_and_duplicate_tag(self):
        key=h.device_key('node',Path('/private/example'),'sample')
        for bad in ('a\nb','a%b','a\rb'):
            with self.assertRaises(ValueError):h.cron_line(5,[bad],key)
        line=h.cron_line(15,['/usr/bin/python3','/path with spaces/script.py'],key)
        self.assertEqual(h.replace_job(line+'\n'+line+'\n',key,line).count('# muninn-inbox:'),1)
        self.assertEqual(h.replace_job(line+'\n',key,None),'')


class Inbox(IndependentDevices):
    def test_metadata_only_and_no_auto_response(self):
        a,b,c=self.a,self.b,self.c
        self.confirm(a,b,self.request(b,a))
        a.owner_contacts();b.owner_contacts()
        action(b,'reply-policy',[a.address,'auto'])
        sent=a.send(b.address,'MUNINN PING')['accepted']
        check=action(b,'inbox-check',[])
        self.assertIn({'peer':a.address,'mid':sent,'reply_to':None},check['messages'])
        self.assertNotIn('MUNINN PING',json.dumps(check))
        self.assertEqual(a.status(sent)['status'],'acknowledged')
        self.assertEqual(b.outbox(),[])
        self.assertEqual(action(b,'reply-policy',[a.address,'status'])['mode'],'auto')
        self.assertEqual(action(b,'inbox-check',[])['messages'],check['messages'])
        self.assertEqual(action(c,'inbox-check',[])['messages'],[])
