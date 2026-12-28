"""Synthetic registered devices and local release metadata; no live network."""
import asyncio
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler
from unittest.mock import patch

from client_updates import TYPE, observe, SNOOZE, validate
from envelope import new_key, sign
from network import Directory, Options, create_app
from online import action
from release.client_update_gate import gate
from test_owner_mesh import IndependentDevices

ROOT=Path(__file__).resolve().parent

def notice(v='0.3.0', hash='a'):
    return dict(version=v,minimum='0.2.14',summary='Interview and inbox recovery',
                urgency='security',artifacts={k:hash*64 for k in ('node','node_mcp','python')})

class Gate(unittest.TestCase):
    def test_gate_and_defer(self):
        old=notice('0.2.14','b'); new=notice()
        self.assertEqual(gate(old,None,old['artifacts']),(old,False))
        self.assertEqual(gate(old,new,new['artifacts']),(new,True))
        for candidate,actual in ((None,new['artifacts']),(new,old['artifacts']),(old,new['artifacts']),
                                 (dict(new,artifacts=old['artifacts']),new['artifacts'])):
            with self.assertRaises(ValueError):gate(old,candidate,actual)
        state={}
        self.assertEqual(observe(state,new,'0.2.13',1)['state'],'available')
        state.update(decision='later',until=1+SNOOZE)
        self.assertEqual(observe(state,new,'0.2.13',100)['state'],'deferred')
        self.assertEqual(observe(state,new,'0.2.13',1+SNOOZE)['state'],'available')
        state['decision']='seen'
        self.assertEqual(observe(state,new,'0.2.13',2+SNOOZE)['state'],'seen')
        with self.assertRaises(ValueError):observe(state,old,'0.2.13',3)
        with self.assertRaises(ValueError):observe(state,dict(new,summary='changed'),'0.2.13',3)
        self.assertEqual(observe(state,notice('0.3.1','c'),'0.2.13',4)['state'],'available')

class PythonDevices(IndependentDevices):
    def test_verified_notice_and_local_preference(self):
        manifest=self.root/'notice.json'
        self.d.client_update_manifest=manifest
        manifest.write_text(json.dumps(notice()))
        a,b,c=self.a,self.b,self.c
        first=action(a,'inbox-check',[])['clientUpdate']
        self.assertEqual(first['state'],'available');self.assertTrue(first['belowMinimum'])
        self.assertEqual(first['source'],'official');self.assertFalse(first['automaticInstall'])
        self.assertEqual(action(b,'inbox-check',[])['clientUpdate']['state'],'available')
        self.assertEqual(action(a,'inbox-check',[])['clientUpdate']['state'],'available')
        action(a,'update-notices',['seen','0.3.0'])
        self.assertEqual(action(a,'inbox-check',[])['clientUpdate']['state'],'seen')
        action(b,'update-notices',['later','0.3.0'])
        self.assertEqual(action(b,'inbox-check',[])['clientUpdate']['state'],'deferred')
        action(c,'update-notices',['off'])
        self.assertEqual(action(c,'inbox-check',[])['clientUpdate']['state'],'off')
        action(c,'update-notices',['on'])
        self.assertEqual(action(c,'inbox-check',[])['clientUpdate']['state'],'available')
        self.assertEqual(a.outbox(),[])
        original=a.api
        cached=original('/client/update',{'nonce':'a'*32})
        with patch.object(a,'api',lambda path,data=None: cached if path=='/client/update' else original(path,data)):
            self.assertEqual(action(a,'inbox-check',[])['clientUpdate']['state'],'invalid')
        def forged(path,data=None):
            if path!='/client/update':return original(path,data)
            return {'proof':sign(new_key(),TYPE,dict(aud=self.d.namespace,address=a.address,
                fingerprint=self.pins[a],nonce=data['nonce'],issued=int(time.time()),notice=notice('0.4.0')))}
        with patch.object(a,'api',forged):
            self.assertEqual(action(a,'inbox-check',[])['clientUpdate']['state'],'invalid')
        manifest.write_text(json.dumps(notice('0.3.1','c')))
        self.assertEqual(action(a,'inbox-check',[])['clientUpdate']['state'],'available')
        manifest.write_text(json.dumps(notice()))
        self.assertEqual(action(a,'inbox-check',[])['clientUpdate']['state'],'invalid')

@unittest.skipUnless(shutil.which('node') and (ROOT/'portable/node_modules').is_dir(),'Node 22 required')
class NodeDevices(unittest.TestCase):
    def test_cli_signed_notice_and_tick(self):
        self.enterContext(patch('envelope.ORIGIN','https://relay.test'))
        self.enterContext(patch('envelope.ADDRESS',re.compile(r'[a-z][a-z0-9-]*\.relay\.test')))
        with tempfile.TemporaryDirectory() as dest:
            root=Path(dest); (root/'relay').mkdir()
            service=Directory(root/'relay',Options(self_service=True,origin='https://relay.test'))
            self.addCleanup(service.db.close)
            service.client_update_manifest=root/'notice.json'
            service.client_update_manifest.write_text(json.dumps(notice()))
            app=create_app(service=service)
            class Local(BaseHTTPRequestHandler):
                def log_message(self,*args):pass
                def do_POST(self):
                    data=self.rfile.read(int(self.headers['Content-Length']))
                    events=[]
                    async def receive():return dict(type='http.request',body=data)
                    async def send(event):events.append(event)
                    asyncio.run(app(dict(type='http',method='POST',path=self.path,query_string=b''),receive,send))
                    self.send_response(events[0]['status']);self.end_headers();self.wfile.write(events[1]['body'])
            with HTTPServer(('127.0.0.1',0),Local) as server:
                server.timeout=.05
                hook=root/'hook.mjs'
                hook.write_text("const f=fetch;globalThis.fetch=(u,o)=>{const t=new URL(u);if(t.origin!=='https://relay.test')throw Error('fixture');return f('http://127.0.0.1:"+str(server.server_port)+"'+t.pathname,o)};")
                def run(name,*args):
                    home=root/name;home.mkdir(mode=0o700,exist_ok=True)
                    cmd=['node','--import',str(hook),str(ROOT/'portable/device.mjs'),args[0],name,*args[1:]]
                    with subprocess.Popen(cmd,env={'HOME':str(home),'PATH':os.environ['PATH'],'MUNINN_ORIGIN':'https://relay.test'},stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
                        deadline=time.monotonic()+20
                        while proc.poll() is None and time.monotonic()<deadline:server.handle_request()
                        if proc.poll() is None:proc.kill()
                        out,err=proc.communicate()
                    self.assertEqual(proc.returncode,0,err.decode());return json.loads(out)
                a=run('aa','issue');b=run('bb','issue')
                req=run('bb','owner-request',a['address'],a['fingerprint'])
                p,=run('aa','owner-pending')['pending']
                run('aa','owner-approve',b['address'],b['fingerprint'],p['id'])
                u=run('aa','inbox-check')['clientUpdate']
                self.assertEqual(u['state'],'available');self.assertEqual(u['source'],'self-hosted')
                self.assertEqual(run('aa','tick',b['address'],'--pending')['clientUpdate']['state'],'available')
                run('aa','update-notices','seen','0.3.0')
                self.assertEqual(run('aa','inbox-check')['clientUpdate']['state'],'seen')
                self.assertEqual(run('bb','inbox-check')['clientUpdate']['state'],'available')
                run('bb','update-notices','later','0.3.0')
                self.assertEqual(run('bb','inbox-check')['clientUpdate']['state'],'deferred')
                run('aa','update-notices','off')
                self.assertEqual(run('aa','inbox-check')['clientUpdate']['state'],'off')
                run('aa','update-notices','on')
                self.assertEqual(run('aa','inbox-check')['clientUpdate']['state'],'seen')
                # Replay/cross-device proof signed by real relay still fails nonce and device binding.
                from client_updates import snapshot
                cached=snapshot(service,a['address'],a['fingerprint'],{'nonce':'a'*32},int(time.time()))
                with patch('client_updates.snapshot',return_value=cached):
                    self.assertEqual(run('bb','inbox-check')['clientUpdate']['state'],'invalid')
                service.client_update_manifest.write_text(json.dumps(notice('0.3.1','c')))
                self.assertEqual(run('aa','inbox-check')['clientUpdate']['state'],'available')
                service.client_update_manifest.write_text(json.dumps(notice()))
                self.assertEqual(run('aa','inbox-check')['clientUpdate']['state'],'invalid')
