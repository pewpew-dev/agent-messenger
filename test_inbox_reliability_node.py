"""Actual concurrent Node CLI calls with an isolated synthetic relay."""
import asyncio
import json
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

from network import Directory, Options, create_app

ROOT = Path(__file__).resolve().parent
CLIENT = Path(os.environ.get('MUNINN_TEST_CLIENT', ROOT/'portable/device.mjs'))
LEGACY = os.environ.get('MUNINN_TEST_LEGACY_CLIENT')


@unittest.skipUnless(shutil.which('node') and (CLIENT.parent/'node_modules').is_dir(),
                     'Node 22 and npm ci required')
class InboxReliability(unittest.TestCase):
    def test_nonconsuming_new_and_overlapping_peers(self):
        with tempfile.TemporaryDirectory() as dest:
            root = Path(dest)
            (root/'relay').mkdir()
            relay = Directory(root/'relay', Options(self_service=True))
            self.addCleanup(relay.db.close)
            app = create_app(service=relay)

            class Local(BaseHTTPRequestHandler):
                def log_message(self,*args): pass
                def do_POST(self):
                    data = self.rfile.read(int(self.headers['Content-Length']))
                    events = []
                    async def receive(): return dict(type='http.request',body=data)
                    async def send(event): events.append(event)
                    asyncio.run(app(dict(type='http',method='POST',path=self.path,query_string=b''),receive,send))
                    self.send_response(events[0]['status'])
                    self.end_headers()
                    self.wfile.write(events[1]['body'])

            with HTTPServer(('127.0.0.1',0),Local) as server:
                server.timeout = .03
                hook=root/'hook.mjs'
                # Delay after lock acquisition for deterministic process overlap,
                # with no external network or live credentials.
                hook.write_text("const f=fetch;globalThis.fetch=async(u,o)=>{const t=new URL(u);"
                    "if(t.origin!=='https://muninn.pew-pew.xyz')throw Error('fixture only');"
                    "if(process.env.SLOW_INBOX==='1'&&t.pathname==='/inbox')await new Promise(r=>setTimeout(r,500));"
                    "return f('http://127.0.0.1:"+str(server.server_port)+"'+t.pathname,o)};")
                def launch(name, *args, stdin=None, slow=False, client=CLIENT):
                    home=root/name
                    home.mkdir(mode=0o700,exist_ok=True)
                    proc=subprocess.Popen(['node','--import',str(hook),str(client),args[0],name,*args[1:]],
                        env={'HOME':str(home),'PATH':os.environ['PATH'],'SLOW_INBOX':str(int(slow))},
                        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                    if stdin is not None:
                        proc.stdin.write(stdin.encode())
                        proc.stdin.close()
                        proc.stdin=None
                    return proc

                def collect(*procs):
                    deadline=time.monotonic()+35
                    while any(p.poll() is None for p in procs) and time.monotonic()<deadline:
                        server.handle_request()
                    results=[]
                    for p in procs:
                        if p.poll() is None: p.kill()
                        out,err=p.communicate()
                        self.assertEqual(p.returncode,0,err.decode())
                        results.append(json.loads(out))
                    return results

                def run(name,*args,**kwargs): return collect(launch(name,*args,**kwargs))[0]

                a=run('aa','issue'); b=run('bb','issue'); c=run('cc','issue')
                for name in ('bb','cc'):
                    run(name,'owner-request',a['address'],a['fingerprint'])
                    row,=run('aa','owner-pending')['pending']
                    run('aa','owner-approve',row['address'],row['fingerprint'],row['id'])
                run('aa','contacts')
                a_address,b_address,c_address = (x['address'] for x in (a,b,c))
                first=run('bb','send',a_address,stdin='one synthetic request')['sent']
                # Old --new silently skipped already synced but unread history
                # on first use. Recover this pre-existing, unfinished row.
                self.assertEqual(run('aa','inbox',b_address,'--pending')['messages'][0]['mid'],first)
                self.assertEqual([r['mid'] for r in run('aa','inbox',b_address,'--new')['messages']],[first])
                self.assertEqual(run('aa','tick',b_address,'--new')['unhandled'],[first])
                run('aa','read',b_address,first)
                self.assertEqual(run('aa','inbox',b_address,'--unread')['messages'],[])
                # Even a worker that read then crashed before reporting can retry.
                self.assertEqual(run('aa','tick',b_address,'--new')['unhandled'],[first])
                run('aa','done',b_address,first)
                self.assertEqual(run('aa','inbox',b_address,'--new')['messages'],[])
                # On the Node CLI, reply_to already is a reference, not a
                # deduplication key. Distinct outgoing replies need fresh
                # keys, and an exact keyed retry must not create a new MID.
                keyed=run('aa','reply',b_address,first,'reply-one',stdin='manual reply 1')['sent']
                self.assertEqual(run('aa','reply',b_address,first,'reply-one',stdin='manual reply 1')['sent'],keyed)
                followup=run('aa','reply',b_address,first,'reply-two',stdin='manual reply 2')['sent']
                unkeyed=run('aa','reply',b_address,first,stdin='manual reply 2')['sent']
                self.assertEqual(len({keyed,followup,unkeyed}),3)
                conflict=launch('aa','reply',b_address,first,'reply-one',stdin='changed payload')
                deadline=time.monotonic()+35
                while conflict.poll() is None and time.monotonic()<deadline:
                    server.handle_request()
                if conflict.poll() is None: conflict.kill()
                out,err=conflict.communicate()
                self.assertNotEqual(conflict.returncode,0)
                self.assertIn('KEY already used for different message',err.decode())
                self.assertEqual(set(run('bb','status',a_address,first)['responses']),{keyed,followup,unkeyed})
                for mid,text in [(keyed,'manual reply 1'),(followup,'manual reply 2'),(unkeyed,'manual reply 2')]:
                    received=run('bb','read',a_address,mid)
                    self.assertEqual((received['reply_to'],received['text']),(first,text))
                    self.assertEqual(run('aa','status',b_address,mid)['delivery'],'received')
                run('aa','retry',b_address,keyed)
                self.assertEqual(set(run('bb','status',a_address,first)['responses']),{keyed,followup,unkeyed})
                # Reading the three manual replies does not clear --pending.
                for mid in (keyed,followup,unkeyed):
                    run('bb','done',a_address,mid)
                self.assertEqual(run('bb','inbox',a_address,'--pending')['messages'],[])
                second=run('bb','send',a_address,stdin='second synthetic request')['sent']
                third=run('cc','send',a_address,stdin='third synthetic request')['sent']
                if LEGACY:
                    # Exact old build consumes a newly synced arrival before
                    # its report succeeds. Upgrade must recover that same MID.
                    old1=run('aa','inbox',c_address,'--new',client=LEGACY)
                    self.assertEqual([m['mid'] for m in old1['messages']],[third])
                    old2=run('aa','inbox',c_address,'--new',client=LEGACY)
                    self.assertEqual(old2['messages'],[])
                    self.assertEqual(run('aa','tick',c_address,'--new')['unhandled'],[third])
                # Independent OS processes, same HOME, exact same peer.
                p=launch('aa','inbox',b_address,'--new',slow=True)
                q=launch('aa','inbox',b_address,'--new',slow=True)
                for r in collect(p,q):
                    self.assertEqual([m['mid'] for m in r['messages']],[second])
                    self.assertFalse(r['messages'][0]['read'])
                    self.assertFalse(r['messages'][0]['done'])
                # Different peer still shares the same encrypted device file.
                p=launch('aa','tick',b_address,'--new',slow=True)
                q=launch('aa','tick',c_address,'--new',slow=True)
                r1,r2=collect(p,q)
                self.assertEqual(r1['unhandled'],[second])
                self.assertEqual(r2['unhandled'],[third])
                # Discard output from both calls, restart and retrieve again.
                self.assertEqual(run('aa','tick',b_address,'--new')['unhandled'],[second])
                self.assertEqual(run('aa','tick',c_address,'--new')['unhandled'],[third])
                self.assertEqual([r['mid'] for r in run('aa','inbox',b_address,'--since',first)['messages']],[second])
                run('aa','done',b_address,second)
                self.assertEqual(run('aa','tick',b_address,'--new')['unhandled'],[])
                self.assertEqual(run('aa','tick',c_address,'--new')['unhandled'],[third])
                # Metadata-only scheduler's queue still sees the other peer.
                mids={r['mid'] for r in run('aa','inbox-check')['messages']}
                self.assertEqual(mids,{third})
                # Interleaved requesters: task-result does not accept a PEER.
                rd=run('aa','read',b_address,second)
                self.assertEqual((rd['sender'],rd['recipient'],rd['senderFingerprint']),
                                 (b_address,a_address,b['fingerprint']))
                run('aa','read',c_address,third)
                key='1'*32
                result=run('aa','task-result',second,key,stdin='synthetic result B only')
                self.assertEqual((result['recipient'],result['recipientFingerprint'],result['reply_to']),
                                 (b_address,b['fingerprint'],second))
                self.assertEqual(run('aa','task-result',second,key,stdin='synthetic result B only'),result)
                self.assertEqual(run('cc','inbox',a_address,'--pending')['messages'],[])
                received,=run('bb','inbox',a_address,'--pending')['messages']
                self.assertEqual(received['reply_to'],second)
                def fails(*args,stdin='must not send'):
                    proc=launch('aa',*args,stdin=stdin)
                    deadline=time.monotonic()+20
                    while proc.poll() is None and time.monotonic()<deadline: server.handle_request()
                    if proc.poll() is None: proc.kill()
                    out,err=proc.communicate()
                    self.assertNotEqual(proc.returncode,0,(out,err))
                fails('task-result','0'*32,'2'*32)
                fails('reply',c_address,second,'wrong-peer')
                fails('task-result',second,'3'*32,c_address)
                fails('task-result',second,key,stdin='changed text')
                fails('task-result',third,key)
                # A diagnostic reply is not an initial task.
                diagnostic=run('aa','send',c_address,stdin='diagnostic request')['sent']
                run('cc','inbox',a_address)
                response=run('cc','reply',a_address,diagnostic,stdin='diagnostic reply')['sent']
                run('aa','inbox',c_address)
                fails('task-result',response,'4'*32)
                run('aa','done',c_address,response)
                self.assertEqual(run('bb','inbox',a_address,'--pending')['messages'][0]['mid'],result['sent'])
                file=root/'synthetic-result.txt'
                file.write_text('synthetic file content')
                attached=run('aa','task-result',second,'5'*32,'--file',str(file),stdin='synthetic file result')
                self.assertEqual(attached['recipient'],b_address)
                received=[m for m in run('bb','inbox',a_address,'--pending')['messages'] if m['mid']==attached['sent']]
                self.assertEqual(len(received),1)
                self.assertEqual(received[0]['reply_to'],second)
                self.assertEqual(received[0]['attachment']['name'],file.name)
                self.assertNotIn(attached['sent'],[m['mid'] for m in run('cc','inbox',a_address)['messages']])
