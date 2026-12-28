"""Optional local Node CLI integration; all network requests use isolated fixture."""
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

ROOT=Path(__file__).resolve().parent


@unittest.skipUnless(shutil.which('node') and (ROOT/'portable/node_modules').is_dir(), 'Node 22 and npm ci required')
class PortablePending(unittest.TestCase):
    def test_local_cli_and_mcp_management(self):
        with tempfile.TemporaryDirectory() as dest:
            root=Path(dest)
            (root/'relay').mkdir()
            relay=Directory(root/'relay',Options(self_service=True))
            self.addCleanup(relay.db.close)
            app=create_app(service=relay)

            class Local(BaseHTTPRequestHandler):
                def log_message(self,*args): pass
                def do_POST(self):
                    data=self.rfile.read(int(self.headers['Content-Length']))
                    events=[]
                    async def receive(): return dict(type='http.request',body=data)
                    async def send(event): events.append(event)
                    asyncio.run(app(dict(type='http',method='POST',path=self.path,query_string=b''),receive,send))
                    self.send_response(events[0]['status']); self.end_headers(); self.wfile.write(events[1]['body'])
            with HTTPServer(('127.0.0.1',0),Local) as server:
                server.timeout=.05
                hook=root/'local.mjs'
                hook.write_text("const f=fetch;globalThis.fetch=(u,o)=>{const t=new URL(u);if(t.origin!=='https://muninn.pew-pew.xyz')throw Error('fixture only');return f('http://127.0.0.1:"+str(server.server_port)+"'+t.pathname,o)};")
                def run(name, *args, fail=False, evaluate=None, stdin=None):
                    home=root/name; home.mkdir(mode=0o700,exist_ok=True)
                    cmd=['node','--import',str(hook)]
                    if evaluate is None: cmd += [str(ROOT/'portable/device.mjs'),args[0],name,*args[1:]]
                    else: cmd += ['--input-type=module','-e',evaluate]
                    env={'HOME':str(home),'PATH':os.environ['PATH']}
                    with subprocess.Popen(cmd,env=env,stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
                        if stdin is not None:
                            proc.stdin.write(stdin.encode());proc.stdin.close();proc.stdin=None
                        deadline=time.monotonic()+20
                        while proc.poll() is None and time.monotonic()<deadline: server.handle_request()
                        if proc.poll() is None: proc.kill()
                        out,err=proc.communicate()
                    if fail:
                        self.assertNotEqual(proc.returncode,0); return
                    self.assertEqual(proc.returncode,0,err.decode())
                    return json.loads(out)
                a=run('aa','issue'); b=run('bb','issue'); c=run('cc','issue')
                request=run('bb','owner-request',a['address'],a['fingerprint'])
                self.assertEqual(run('cc','owner-pending')['pending'],[])
                row,=run('aa','owner-pending')['pending']
                self.assertNotIn(request['ref'],str(row)); self.assertEqual(row['fingerprint'],b['fingerprint'])
                self.assertEqual(run('aa','owner-notify')['notifications'],[row])
                self.assertEqual(run('aa','owner-notify')['notifications'],[])
                run('cc','owner-approve',b['address'],b['fingerprint'],row['id'],fail=True)
                run('aa','owner-approve',b['address'],c['fingerprint'],row['id'],fail=True)
                source=(ROOT/'portable/device.mjs').as_uri()
                result=run('aa',evaluate=f"import {{consoleRequest}} from {json.dumps(source)};console.log(JSON.stringify(await consoleRequest('aa',{{page:'owner_pending',pollSeconds:45}})))")
                self.assertEqual(result['pollSeconds'],45); self.assertEqual(result['pending'],[row])
                result=run('aa',evaluate=f"import {{consoleRequest}} from {json.dumps(source)};console.log(JSON.stringify(await consoleRequest('aa',{{page:'owner_pending',decision:{json.dumps(dict(id=row['id'],address=b['address'],fingerprint=b['fingerprint'],action='approve'))}}})))")
                self.assertEqual(result['pending'],[])
                self.assertEqual(run('aa','contacts')['owner'],[b['address']]); self.assertEqual(run('bb','contacts')['owner'],[a['address']])
                run('aa','owner-approve',b['address'],b['fingerprint'],row['id'],fail=True)
                run('cc','owner-request',a['address'],a['fingerprint']); row,=run('aa','owner-pending')['pending']
                run('aa','owner-reject',c['address'],c['fingerprint'],row['id'])
                self.assertEqual(run('cc','contacts')['owner'],[])
                self.assertEqual(run('aa','owner-pending')['pending'],[])
                run('aa','username','example-team')
                intent=run('aa','owner-intent-create','example-team','dd')['invitation']
                self.assertNotIn(intent['token'],json.dumps(run('aa','owner-intent-list')))
                dd=run('dd','issue')
                run('cc','owner-intent-claim',a['address'],a['fingerprint'],stdin=intent['token'],fail=True)
                claim=run('dd','owner-intent-claim',a['address'],a['fingerprint'],stdin=intent['token'])
                self.assertEqual(claim['state'],'pending')
                self.assertEqual(run('dd','contacts')['owner'],[])
                run('dd','owner-intent-claim',a['address'],a['fingerprint'],stdin=intent['token'],fail=True)
                row,=run('aa','owner-pending')['pending']
                self.assertEqual(row['fingerprint'],dd['fingerprint'])
                self.assertEqual(row['expires'],intent['expires'])
                run('aa','owner-approve',dd['address'],dd['fingerprint'],row['id'])
                self.assertEqual(run('dd','username')['username'],'example-team')
                self.assertIn(dd['address'],run('aa','contacts')['owner'])
                # P2 uses the same real CLI/device plus the local MCP entrypoint.
                guest=run('dd','connection-progress')
                self.assertEqual(guest['state'],'verified')
                self.assertEqual(guest['pairs'][0]['state'],'approved')
                self.assertTrue(next(r for r in guest['roster'] if r['peer']==a['address'])['connected'])
                self.assertFalse(next(r for r in guest['roster'] if r['peer']==a['address'])['roundTrip'])
                test=run('dd','connection-probe',a['address'],'send')
                self.assertFalse(next(r for r in test['roster'] if r['peer']==a['address'])['roundTrip'])
                messages=run('aa','inbox',dd['address'])['messages']
                ping=messages[-1]['mid']
                self.assertEqual(run('aa','read',dd['address'],ping)['text'],'MUNINN PING')
                wrong=run('aa','reply',dd['address'],ping,stdin='wrong reply')['sent']
                unrelated=run('aa','send',dd['address'],stdin='unrelated message')['sent']
                pending=run('dd','connection-probe',a['address'],'check')
                self.assertFalse(next(r for r in pending['roster'] if r['peer']==a['address'])['roundTrip'])
                self.assertEqual(run('aa','status',dd['address'],wrong)['status'],'waiting')
                self.assertEqual(run('aa','status',dd['address'],unrelated)['status'],'waiting')
                run('aa','reply',dd['address'],ping,stdin='MUNINN PONG')
                receipt=run('dd','connection-probe',a['address'],'check')
                self.assertTrue(next(r for r in receipt['roster'] if r['peer']==a['address'])['roundTrip'])
                self.assertEqual(run('aa','status',dd['address'],wrong)['status'],'waiting')
                self.assertEqual(run('aa','status',dd['address'],unrelated)['status'],'waiting')
                result=run('dd',evaluate=f"import {{consoleRequest}} from {json.dumps(source)};console.log(JSON.stringify(await consoleRequest('dd',{{page:'connection_progress',pollSeconds:45}})))")
                self.assertEqual(result['pollSeconds'],45)
                self.assertTrue(next(r for r in result['roster'] if r['peer']==a['address'])['roundTrip'])

                # The host pickup checks accepted peers without replying or marking done.
                run('dd','reply-policy',a['address'],'auto')
                msg=run('aa','send',dd['address'],stdin='MUNINN PING')['sent']
                check=run('dd','inbox-check')
                keys={(r['peer'],r['mid']) for r in check['messages']}
                self.assertIn((a['address'],msg),keys)
                self.assertNotIn('MUNINN PING',json.dumps(check))
                self.assertEqual(run('aa','status',dd['address'],msg)['status'],'acknowledged')
                self.assertEqual(run('aa','status',dd['address'],msg)['responses'],[])
                same=run('dd',evaluate=f"import {{consoleRequest}} from {json.dumps(source)};console.log(JSON.stringify(await consoleRequest('dd',{{page:'inbox_check'}})))")
                self.assertIn((a['address'],msg),{(r['peer'],r['mid']) for r in same['messages']})
                self.assertFalse(next(r for r in same['messages'] if r['mid']==msg)['read'])
                # A real configured stdio transport (same synthetic HOME, exact existing name)
                # performs actual connection, owner-pending and pickup reads.
                sdk=ROOT/'mcp_apps/node_modules/@modelcontextprotocol/sdk/dist/esm/client'
                stdio_server=ROOT/'mcp_apps/server.mjs'
                code=(
                    f"import {{Client}} from {json.dumps((sdk/'index.js').as_uri())};"
                    f"import {{StdioClientTransport}} from {json.dumps((sdk/'stdio.js').as_uri())};"
                    f"const transport=new StdioClientTransport({{command:process.execPath,args:['--import',{json.dumps(str(hook))},{json.dumps(str(stdio_server))}],env:{{HOME:process.env.HOME,PATH:process.env.PATH,MUNINN_NAME:'dd'}}}});"
                    "const client=new Client({name:'fixture-host',version:'1'});await client.connect(transport);"
                    "const results=[];for(const name of ['muninn_connections','muninn_owner_pending','muninn_inbox_check'])results.push(await client.callTool({name,arguments:{}}));"
                    "await client.close();console.log(JSON.stringify(results));"
                )
                results=run('dd',evaluate=code)
                self.assertTrue(all(not r.get('isError') for r in results),results)
                self.assertEqual(results[0]['structuredContent']['address'],dd['address'])
                self.assertEqual(results[1]['structuredContent']['address'],dd['address'])
                self.assertIn((a['address'],msg),{(r['peer'],r['mid']) for r in results[2]['structuredContent']['messages']})

                # Actual Node CLI and stdio exercise exact self/group device removal.
                run('cc','unregister-preview',b['address'],b['fingerprint'],fail=True)
                preview=run('aa','unregister-preview',b['address'],b['fingerprint'])
                run('aa','unregister',b['address'],b['fingerprint'],preview['intent'],'WRONG',fail=True)
                result=run('aa','unregister',b['address'],b['fingerprint'],preview['intent'],'UNREGISTER')
                self.assertTrue(result['unregistered'])
                run('bb','username',fail=True)
                self.assertNotIn(b['address'],[r['address'] for r in run('dd','contacts')['contacts']])
                self.assertNotIn(b['address'],run('aa','contacts')['owner'])
                run('aa','unregister',b['address'],b['fingerprint'],preview['intent'],'UNREGISTER',fail=True)
                # Self preview and confirmation in the same local MCP stdio transport.
                code=(code[:code.index('const results=[];')]+
                    "const list=await client.callTool({name:'muninn_device_unregister',arguments:{}});"
                    "const self=list.structuredContent.devices.find(d=>d.self);"
                    "const preview=await client.callTool({name:'muninn_device_unregister',arguments:{target:self.address,pin:self.fingerprint}});"
                    "const p=preview.structuredContent;"
                    "const result=await client.callTool({name:'muninn_device_unregister',arguments:{target:p.address,pin:p.fingerprint,intent:p.intent,confirm:'UNREGISTER',purgeLocal:true}});"
                    "await client.close();console.log(JSON.stringify(result));")
                removed=run('dd',evaluate=code)
                self.assertFalse(removed.get('isError'),removed)
                self.assertTrue(removed['structuredContent']['unregistered'])
                self.assertFalse((root/'dd'/'.muninn-portable'/'device.bin').exists())
                self.assertFalse((root/'dd'/'.muninn-portable'/'local.key').exists())
                fresh=run('dd','issue')
                self.assertNotEqual(fresh['fingerprint'],dd['fingerprint'])
                self.assertEqual(fresh['address'],dd['address'])
