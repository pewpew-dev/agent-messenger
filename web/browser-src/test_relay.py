"""Disposable local synthetic relay for browser session integration test only."""
import asyncio
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch
from network import Directory, Options, create_app
from online import Online, provision
from owner_console import Console
from envelope import DOMAIN, parse, public, verified
from network import TYPE

def main():
    os.umask(0o077)
    os.environ["MUNINN_DEVICE_KEY"]=secrets.token_hex(32)
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        relay=Directory(root,Options())
        real_time=time.time
        offset=0
        time.time=lambda:real_time()+offset
        def post(route,packet):
            if route=='/v1/resolve':return relay.intros.resolve(packet,int(time.time()))
            if route=='/v1/hello':return relay.handshake.begin(packet)
            assert route=='/v1/rpc';return relay.dispatch(packet)
        with patch.object(Online,'post',staticmethod(post)):
            provision(root,'test-sponsor'+DOMAIN)
            sponsor=Online(root)
            pin=sponsor.enroll()['fingerprint'];relay.approve(pin)
            relay.options=Options(sponsors=(pin,),session_owners=(pin,))
            console=Console(sponsor);invite=console.create('session')
            app=create_app(service=relay)
            fail=False
            drop=False
            class Local(BaseHTTPRequestHandler):
                def log_message(self,*args):pass
                def answer(self,status,data):
                    self.send_response(status);self.send_header('Content-Type','application/json');self.end_headers()
                    self.wfile.write(json.dumps(data).encode())
                def do_POST(self):
                    nonlocal offset,fail,drop
                    data=self.rfile.read(int(self.headers.get('Content-Length','0')))
                    if self.path.startswith('/fixture/'):
                        request=json.loads(data or b'{}')
                        try:
                            if self.path=='/fixture/setup':result=dict(invite=invite['url'],peer=sponsor.address,pin=pin,now=int(time.time()))
                            elif self.path=='/fixture/approve':
                                item,=[i for i in sponsor.api('/intro/list')['items'] if i['stage']=='pending']
                                assert item['fingerprint']==request['fingerprint']
                                console.approve(console.verify(item));result={'approved':True}
                            elif self.path=='/fixture/progress':result={'stages':[i['stage'] for i in console.state()['items']]}
                            elif self.path=='/fixture/send':
                                r=sponsor.send(request['peer'],request['text']);result=r
                            elif self.path=='/fixture/inbox':
                                sponsor.sync();result=sponsor.inbox()
                            elif self.path=='/fixture/status':result=sponsor.status(request['mid'])
                            elif self.path=='/fixture/advance':
                                offset+=int(request['seconds']);result={'now':int(time.time())}
                            elif self.path=='/fixture/fail':
                                fail=request['enabled'];result={'enabled':fail}
                            elif self.path=='/fixture/drop-renew':
                                drop=True;result={'enabled':True}
                            else:return self.answer(404,{})
                            return self.answer(200,result)
                        except Exception as e:
                            return self.answer(400,{'error':type(e).__name__,'message':str(e)})
                    if self.path=='/v1/rpc':
                        packet=json.loads(data);path=verified(parse(packet['proof'],TYPE),public(packet['key']))['path']
                        if fail:return self.answer(503,{'error':'synthetic_offline'})
                    else:path=''
                    events=[]
                    async def receive():return dict(type='http.request',body=data)
                    async def send(event):events.append(event)
                    asyncio.run(app(dict(type='http',method='POST',path=self.path,query_string=b''),receive,send))
                    if drop and path=='/session/renew' and events[0]['status']==200:
                        drop=False;return self.answer(503,{'error':'synthetic_response_lost'})
                    self.send_response(events[0]['status']);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(events[1]['body'])
            try:
                with HTTPServer(('0.0.0.0',int(os.environ.get('FIXTURE_PORT','8765'))),Local) as server:
                    print('fixture ready',flush=True);server.serve_forever()
            finally:sponsor.close();relay.db.close();time.time=real_time
if __name__=='__main__':main()
