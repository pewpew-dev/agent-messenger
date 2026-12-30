"""Disposable local-only delegation fixture, never shipped/hosted."""
import asyncio
import json
import os
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from network import Directory, Options, create_app


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        directory=Directory(Path(tmp),Options(self_service=True,bird_delegation=True))
        app=create_app(service=directory)
        class Local(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def answer(self,status,data):
                self.send_response(status);self.send_header('Content-Type','application/json');self.end_headers()
                self.wfile.write(json.dumps(data).encode())
            def do_POST(self):
                data=self.rfile.read(int(self.headers.get('Content-Length','0')))
                if self.path=='/fixture/bind':
                    try:
                        pins=json.loads(data);directory.bind_owner(pins)
                        return self.answer(200,{'bound':True})
                    except Exception as exc:
                        return self.answer(400,{'error':type(exc).__name__})
                if self.path=='/fixture/check':
                    try:
                        request=json.loads(data);needle=request['text'].encode()
                        rows=directory.db.execute('SELECT body FROM bird_messages WHERE sid=?',(request['sid'],)).fetchall() if 'sid' in request else directory.db.execute('SELECT body FROM bird_messages').fetchall()
                        return self.answer(200,dict(count=len(rows),ciphertexts=sum(bool(row[0]) for row in rows),plaintext=any(needle in row[0] for row in rows)))
                    except Exception as exc:
                        return self.answer(400,{'error':type(exc).__name__})
                if self.path!='/v1/rpc':return self.answer(404,{})
                events=[]
                async def receive():return dict(type='http.request',body=data)
                async def send(event):events.append(event)
                asyncio.run(app(dict(type='http',method='POST',path=self.path,query_string=b''),receive,send))
                self.send_response(events[0]['status']);self.send_header('Content-Type','application/json');self.end_headers()
                self.wfile.write(events[1]['body'])
        try:
            with HTTPServer(('0.0.0.0',8765),Local) as server:
                print('bird fixture ready',flush=True);server.serve_forever()
        finally:directory.db.close()
if __name__=='__main__':main()
