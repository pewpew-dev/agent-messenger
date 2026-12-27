"""Isolated pilot. Use with the verified portable CLI, not a real device."""
import asyncio
import json
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from network import Directory, Options, create_app

with tempfile.TemporaryDirectory() as dest:
    root = Path(dest)
    Directory(root, Options()).db.close()
    relay = Directory(root, Options(pilot_issuance=True))
    app = create_app(service=relay)
    class Local(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            data = self.rfile.read(int(self.headers['Content-Length']))
            assert b'MUNINN PING' not in data and b'MUNINN PONG' not in data
            events = []
            async def receive():
                return dict(type='http.request', body=data)
            async def send(event):
                events.append(event)
            asyncio.run(app(dict(type='http', method='POST', path=self.path, query_string=b''),receive,send))
            self.send_response(events[0]['status'])
            self.end_headers()
            self.wfile.write(events[1]['body'])

    with HTTPServer(('127.0.0.1',0),Local) as server:
        server.timeout = .05
        endpoint = f'http://127.0.0.1:{server.server_port}'
        hook = root/'local.mjs'
        hook.write_text("const f=fetch;globalThis.fetch=(u,o)=>f('"+endpoint+"'+new URL(u).pathname,o);")
        cmd = ['node', str(ROOT/'web/onboarding-flow.cjs'), endpoint, str(Path(sys.argv[1]).resolve()), str(hook)]
        with subprocess.Popen(cmd) as proc:
            try:
                end=time.monotonic()+120
                while proc.poll() is None:
                    assert time.monotonic()<end
                    server.handle_request()
                    if not relay.options.sponsors:
                        row=relay.db.execute("SELECT fp FROM enrollment WHERE name LIKE 'robin.%' AND card IS NOT NULL").fetchone()
                        if row:
                            relay.options=Options(pilot_issuance=True, sponsors=row, session_owners=row)
                assert proc.returncode==0
                assert relay.db.execute("SELECT count(*) FROM introductions WHERE stage='complete' AND body IS NULL").fetchone()==(2,)
                assert relay.db.execute('SELECT count(*) FROM username_invites').fetchone()==(1,)
                print('Two completed introductions, one regular debit, no retained intro bodies.')
            finally:
                if proc.poll() is None:
                    proc.kill()
                relay.db.close()
