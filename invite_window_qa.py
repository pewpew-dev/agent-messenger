"""Use only disposable devices and a private database, even with --live assets."""
import asyncio, json, secrets, subprocess, sys, time
from pathlib import Path
from unittest.mock import patch
from test_invitations import Invitations
from envelope import sign
from network import Options, create_app, issue_request


def check():
    fixture = Invitations()
    try:
        fixture.setUp()
        fixture.personal()
        app = create_app(service=fixture.service)
        now = int(time.time())
        cases = []
        for kind in ('invite', 'session'):
            for age in (91, 599, 600, 601):
                with patch('time.time', return_value=now-age):
                    claim = dict(address=fixture.owner, key=fixture.host.export_public(as_dict=True),
                                 fingerprint=fixture.fp, kind=kind, aud=Options.origin,
                                 id=secrets.token_hex(16), exp=now-age+3600)
                    proof = sign(fixture.host, 'muninn-link+jws', claim)
                    packet = issue_request(fixture.owner, fixture.host, '/intro/create', {'proof':proof})
                    cases.append(dict(kind=kind, age=age, signature=packet['proof']))
        with subprocess.Popen(['node',str(Path(__file__).parent/'web/invite-window.cjs'),*sys.argv[1:]],
                              text=True,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as chrome:
            assert chrome.stdin is not None and chrome.stdout is not None
            print(json.dumps(dict(now=now,cases=cases)),file=chrome.stdin,flush=True)
            for line in chrome.stdout:
                if line.strip()=='done':
                    break
                events = []
                async def receive():
                    return dict(type='http.request',body=line.encode())
                async def send(event):
                    events.append(event)
                with patch('time.time', return_value=now):
                    asyncio.run(app(dict(type='http',path='/v1/rpc',method='POST',query_string=b''),receive,send))
                print(json.dumps(dict(status=events[0]['status'],body=json.loads(events[1]['body']))),file=chrome.stdin,flush=True)
            assert chrome.wait(timeout=10)==0
        assert fixture.service.db.execute('SELECT count(*) FROM links').fetchone()==(4,)
        assert fixture.service.db.execute('SELECT count(*) FROM username_invites').fetchone()==(0,)
    finally:
        fixture.doCleanups()

if __name__=='__main__':
    check()
