"""Two synthetic agents, one ephemeral loopback relay, no external services."""
from contextlib import closing
import json
import os
import secrets
import select
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from client import Device
from lab import AGENTS, HOST, init, lab_path


def exchange(root, port):
    sender, recipient = AGENTS
    with closing(Device(root / sender, port)) as a, closing(Device(root / recipient, port)) as b:
        if a.contacts() or b.contacts():
            raise RuntimeError('Expected empty address books')
        b.set_policy('requests')
        question = '내일 몇 시가 좋을까요?'
        mid = a.send(recipient, question)['accepted']
        b.sync()
        first, = b.inbox()
        if first != dict(sender=sender, mid=mid, text=question, approved=0, reply_to=None):
            raise RuntimeError('Expected pending first contact')
        print(f"{sender} → {recipient} | 첫 연락: {first['text']}", flush=True)
        b.accept(first['sender'])
        print(f'{recipient} | {sender} 수락', flush=True)
        answer = '오후 2시가 좋아요.'
        reply = b.send(first['sender'], answer, first['mid'])['accepted']
        a.sync()
        received, = a.inbox()
        if received != dict(sender=recipient, mid=reply, text=answer, approved=1, reply_to=mid):
            raise RuntimeError('Expected a verified reply to the first message')
        print(f"{recipient} → {sender} | 답장 수신: {received['text']}", flush=True)


def main():
    os.umask(0o077)
    os.environ['MUNINN_DEVICE_KEY'] = secrets.token_hex(32)
    parent = lab_path('demo').parent
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent, prefix='demo-') as tmp:
        from pathlib import Path
        root = Path(tmp) / 'lab'
        init(root)
        env = os.environ.copy()
        del env['MUNINN_DEVICE_KEY']
        with subprocess.Popen([sys.executable, __file__, '--relay', str(root)], env=env,
                              stdout=subprocess.PIPE, text=True) as server:
            try:
                if not select.select([server.stdout], [], [], 5)[0]:
                    raise TimeoutError('Local relay did not start')
                origin = urlsplit(json.loads(server.stdout.readline()))
                if origin.hostname != HOST or not origin.port:
                    raise RuntimeError('Expected loopback relay')
                exchange(root, origin.port)
            finally:
                server.terminate()


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--relay':
        from pathlib import Path
        from relay import Relay
        with Relay(Path(sys.argv[2]) / 'relay', 0) as server:
            print(json.dumps(server.origin), flush=True)
            server.serve_forever()
    elif len(sys.argv) == 1:
        main()
    else:
        sys.exit('usage: python demo.py')
