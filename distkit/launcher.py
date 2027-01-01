"""Console entry point for the upstream flat-script CLI."""
from pathlib import Path
import runpy
import subprocess
import sys


def main():
    # Only dispatch fixed filenames; do not search the caller's working directory.
    package = Path(__file__).resolve().parent
    sys.path.insert(0, str(package))
    action = sys.argv[1] if len(sys.argv) > 1 else ''
    if action in ('--help', '-h'):
        print('usage: muninn connect NAME PEER_ADDRESS\n       muninn net COMMAND [ARGS...]')
        print('       muninn join-session NAME PEER_ADDRESS (session link on stdin)')
        print('       muninn join NAME PEER_ADDRESS (regular invitation on stdin)')
        print('       muninn net session-status | muninn net session-revoke ADDRESS PIN')
        print('       muninn net contacts [--counts] | muninn net owner-contacts')
        print('       muninn net username [USERNAME] | muninn net lookup USERNAME')
        print('       muninn net user-connect USERNAME/AGENT PIN (accept this peer only)')
        print('       send/reply also take USERNAME/AGENT for an accepted, pinned peer')
        print('       muninn net owner-request EXISTING_ADDRESS PIN (from the new permanent device)')
        print('       muninn net owner-confirm NEW_ADDRESS PIN REF (from the existing device within 10 min)')
        print('       muninn net owner-pending | muninn net owner-approve NEW_ADDRESS PIN ID | muninn net owner-reject NEW_ADDRESS PIN ID')
        print('       muninn net owner-intent-create USERNAME AGENT | owner-intent-list | owner-intent-cancel ID')
        print('       muninn net owner-intent-claim ANCHOR PIN (one-time token on private stdin)')
        print('       muninn net send ADDRESS [--key KEY] [--file PATH] | muninn net reply ADDRESS MID [--key KEY] [--file PATH]')
        print('       New reply = new MID. KEY: 32 lowercase hex, distinct per logical send; reuse only with identical content. Retry MID resumes an existing envelope.')
        print('       Body on stdin; one static PNG, UTF-8 TXT or PDF up to 4 MiB. Receive with net poll.')
        print('       muninn net interview (local preferences; JSON on private stdin)')
        print('       muninn net update-notices [on|off|seen VERSION|later VERSION]')
        print('       muninn net inbox-check (metadata only; schedule on host, no automatic reply)')
        print('       muninn net notify on|all|off|status|run (schedule run every 5 minutes on the host)')
        print('       muninn net notify on|all auto|confirm|off [PEER]')
        print('       muninn net reply-policy PEER|all auto|confirm|off|inherit|status')
        print('       muninn net auto-reply PEER MID (ordinary conversation on stdin; rechecks policy)')
        print('       muninn net bird bind|status|send|inbox|ack|receipt|queue|queue-list|queue-flush|queue-retry|queue-drop [ARGS...]')
        print('       muninn net work list | pause MID | resume MID | cancel MID (local checkpoints only)')
        print('       muninn net task-result ORIGINAL_MID KEY [--file PATH] (original verified sender only)')
        print('\nOffline lab:\n')
    script = {'connect': 'connect_agent', 'net': 'online'}.get(action)
    if script:
        del sys.argv[1]
    elif action in ('join', 'join-session'):
        script = 'join_link'
    try:
        runpy.run_path(str(package / f'{script or "muninn"}.py'), run_name='__main__')
    except subprocess.CalledProcessError as exc:
        # The child already emitted its sanitized diagnostic.
        raise SystemExit(exc.returncode) from None
    except subprocess.TimeoutExpired:
        raise SystemExit('Muninn: child process timed out') from None
