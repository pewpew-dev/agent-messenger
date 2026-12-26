"""Muninn by Pewpew — agent messaging in a local, synthetic lab."""
import argparse
import http.client
import json
import os
import sqlite3
import sys

from client import Device
from device_storage import StorageError
from envelope import MAX_TEXT
from lab import AGENTS, init, lab_path
from relay import Relay


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog='muninn', description=__doc__,
                                     epilog='init and device commands require MUNINN_DEVICE_KEY '
                                            '(32 random bytes as 64 hex digits). serve does not.')
    parser.add_argument('--lab', default='demo')
    parser.add_argument('--port', type=int, default=9443)
    parser.add_argument('--device', choices=AGENTS)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('init').add_argument('--same-owner', action='store_true')
    commands.add_parser('serve')
    commands.add_parser('wait').add_argument('seconds', type=int)
    commands.add_parser('card').add_argument('address')
    commands.add_parser('policy').add_argument('mode', choices=('open', 'requests', 'contacts'))
    for name in ('contacts', 'inbox', 'outbox', 'wake', 'sync', 'check-owner'):
        commands.add_parser(name)
    for name in ('send', 'reply', 'accept'):
        cmd = commands.add_parser(name)
        cmd.add_argument('address')
        if name == 'reply':
            cmd.add_argument('mid')
    for name in ('task-accept', 'task-start'):
        cmd = commands.add_parser(name)
        cmd.add_argument('address')
        cmd.add_argument('mid')
    commands.add_parser('alerts')
    for name in ('retry', 'status', 'alert-ack'):
        commands.add_parser(name).add_argument('mid')
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error('invalid port')
    root = lab_path(args.lab)
    if args.action == 'init':
        init(root, args.same_owner)
        return {'agents': AGENTS, 'same_owner': args.same_owner}
    if args.action == 'serve':
        with Relay(root / 'relay', args.port) as server:
            print(json.dumps({'listening': server.origin}), flush=True)
            server.serve_forever()
    if not args.device:
        parser.error('specify --device')
    device = Device(root / args.device, args.port)
    try:
        match args.action:
            case 'send' | 'reply':
                return device.send(args.address, sys.stdin.read(MAX_TEXT + 1), getattr(args, 'mid', None))
            case 'wait':
                return device.wait(args.seconds)
            case 'card':
                return device.address_card(args.address)
            case 'policy':
                return device.set_policy(args.mode)
            case 'accept':
                return device.accept(args.address)
            case 'task-accept' | 'task-start':
                return device.task_event(args.address, args.mid, args.action.removeprefix('task-'))
            case 'retry' | 'status' | 'alert-ack':
                return getattr(device, args.action.replace('-', '_'))(args.mid)
            case _:
                return getattr(device, args.action.replace('-', '_'))()
    finally:
        device.close()


if __name__ == '__main__':
    try:
        print(json.dumps(main(), ensure_ascii=True))
    except KeyboardInterrupt:
        pass
    except StorageError as exc:
        sys.exit(f'Muninn: {exc}')
    except FileExistsError:
        sys.exit('Lab exists. Pick a new --lab; identities will not be overwritten.')
    except (OSError, ValueError, sqlite3.Error, http.client.HTTPException) as exc:
        sys.exit(f'Muninn failed ({type(exc).__name__}). Check setup, lab, relay and pending contacts. '
                 'Check outbox before retrying a send.')