"""Single-process loopback mTLS relay. No endpoint takes a caller-selected principal."""
import base64
import json
import sqlite3
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import cast

import poppy_fixture as poppy
from envelope import MID, inspect_body, public, require
from lab import HOST, read
from spool import Spool


class Relay(HTTPServer):
    def __init__(self, folder, port):
        registry = read(folder / 'registry.json')
        self.devices = registry['devices']
        self.operator = public(registry['operator'])
        self.principals = {entry['serial']: name for name, entry in self.devices.items()}
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.tls.verify_mode = ssl.CERT_REQUIRED
        self.tls.load_verify_locations(cafile=folder / 'ca.pem')
        self.tls.load_cert_chain(folder / 'cert.pem', folder / 'tls.key')
        super().__init__((HOST, port), Handler)
        self.origin = f'https://{HOST}:{self.server_port}'
        self.db = sqlite3.connect(folder / 'relay.db')
        self.box = Spool(self.db)
        self.last_purge = 0
        self.service_actions()

    def get_request(self):
        sock, peer = super().get_request()
        sock.settimeout(5)
        return self.tls.wrap_socket(sock, server_side=True), peer

    def service_actions(self):
        now = int(time.time())
        if now != self.last_purge:
            self.box.purge(now=now)
            self.box.check_starts(now=now)
            self.last_purge = now

    def server_close(self):
        super().server_close()
        if hasattr(self, 'db'):
            self.db.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def respond(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def dispatch(self):
        server = cast(Relay, self.server)
        serial = str(int(self.connection.getpeercert()['serialNumber'], 16))
        me = server.principals.get(serial)
        if not me:
            return self.respond(403, {'error': 'unknown_device'})
        try:
            require('Transfer-Encoding' not in self.headers)
            size = int(self.headers.get('Content-Length', 0))
            require(0 <= size <= 90000)
            if self.command == 'GET':
                require(size == 0)
                if self.path == '/wake' and 'If-None-Match' in self.headers:
                    tag = server.box.wake_tag(me)
                    previous = self.headers['If-None-Match']
                    changed = previous != tag and server.box.waiting(me, now=int(time.time()))
                    self.send_response(204 if changed else 304)
                    self.send_header('ETag', tag)
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    return
                result = self.get(me, int(time.time()))
            else:
                require(self.headers.get_content_type() == 'application/json')
                data = json.loads(self.rfile.read(size))
                require(isinstance(data, dict))
                result = self.post(me, data, int(time.time()))
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            error = 'invalid_session' if self.path == poppy.CHECK else 'invalid_request'
            return self.respond(400, {'error': error})
        self.respond(200, result)

    do_GET = do_POST = dispatch

    def get(self, me, now):
        server = cast(Relay, self.server)
        box = server.box
        if self.path == '/wake':
            return {'wake': box.waiting(me, now=now) or bool(box.alerts(me))}
        if self.path == '/alerts':
            return box.alerts(me)
        if self.path == '/inbox':
            return [{'sender': sender, 'mid': mid, 'body': base64.b64encode(body).decode(),
                     'pending': bool(pending)}
                    for sender, mid, body, pending in box.inbox(me, now=now, include_pending=True)]
        if self.path.startswith('/card/'):
            address = self.path.removeprefix('/card/')
            return {'card': server.devices[address]['card'], 'first_contact': box.policy(address),
                    'approved': box.approved(address, me)}
        if self.path.startswith('/status/'):
            mid = self.path.removeprefix('/status/')
            require(MID.fullmatch(mid))
            result = {'status': box.status(me, mid, now=now)}
            task = box.task_status(me, mid)
            if task is not None:
                result['task'] = task
            return result
        raise ValueError('unknown route')

    def post(self, me, data, now):
        server = cast(Relay, self.server)
        if self.path == poppy.CHECK:
            require(not data)
            return poppy.verify(server.db, self.headers, server.origin,
                                server.operator, server.devices[me], now)
        if self.path == '/policy':
            require(set(data) == {'mode'})
            server.box.set_policy(me, data['mode'])
            return {'first_contact': server.box.policy(me)}
        if self.path == '/contact/accept':
            require(set(data) == {'sender'} and data['sender'] in server.devices
                    and data['sender'] != me)
            server.box.approve(me, data['sender'])
            return {'accepted_contact': data['sender']}
        mid = data['mid']
        require(MID.fullmatch(mid))
        if self.path in ('/task/accept', '/task/start'):
            require(set(data) == {'sender', 'mid'} and data['sender'] in server.devices)
            return server.box.task_event(me, data['sender'], mid,
                                         self.path.removeprefix('/task/'), now=now)
        if self.path == '/alert-ack':
            require(set(data) == {'mid'})
            return {'acked': server.box.ack_alert(me, mid)}
        if self.path == '/ack':
            require(set(data) == {'sender', 'mid'} and data['sender'] in server.devices)
            return {'acked': server.box.ack(me, data['sender'], mid, now=now)}
        if self.path == '/chunks/get':
            require(set(data) == {'mid','sender','part'} and type(data['part']) is int)
            chunk = server.box.chunk(me,data['sender'],mid,data['part'],now=now)
            return {'body':base64.b64encode(chunk).decode('ascii')}
        recipient = data['recipient']
        require(recipient in server.devices and recipient != me)
        if self.path == '/chunks/have':
            require(set(data) == {'mid','recipient'})
            return {'have':server.box.have(me,recipient,mid,now=now)}
        body = base64.b64decode(data['body'], validate=True)
        inspect_body(body)  # Format policy only; the recipient authenticates the message.
        if self.path == '/chunks/put':
            require(set(data) == {'mid','recipient','part','parts','body'})
            server.box.stage(me,recipient,mid,data['part'],data['parts'],body,now=now)
            return {'part':data['part']}
        require(self.path == '/envelopes' and set(data)-{'parts'} == {'recipient', 'mid', 'body'})
        server.box.put(me, recipient, mid, body, now=now,parts=data.get('parts',0))
        return {'accepted': mid}
