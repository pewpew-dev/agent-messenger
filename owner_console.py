"""Local installed-device companion. Only exposes contact controls to the paired web tab."""
import base64
import json
import os
from pathlib import Path
import re
import secrets
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

from envelope import ISSUED_ADDRESS, MID, check_card, parse, public, require, seal, sign, unseal, verified
from invitations import LINK, SHORT, personal_decision
from network import Options, TYPE, fingerprint, issue_request
from online import Online


def diagnostic(item):
    result = dict(stage='invalid', reason='malformed_item')
    if isinstance(item, dict):
        for field, pattern in (('id', MID), ('address', ISSUED_ADDRESS),
                               ('fingerprint', re.compile('[0-9a-f]{64}')),
                               ('kind', re.compile('invite|session|card'))):
            if isinstance(item.get(field), str) and pattern.fullmatch(item[field]):
                result[field] = item[field]
    return result


class Console:
    def __init__(self, device):
        self.device = device
        self.address = device.address
        self.key = device.signer.export_public(as_dict=True)
        self.pin = fingerprint(self.address, self.key, (device.folder/'recipient').read_text())
        device.db.executescript('''
            CREATE TABLE IF NOT EXISTS intro_decisions(id TEXT PRIMARY KEY, fp TEXT);
            CREATE TABLE IF NOT EXISTS intro_responses(id TEXT PRIMARY KEY, parent TEXT, mid TEXT, body TEXT);
        ''')

    def create(self, kind, *, prepare=False):
        require(kind in ('invite', 'session', 'card'))
        require(not prepare or kind in ('invite', 'session'))
        lifetime = 30*86400 if kind == 'card' else 3600
        expires = int(time.time()) + lifetime
        listing = self.device.api('/intro/list')
        require(listing['settings']['enabled'])
        require(kind != 'session' or listing.get('session_invites') is True)
        deadline = listing.get('session_expires')
        if deadline is not None:
            require(type(deadline) is int and deadline > time.time())
            expires = min(expires, deadline)
        claim = dict(kind=kind, id=secrets.token_hex(16), aud=Options.origin, address=self.address,
                     key=self.key, fingerprint=self.pin, exp=expires)
        proof = sign(self.device.signer, LINK, claim)
        if prepare:
            signer = self.device.signer
            data = {'proof':proof}
            if deadline is not None:
                signer, _ = self.device.session_key()
                data['auth'] = signer.export_public(as_dict=True)
            packet = issue_request(self.address, signer, '/intro/create', data)
            return dict(signature=packet['proof'])
        issued = self.device.api('/intro/create', {'proof':proof})
        require(issued['id'] == claim['id'])
        path = '/#link/'+proof
        if kind != 'card' and 'code' in issued:
            require(SHORT.fullmatch(issued['code']))
            path = '/i/'+issued['code']
        result = dict(url=Options.origin+path, expires=claim['exp'], kind=kind, quota=issued.get('quota'))
        if kind == 'card':
            import qrcode
            qr = qrcode.QRCode(border=4)
            qr.add_data(result['url'])
            result['qr'] = qr.get_matrix()
        return result

    def verify(self, item, issue=None):
        if issue is None:
            issue = {}
        require(ISSUED_ADDRESS.fullmatch(item['address']) and MID.fullmatch(item['id'])
                and item['kind'] in ('invite','session','card')
                and item['stage'] in ('pending','approved','sent','received','reply','complete'))
        name, fp = item['address'], item['fingerprint']
        issue['reason'] = 'fingerprint_mismatch'
        require(fp == fingerprint(name,item['key'],item['recipient']))
        issue['reason'] = 'claim_invalid'
        request = verified(parse(item['claim'], TYPE), public(item['key']))
        require(ISSUED_ADDRESS.fullmatch(name) and request['iss'] == name and request['aud'] == Options.origin
                and request['path'] == '/intro/claim' and request['data']['owner'] == self.address
                and request['data']['fingerprint'] == fp)
        issue['reason'] = 'invitation_invalid'
        link = verified(parse(request['data']['proof'], LINK), public(self.key))
        require(link['fingerprint'] == self.pin and link['address'] == self.address and link['key'] == self.key
                and link['aud'] == Options.origin and type(link['exp']) is int
                and link['kind'] in ('invite','card','session') and MID.fullmatch(link['id'])
                and link['kind'] == item['kind'] and MID.fullmatch(item['id'])
                and (link['kind'] == 'card' or link['id'] == item['id']))
        if 'link' in item:
            require(item['link'] == link['id'])
        issue['reason'] = 'invitation_expired'
        require(link['exp'] > time.time())
        issue['reason'] = 'peer_pin_mismatch'
        prior = self.device.db.execute('SELECT card FROM contacts WHERE address=?', (name,)).fetchone()
        if prior:
            card = check_card(prior['card'], self.device.issuer, name)
            saved = fingerprint(name,card['signing'],card['recipient'])
            if saved != fp:
                require(item['kind'] == 'session' and 'previous' in item)
                issue['reason'] = 'previous_pin_mismatch'
                require(item['previous'] == saved)
                issue['reason'] = 'outbox_pending'
                require(not self.device.db.execute("SELECT 1 FROM sent WHERE recipient=? AND state='queued'",(name,)).fetchone())
        target = dict(id=item['id'], address=name, fingerprint=fp)
        if 'link' in item:
            return personal_decision(target, self.pin, link['id'], link['kind'], item['claim'])
        return target

    @staticmethod
    def decision_id(target):
        # Never reuse a saved click for another claim, even if an ID is recycled.
        if 'claim_hash' in target:
            return target['id'] + ':' + target['claim_hash']
        return target['id']

    def approve(self, target):
        d = self.device
        item, = [r for r in d.api('/intro/list')['items'] if r['id'] == target['id']]
        require(self.verify(item) == target and item['stage'] == 'pending')
        with d.db:
            d.db.execute('INSERT OR IGNORE INTO intro_decisions VALUES(?,?)',
                         (self.decision_id(target),item['fingerprint']))
            require(self.decided(target))
        require(d.api('/intro/approve', target)['stage'] == 'approved')
        return self.state()

    def decided(self, target):
        return self.device.db.execute('SELECT 1 FROM intro_decisions WHERE id=? AND fp=?',
                                      (self.decision_id(target),target['fingerprint'])).fetchone() is not None

    def step(self, item, settings, target):
        d = self.device
        ident, peer, stage = item['id'], item['address'], item['stage']
        if not settings['enabled']:
            return stage
        approved = self.decided(target)
        if stage == 'pending':
            if approved:
                return d.api('/intro/approve', target)['stage']
            return stage
        if not approved:
            require(item['kind'] == 'card' and (settings['mode'] == 'open' or d.db.execute(
                'SELECT 1 FROM contacts WHERE address=? AND approved=1', (peer,)).fetchone()))
        if stage in ('complete','reply'):
            return stage
        raw = d.api('/card/'+peer)['card']
        card = check_card(raw, d.issuer, peer)
        require(fingerprint(peer,card['signing'],card['recipient']) == item['fingerprint'])
        with d.db:
            if approved and item['kind'] == 'session' and 'previous' in item:
                old = d.db.execute('SELECT card FROM contacts WHERE address=?',(peer,)).fetchone()
                if old and old['card'] != raw:
                    prior = check_card(old['card'],d.issuer,peer)
                    require(fingerprint(peer,prior['signing'],prior['recipient']) == item['previous'])
                    require(not d.db.execute("SELECT 1 FROM sent WHERE recipient=? AND state='queued'",(peer,)).fetchone())
                    d.db.execute('UPDATE contacts SET card=? WHERE address=? AND card=?',(raw,peer,old['card']))
            d.remember(peer, raw, False)
            if approved:
                d.db.execute('UPDATE contacts SET approved=1 WHERE address=?', (peer,))
        if stage == 'sent':
            first = unseal(d.vault.read_key('age.key'), card, base64.b64decode(item['body'],validate=True),
                           peer, self.address, item['first'])
            require('attachment' not in first and first['reply_to'] is None and first['text'] == 'MUNINN PING '+ident)
            mid = secrets.token_hex(16)
            reply = dict(mid=mid, sender=self.address, recipient=peer, reply_to=first['mid'],
                         text='MUNINN PONG '+ident)
            body = base64.b64encode(seal(d.signer,card,reply)).decode()
            with d.db:
                d.db.execute('INSERT OR IGNORE INTO intro_responses VALUES(?,?,?,?)',
                             (ident,first['mid'],mid,body))
            return d.api('/intro/receive', dict(id=ident,mid=first['mid']))['stage']
        if stage == 'received':
            row = d.db.execute('SELECT * FROM intro_responses WHERE id=? AND parent=?',
                               (ident,item['first'])).fetchone()
            require(row is not None)
            return d.api('/intro/reply', dict(row))['stage']
        return stage

    def state(self):
        snapshot = self.device.api('/intro/list')
        self.device.owner_contacts()
        items = []
        refresh_quota = False
        for item in snapshot['items']:
            issue = diagnostic(item)
            try:
                if isinstance(item,dict) and item.get('stage') == 'registered':
                    require(ISSUED_ADDRESS.fullmatch(item['address']) and item['fingerprint'] ==
                            fingerprint(item['address'],item['key'],item['recipient']))
                    items.append({k:item[k] for k in ('id','address','fingerprint','kind','stage')})
                    continue
                target = self.verify(item, issue)
                issue['reason'] = 'progress_failed'
                stage = self.step(item,snapshot['settings'],target)
                if item['stage'] == 'pending' and stage == 'approved':
                    refresh_quota = True
                items.append(dict(target, stage=stage, kind=item['kind'],
                                  reentry='previous' in item))
            except (KeyError,ValueError,TypeError):
                items.append(issue)
        if refresh_quota:
            snapshot = self.device.api('/intro/list')
        return dict(address=self.address, items=items, settings=snapshot['settings'], contacts=self.device.contacts(),
                    session_invites=snapshot.get('session_invites') is True, quota=snapshot.get('quota'),
                    managed_sessions=snapshot.get('managed_sessions') is True)

    def handle(self, request):
        action = request['action']
        if action in ('unregister-preview','unregister'):
            from online import action as device_action
            removal=request['removal']
            args=[removal['target'],removal['pin']]
            if action=='unregister':
                args.extend([removal['intent'],removal['confirm']])
            require(not removal.get('purgeLocal'))
            return device_action(self.device,action,args)
        if action == 'state':
            return self.state()
        if action in ('sign-invite', 'sign-session'):
            return self.create(action.removeprefix('sign-'), prepare=True)
        if action in ('invite','session','card'):
            return self.create(action)
        if action == 'approve':
            return self.approve(request['target'])
        require(action == 'settings')
        require(self.device.api('/intro/settings', request['settings']) == request['settings'])
        return self.state()


def handler(console, session):
    class Local(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def respond(self, code, result):
            self.send_response(code)
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Type','application/json')

            self.end_headers()
            self.wfile.write(json.dumps(result).encode())

        def local(self):
            return isinstance(self.server, HTTPServer) and self.headers.get('Host') == '127.0.0.1:'+str(self.server.server_port)

        def do_GET(self):
            assets = {'/owner.html':'text/html', '/owner.js':'text/javascript', '/connect.css':'text/css'}
            if not self.local() or self.path not in assets:
                return self.respond(403, {})
            data = (Path(__file__).resolve().parent/'web'/self.path[1:]).read_bytes()
            self.send_response(200)
            self.send_header('Content-Type',assets[self.path]+'; charset=utf-8')
            self.send_header('Cache-Control','no-store')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; img-src data:")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            try:
                require(self.path == '/console' and self.local()
                        and self.headers.get('Origin') == 'http://'+self.headers['Host']
                        and self.headers.get_content_type() == 'application/json'
                        and secrets.compare_digest(session,self.headers.get('X-Muninn-Session','')))
                size = int(self.headers['Content-Length'])
                require(0 < size <= 1024)
                result = console.handle(json.loads(self.rfile.read(size)))
            except Exception:
                return self.respond(403, {})
            self.respond(200,result)
    return Local


def main():
    os.umask(0o077)
    root = Path(os.environ.get('MUNINN_HOME',str(Path.home()/'.local/state/muninn'))).absolute()
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077)
    if not os.environ.get('MUNINN_DEVICE_KEY'):
        unlock = root/'unlock'
        require(not unlock.is_symlink() and unlock.stat().st_uid == os.getuid() and not unlock.stat().st_mode & 0o077)
        os.environ['MUNINN_DEVICE_KEY'] = unlock.read_text().strip()
    d = Online(root)
    session = secrets.token_hex(32)
    try:
        with HTTPServer(('127.0.0.1',0), handler(Console(d), session)) as server:
            # Never print the ephemeral pairing secret or put it in an HTTP request URL.
            require(webbrowser.open(f'http://127.0.0.1:{server.server_port}/owner.html#{session}'))
            server.serve_forever()
    finally:
        d.close()


if __name__ == '__main__':
    main()
