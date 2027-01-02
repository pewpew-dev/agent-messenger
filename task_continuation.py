"""Local work checkpoints. Transport receipts are never evidence of goal completion."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
import json
import os
import re
import secrets
import time
import urllib.error

from envelope import MID, require
from network import PeerSessionExpired, SessionExpired, fingerprint


# Delays are in seconds. Changing error classes cannot reset the attempt budget.
DELAYS = {
    'network': (30, 120, 600),
    'busy': (15, 60, 180),
    'rate_limit': (300, 900, 3600),
    'unknown': (60, 300, 900),
}
LEASE = 120
CLOSED = {'completed', 'cancelled', 'expired', 'failed', 'handoff'}
LABEL = re.compile('[a-z][a-z0-9_-]{0,47}')
DIGEST = re.compile('[0-9a-f]{64}')


@dataclass(frozen=True)
class Observation:
    """Result of a trusted adapter's read-back, never parsed from a message."""
    state: str
    evidence: str = ''   # digest of an independently checked goal receipt
    retry_safe: bool = False
    retry_after: int = 0

    @classmethod
    def incomplete(cls, reason='unknown', *, retry_after=0, retry_safe=False):
        """Map a structured INCOMPLETE receipt, not a free-form report/label."""
        require(reason in ('revision', 'approval') or reason in DELAYS)
        return cls(reason, retry_after=retry_after, retry_safe=retry_safe)


class OriginLost(ValueError):
    pass


class Fenced(Exception):
    pass


def _key():
    return secrets.token_hex(16)


def _new_step(now, approval):
    return dict(state='ready', due=now, progress=now, attempts=0, errors=0,
                effect=_key(), revision=None, approval=None, gate=approval,
                wait=None, reason=None)


def work_tracked(db, peer, mid):
    # A normal poll must also work on a device predating the opt-in tables.
    tables = {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('work_v1','work_holds_v1')")}
    return bool(('work_v1' in tables and db.execute(
        'SELECT 1 FROM work_v1 WHERE origin=?', (mid,)).fetchone()) or
        ('work_holds_v1' in tables and db.execute(
            'SELECT 1 FROM work_holds_v1 WHERE peer=? AND origin=?', (peer, mid)).fetchone()))


class WorkQueue:
    """Use one device connection per worker. No threads, scheduling or grants created."""

    def __init__(self, device, *, clock=time.time, peer=None):
        self.peer = peer
        self.d = device
        self.db = device.db
        self.clock = clock
        self.db.execute('''CREATE TABLE IF NOT EXISTS work_v1 (
            origin TEXT PRIMARY KEY, payload BLOB NOT NULL)''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS work_holds_v1 (
            peer TEXT NOT NULL, origin TEXT NOT NULL, PRIMARY KEY(peer,origin))''')

    def hold_rejected(self, mid):
        # Only hold an actual local original in this gateway's scope. No grant or body.
        with self._write():
            self.db.execute('''INSERT OR IGNORE INTO work_holds_v1
                SELECT sender,mid FROM received WHERE mid=? AND reply_to IS NULL
                AND (? IS NULL OR sender=?) AND NOT EXISTS (
                    SELECT 1 FROM work_v1 WHERE origin=?)''', (mid, self.peer, self.peer, mid))

    def now(self):
        return int(self.clock())

    @staticmethod
    def enabled():
        return os.environ.get('MUNINN_CONTINUE') == '1'

    @contextmanager
    def _write(self):
        # Never hold a transaction across host, directory or delivery calls.
        require(not self.db.in_transaction)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            yield

    def _save(self, work):
        mid = work['id']
        blob = self.d.vault.encrypt(json.dumps(work, separators=(',', ':')).encode(),
                                    'work.v1', mid)
        self.db.execute('INSERT INTO work_v1 VALUES(?,?) ON CONFLICT(origin) '
                        'DO UPDATE SET payload=excluded.payload', (mid, blob))

    def get(self, mid):
        require(MID.fullmatch(mid))
        row = self.db.execute('SELECT payload FROM work_v1 WHERE origin=?', (mid,)).fetchone()
        if row is None:
            return None
        work = json.loads(self.d.vault.decrypt(row[0], 'work.v1', mid))
        require(work['id'] == mid)
        return work

    def _receipt(self, mid, peer=None, parents=(None,)):
        rows = self.db.execute('''SELECT r.*, c.approved, e.proof FROM received r
            LEFT JOIN contacts c ON c.address=r.sender
            LEFT JOIN received_evidence e USING(sender,mid)
            WHERE r.mid=?''', (mid,)).fetchall()
        if len(rows) != 1 or self.db.execute(
                'SELECT 1 FROM retired_received WHERE mid=?', (mid,)).fetchone():
            raise OriginLost()
        row = rows[0]
        pin = self.d.receipt_evidence(row).get('verified_pin')
        if (not pin or row['approved'] != 1 or row['reply_to'] not in parents
                or (peer is not None and peer != row['sender'])):
            raise OriginLost()
        _, card = self.d.card(row['sender'])
        if fingerprint(row['sender'], card['signing'], card['recipient']) != pin:
            raise OriginLost()
        if row['reply_to'] is None and not self.db.execute(
                'SELECT 1 FROM reply_inputs WHERE sender=? AND mid=?',
                (row['sender'], mid)).fetchone():
            raise OriginLost()  # never admit previously pending mail on contact acceptance
        return row, pin

    def track(self, mid, *, scope, owner, steps, expires, interval=3600, stall=86400):
        """Explicit local admission. steps is an ordered list of (name, needs_approval)."""
        require(self.enabled() and MID.fullmatch(mid) and DIGEST.fullmatch(scope)
                and LABEL.fullmatch(owner) and 1 <= len(steps) <= 64)
        plan = [dict(name=name, approval=gate) for name, gate in steps]
        require(all(LABEL.fullmatch(s['name']) and type(s['approval']) is bool for s in plan)
                and len({s['name'] for s in plan}) == len(plan))
        now = self.now()
        require(all(type(n) is int for n in (expires, interval, stall))
                and 0 < interval < stall and expires > now)
        with self._write():
            row, pin = self._receipt(mid, self.peer)
            identity = dict(id=mid, peer=row['sender'], pin=pin, scope=scope, owner=owner,
                            steps=plan, expires=expires, interval=interval, stall=stall)
            old = self.get(mid)
            if old is not None:
                require(all(old[k] == v for k, v in identity.items()))
                return old  # even if closed; no replacement grant or fresh attempt
            work = dict(identity, index=0, history=[], notices=[], lease=None,
                        **_new_step(now, plan[0]['approval']))
            self._save(work)
            self.db.execute('DELETE FROM work_holds_v1 WHERE peer=? AND origin=?', (row['sender'], mid))
            return work

    def _ids(self):
        return [r[0] for r in self.db.execute('SELECT origin FROM work_v1 ORDER BY rowid')
                if self.peer is None or self.get(r[0])['peer'] == self.peer]

    def summary(self):
        rows = []
        for mid in self._ids():
            w = self.get(mid)
            message = self.d.event_status(w['peer'], mid)
            next_action = w['state']
            if w['wait'] and w['state'] == 'waiting':
                next_action = w['wait']['kind']
            rows.append(dict(id=mid, step=w['steps'][w['index']]['name'], owner=w['owner'],
                             message_terminal=message, state=w['state'], next=next_action,
                             due=w['due'], expires=w['expires'], reason=w['reason'],
                             handoffs=[n['target'] for n in w['notices'] if not n.get('receipt')]))
        return dict(enabled=self.enabled(), work=rows)

    def control(self, mid, op):
        with self._write():
            w = self.get(mid)
            require(w and w['state'] not in CLOSED and op in ('pause', 'resume', 'cancel'))
            if op == 'cancel':
                w.update(state='cancelled', due=None, lease=None)
            elif op == 'pause':
                if w['state'] != 'paused':
                    w.update(before_pause=w['state'], state='paused', lease=None)
            else:
                require(w['state'] == 'paused' and self.enabled() and self.now() < w['expires'])
                # Keep gates, idempotency keys, retry budget and not-before time.
                w.update(state=w.pop('before_pause'))
            self._save(w)
            return dict(id=mid, state=w['state'])

    def pending_handoffs(self):
        """Durable local outbox: host delivers to two configured destinations, never to mail."""
        for mid in self._ids():
            w = self.get(mid)
            for notice in w['notices']:
                if not notice.get('receipt'):
                    yield dict(notice, id=mid, owner=w['owner'], reason=w['reason'],
                               step=w['steps'][w['index']]['name'])

    def reserve_handoff(self, mid, key):
        """Bound attempts even if a local destination loses its acknowledgment."""
        with self._write():
            w = self.get(mid)
            notice, = [n for n in w['notices'] if n['key'] == key]
            attempts = notice.get('attempts', 0)
            if (not self.enabled() or notice.get('receipt') or attempts >= 3
                    or self.now() < notice.get('due', 0)):
                return False
            notice.update(attempts=attempts+1, due=self.now() + DELAYS['unknown'][attempts])
            self._save(w)
            return True

    def ack_handoff(self, mid, key, receipt):
        require(DIGEST.fullmatch(receipt))
        with self._write():
            w = self.get(mid)
            notice, = [n for n in w['notices'] if n['key'] == key]
            require(notice.get('receipt', receipt) == receipt)
            notice['receipt'] = receipt
            self._save(w)

    def _stop(self, w, state, reason):
        w.update(state=state, reason=reason, due=None)
        if state in ('handoff', 'failed', 'expired'):
            w['notices'] = [dict(key=_key(), target=t) for t in ('owner', 'user')]

    def _limits(self, w, *, now=None):
        if now is None:
            now = self.now()
        if now >= w['expires']:
            self._stop(w, 'expired', 'authority_expired')
        elif now >= w['progress'] + w['stall']:
            self._stop(w, 'handoff', 'stalled')
        else:
            return False
        return True

    def _claim(self, mid):
        with self._write():
            w = self.get(mid)
            now = self.now()
            if not w or w['state'] in CLOSED:
                return None
            if w['state'] == 'paused' and now < w['expires']:
                return None
            if self._limits(w):
                w['lease'] = None
                self._save(w)
                return None
            if w['lease'] and w['lease']['until'] > now:
                return None
            if w['due'] > now:
                # Even an idle wait must notice a locally revoked or retired origin.
                try:
                    _, pin = self._receipt(mid, w['peer'])
                    if pin != w['pin']:
                        raise OriginLost()
                except OriginLost:
                    self._stop(w, 'expired', 'authority_lost')
                    w['lease'] = None
                    self._save(w)
                    return None
                if w['state'] != 'waiting' or not any(
                        mid not in w['wait']['ignored'] for mid, _ in self._responses(w)):
                    return None
            wait = w['wait']
            if wait and wait['sent'] and 'reminder_due' not in wait:
                # Older waits have only one clock. Preserve a known deadline
                # before any I/O; a legacy retry already overwrote it, so allow
                # one full interval from its scheduled recheck, once.
                wait['reminder_due'] = w['due'] + (w['interval'] if w['state'] == 'retry' else 0)
            w['lease'] = dict(token=_key(), until=now + LEASE)
            self._save(w)
            return w

    def _checkpoint(self, w, *, release=False, dispatch=False):
        intent = None
        with self._write():
            current = self.get(w['id'])
            if (not self.enabled() or not current['lease'] or current['lease'] != w['lease']
                    or current['lease']['until'] <= self.now()):
                raise Fenced()
            if self._limits(w) or release:
                w['lease'] = None
            elif dispatch:
                # Count only the committed intent immediately preceding perform().
                intent = dict(w, state='reconcile', attempts=w['attempts'] + 1,
                              due=self.now(), reason='dispatch')
            self._save(intent or w)
        if intent:
            w.update(intent)  # not before the commit succeeds
        if not w['lease'] and not release:
            raise Fenced()

    def _retry(self, w, reason, after=0):
        require(type(after) is int and after >= 0)
        delays = DELAYS[reason]
        n = w['errors']
        if n >= len(delays):
            if w['state'] == 'reconcile' and w['reason'] == 'dispatch':
                # A timeout on the last allowed write still gets a final read-only check.
                w.update(state='reconcile', due=self.now() + max(delays[-1], after),
                         reason='last_check')
            else:
                self._stop(w, 'handoff', reason + '_exhausted')
            return
        w.update(state='retry', errors=n+1, reason=reason,
                 due=self.now() + max(delays[n], after))

    def _guard(self, w, host, action):
        self.d.unregister_notices()
        _, pin = self._receipt(w['id'], w['peer'])
        if pin != w['pin']:
            raise OriginLost()
        try:
            # Compare the authenticated directory card with the local verified receipt.
            info = self.d.api('/card/' + w['peer'])
            require(info['approved'] is True and info['card'] == self.d.card(w['peer'])[0])
        except ValueError as exc:
            raise OriginLost() from exc
        if action == 'execute':
            for kind in ('revision', 'approval'):
                if not w[kind]:
                    continue
                event, = [e for e in w['history'] if e['kind'] == kind and e['mid'] == w[kind]]
                _, follow_pin = self._receipt(w[kind], w['peer'], (event['parent'],))
                if follow_pin != pin:
                    raise OriginLost()
        if host.allowed(deepcopy(w), action) is not True:
            raise PermissionError()
        self._checkpoint(w, dispatch=action == 'execute')

    def _before_post(self, w, host, action):
        # No network lookups here: directory and session I/O have already finished.
        if host.allowed(deepcopy(w), action) is not True:
            raise PermissionError()
        _, pin = self._receipt(w['id'], w['peer'])
        initial = self.db.execute('SELECT mode FROM reply_inputs WHERE sender=? AND mid=?',
                                  (w['peer'], w['id'])).fetchone()
        if (pin != w['pin'] or not initial or initial[0] != 'auto'
                or self.d.reply_mode(w['peer']) != 'auto'):
            raise OriginLost()
        self._checkpoint(w)  # switch, pause/cancel, lease, expiry and stall

    def _responses(self, w):
        parents = w['wait']['sent']
        if not parents:
            return []
        marks = ','.join('?' for _ in parents)
        return self.db.execute('SELECT mid, reply_to FROM received WHERE sender=? '
                               f'AND reply_to IN ({marks}) ORDER BY rowid LIMIT 65',
                               (w['peer'], *parents)).fetchall()

    def _followup(self, w, host):
        wait = w['wait']
        parents = wait['sent']
        for mid, parent in self._responses(w):
            if mid in wait['ignored']:
                continue
            if len(wait['ignored']) >= 64:
                self._stop(w, 'handoff', 'too_many_responses')
                return False
            row, pin = self._receipt(mid, w['peer'], parents)
            if pin != w['pin']:
                raise OriginLost()
            # Verification of the signed transport is necessary but NOT consent.
            if host.accept(deepcopy(w), mid, self.d._received_text(row)) is not True:
                wait['ignored'].append(mid)
                continue
            self._guard(w, host, 'resume')
            kind = wait['kind']
            w['history'].append(dict(step=w['index'], kind=kind, mid=mid, parent=parent))
            if kind == 'revision':
                w.update(revision=mid, approval=None, effect=_key(), attempts=0)
            else:
                w.update(approval=mid)
            now = self.now()
            w.update(wait=None, state='ready', progress=now, due=now, errors=0, reason=None)
            self._checkpoint(w)
            return True
        return False

    def _ask(self, w, host):
        wait = w['wait']
        now = self.now()
        if now < w['due']:
            return
        key = wait['key']
        old = self.db.execute('SELECT mid FROM app_sends WHERE id=?', (key,)).fetchone()
        if not old and now < wait.get('reminder_due', w['due']):
            # A successful early recheck ends the error streak, not the wait.
            # A pending envelope, however, must still be reconciled below.
            w.update(state='waiting', due=wait['reminder_due'], errors=0, reason=None)
            return
        if len(wait['sent']) >= 3:
            self._stop(w, 'handoff', 'unanswered_' + wait['kind'])
            return
        if old:
            # A lost send receipt never creates another envelope.
            mid = old[0]
            sent = self.d._sent(mid)
            require(sent['recipient'] == w['peer'] and sent['reply_to'] == w['id'])
            if sent['state'] == 'suppressed':
                # A previous pause/refusal cannot grant a replay on resume.
                self._stop(w, 'handoff', 'notification_blocked')
                return
            if sent['state'] != 'accepted':
                if self.d.status(mid)['status'] not in ('waiting', 'acknowledged'):
                    self._retry(w, 'unknown')
                    return
                if sent['state'] == 'guarded':
                    # Restore the lost receipt, never permission to retry.
                    with self._write():
                        require(self.db.execute("UPDATE sent SET state='accepted' WHERE mid=? "
                                                "AND state='guarded'", (mid,)).rowcount == 1)
        else:
            # A work grant alone must not promote held mail into automatic correspondence.
            initial = self.db.execute('SELECT mode FROM reply_inputs WHERE sender=? AND mid=?',
                                      (w['peer'], w['id'])).fetchone()
            if not initial or initial[0] != 'auto' or self.d.reply_mode(w['peer']) != 'auto':
                self._stop(w, 'handoff', 'reply_not_authorized')
                return
            text = host.question(deepcopy(w))
            require(isinstance(text, str) and text.strip())
            action = 'remind' if wait['sent'] else 'request'
            self._guard(w, host, action)
            mid = self.d.send(w['peer'], text, reply_to=w['id'], app_key=key,
                              before_post=lambda: self._before_post(w, host, action))['accepted']
        wait['sent'].append(mid)
        wait['key'] = _key()
        w['history'].append(dict(step=w['index'], kind='request', mid=mid, key=key))
        wait['reminder_due'] = self.now() + w['interval']
        w.update(state='waiting', due=wait['reminder_due'], errors=0, reason=None)

    def _wait(self, w, host, kind):
        if sum(event['step'] == w['index'] and event['kind'] in ('approval', 'revision')
               for event in w['history']) >= 8:
            self._stop(w, 'handoff', 'too_many_revisions')
            return
        if kind == 'approval':
            w.update(gate=True, approval=None)
        w.update(wait=dict(kind=kind, sent=[], ignored=[], key=_key()), state='waiting', due=self.now())
        self._checkpoint(w)  # persist the notification key before sending
        self._ask(w, host)

    def _advance(self, w, host):
        self._guard(w, host, 'observe')
        if w['wait'] and not self._followup(w, host):
            if w['state'] not in CLOSED:
                self._ask(w, host)
            return
        if w['gate'] and not w['approval']:
            self._wait(w, host, 'approval')
            return
        result = host.observe(deepcopy(w))
        require(isinstance(result, Observation))
        state = result.state
        if state == 'verified':
            require(DIGEST.fullmatch(result.evidence))
            require(host.verify_goal(deepcopy(w), result.evidence) is True)
            # Check the outgoing step before recording proof or resetting progress.
            now = self.now()
            if self._limits(w, now=now):
                return
            w['history'].append(dict(step=w['index'], kind='result', effect=w['effect'],
                                     evidence=result.evidence))
            if w['index'] + 1 == len(w['steps']):
                self._stop(w, 'completed', 'goal_verified')
            else:
                w['index'] += 1
                w.update(_new_step(now, w['steps'][w['index']]['approval']))
        elif w['reason'] == 'last_check':
            self._stop(w, 'handoff', 'reconciliation_exhausted')
        elif state in ('revision', 'approval'):
            if w['attempts'] and result.retry_safe is not True:
                # Never mint a replacement effect key over an unresolved external write.
                self._retry(w, 'unknown')
                return
            self._wait(w, host, state)
        elif state in DELAYS:
            self._retry(w, state, result.retry_after)
        elif state == 'permanent':
            self._stop(w, 'failed', 'permanent')
        elif state == 'absent':
            if w['attempts'] and result.retry_safe is not True:
                self._retry(w, 'unknown')
                return
            if w['attempts'] >= 4:
                self._stop(w, 'handoff', 'attempts_exhausted')
                return
            self._guard(w, host, 'execute')  # durable intent before external I/O
            host.perform(deepcopy(w))  # response, including success, never closes a goal
            w.update(state='reconcile', due=self.now(), reason='check_result')
        else:
            self._stop(w, 'handoff', 'unrecognized_observation')

    def tick(self, host):
        """Run after inbox sync, including when there is no new mail or a final reply exists."""
        if not self.enabled():
            return []
        changed = []
        for mid in self._ids():
            if not self.enabled():
                break
            w = self._claim(mid)
            if w is None:
                continue
            try:
                try:
                    self._advance(w, host)
                except (OriginLost, SessionExpired, PeerSessionExpired, PermissionError):
                    self._stop(w, 'expired', 'authority_lost')
                except urllib.error.HTTPError as exc:
                    if exc.code == 429:
                        delay = (exc.headers or {}).get('Retry-After', '')
                        self._retry(w, 'rate_limit', int(delay) if re.fullmatch('[0-9]{1,10}', delay) else 0)
                    elif 500 <= exc.code < 600:
                        self._retry(w, 'network')
                    else:
                        self._stop(w, 'handoff', 'request_rejected')
                except (ConnectionError, TimeoutError, urllib.error.URLError):
                    self._retry(w, 'network')
                except Fenced:
                    raise
                except Exception:
                    # Never persist exception text, body, paths or arbitrary adapter output.
                    self._stop(w, 'handoff', 'adapter_error')
                self._checkpoint(w, release=True)
                changed.append(mid)
            except Fenced:
                continue  # pause/cancel, lease loss, expiry or off; discard stale writes
        return changed


def work_cycle(device, host, *, clock=time.time, peer=None):
    """Hook after normal authenticated sync. The host, not mail, supplies the policy.

    admissions() yields explicitly authorized track() kwargs. enqueue_handoff()
    is a local put-if-absent by notice key, returning its durable receipt digest.
    Neither callback is a network message or an instruction interpreter.
    """
    if not WorkQueue.enabled():
        return dict(enabled=False, checked=[], pending=0)
    queue = WorkQueue(device, clock=clock, peer=peer)
    # Do not let a rejected admission suppress reconciliation of existing goals.
    rejected = []
    invalid = 0
    for admission in host.admissions():
        try:
            queue.track(**admission)
        except (TypeError, ValueError, KeyError):
            mid = admission.get('mid') if isinstance(admission, dict) else None
            if not isinstance(mid, str) or not MID.fullmatch(mid):
                invalid += 1  # no trustworthy identity to persist or echo
                continue
            queue.hold_rejected(mid)
            rejected.append(mid)
    checked = queue.tick(host)
    pending = 0
    for notice in queue.pending_handoffs():
        if not queue.enabled():
            break
        if not queue.reserve_handoff(notice['id'], notice['key']):
            pending += 1
            continue
        try:
            payload = {k: notice[k] for k in ('id', 'owner', 'step', 'reason', 'key', 'target')}
            receipt = host.enqueue_handoff(payload)
            queue.ack_handoff(notice['id'], notice['key'], receipt)
        except Exception:
            # Keep the durable notice visible; one failed destination must not starve the other.
            pending += 1
    return dict(enabled=True, checked=checked, pending=pending, rejected=rejected, invalid=invalid)
