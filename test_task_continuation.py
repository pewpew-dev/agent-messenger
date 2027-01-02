"""No network or live actions: in-memory relay, temporary devices and a fake target."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from threading import Event
import time
from unittest.mock import patch

from device_storage import StorageError
from online import Online, action
from task_continuation import LEASE, Observation, WorkQueue, work_cycle
from test_owner_mesh import IndependentDevices


class Adapter:
    def __init__(self):
        self.actions = []
        self.allowed_actions = []
        self.results = {}
        self.submissions = set()

    def allowed(self, w, action):
        self.allowed_actions.append(action)
        return w['scope'] == 'a'*64

    def question(self, w):
        return 'synthetic ' + w['wait']['kind']

    def accept(self, w, mid, text):
        return text == 'trusted-fixture:' + w['effect'] + ':' + w['wait']['kind']

    def observe(self, w):
        return self.results.get(w['effect'], Observation('absent'))

    def verify_goal(self, w, evidence):
        return w['effect'] in self.submissions and evidence == 'b'*64

    def perform(self, w):
        key = w['effect']
        self.actions.append((w['index'], key))
        self.submissions.add(key)
        self.results[key] = Observation('verified', 'b'*64)
        return {'status': 'acknowledged'}


class Crash(BaseException):
    pass


class Continuation(IndependentDevices):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.dict(os.environ, MUNINN_CONTINUE='1'))
        self.t = int(time.time())
        self.confirm(self.a, self.b, self.request(self.b, self.a))
        self.a.owner_contacts()
        self.b.owner_contacts()
        action(self.a, 'reply-policy', [self.b.address, 'auto'])
        self.mid = self.b.send(self.a.address, 'synthetic task')['accepted']
        self.assertEqual(self.a.sync()['saved'], 1)
        self.q = WorkQueue(self.a, clock=lambda: self.t)
        self.host = Adapter()
        self.spec = dict(scope='a'*64, owner='worker', steps=[('prepare', False)],
                         expires=self.t + 10000, interval=60, stall=3600)

    def track(self, **kwargs):
        return self.q.track(self.mid, **{**self.spec, **kwargs})

    def work(self):
        return self.q.get(self.mid)

    def tick(self):
        self.q.tick(self.host)
        return self.work()

    def follow(self, text=None, parent=None):
        w = self.work()
        self.b.sync()
        parent = parent or w['wait']['sent'][0]
        if text is None:
            text = 'trusted-fixture:' + w['effect'] + ':' + w['wait']['kind']
        mid = self.b.send(self.a.address, text, reply_to=parent)['accepted']
        self.a.sync()
        return mid

    def test_incomplete_after_terminal_reply_ack_and_new_mail(self):
        # A final per-MID failure is valid transport history, not a goal outcome.
        event = self.a.send(self.b.address, '[실패] INCOMPLETE', self.mid, phase='failed')
        self.b.sync()
        self.assertEqual(self.a.status(event['accepted'])['status'], 'acknowledged')
        self.assertEqual(self.a.event_status(self.b.address, self.mid)['phase'], 'failed')
        w = self.track()
        self.host.results[w['effect']] = Observation.incomplete('revision')
        waiting = self.tick()
        self.assertEqual(waiting['state'], 'waiting')
        self.assertEqual(len(waiting['wait']['sent']), 1)
        self.follow('approved')  # authenticated but not applicable
        self.tick()
        self.assertFalse(self.host.actions)
        self.assertEqual(self.track()['wait']['sent'], waiting['wait']['sent'])
        self.assertEqual(len(self.work()['wait']['ignored']), 1)
        revision = self.follow()
        resumed = self.tick()
        self.assertEqual(resumed['revision'], revision)
        self.assertEqual(resumed['state'], 'reconcile')  # perform's ACK is insufficient
        self.assertEqual(self.tick()['state'], 'completed')
        self.assertEqual(self.work()['history'][-1]['evidence'], 'b'*64)
        self.assertEqual(self.track()['state'], 'completed')
        self.assertEqual(len(self.host.actions), 1)
        self.assertEqual(self.a.event_status(self.b.address, self.mid)['phase'], 'failed')

    def test_approval_revision_invalidates_old_approval_and_preserves_prior_step(self):
        self.track(steps=[('prepare', False), ('apply', True)])
        self.tick()
        self.assertEqual(self.tick()['index'], 1)
        wait = self.tick()
        ask = wait['wait']['sent'][0]
        self.assertEqual(wait['wait']['kind'], 'approval')
        self.follow('not an approval')
        self.assertEqual(self.tick()['state'], 'waiting')
        self.host.results[wait['effect']] = Observation.incomplete('revision')
        self.follow()
        self.assertEqual(self.tick()['wait']['kind'], 'revision')
        self.follow()
        current = self.tick()
        self.assertEqual(current['wait']['kind'], 'approval')
        self.assertIsNone(current['approval'])
        self.follow(parent=ask)  # right text, obsolete round
        self.assertEqual(self.tick()['state'], 'waiting')
        self.assertEqual(len(self.host.actions), 1)
        accepted = self.follow()
        self.follow()  # second valid answer cannot double-dispatch
        self.assertEqual(self.tick()['approval'], accepted)
        self.assertEqual(self.tick()['state'], 'completed')
        self.assertEqual([step for step, _ in self.host.actions], [0, 1])
        self.follow('late', parent=ask)
        self.tick()
        self.assertEqual(len(self.host.actions), 2)

    def test_deadlines_dedup_and_two_durable_handoffs(self):
        self.track(steps=[('apply', True)])
        for count in range(1, 4):
            w = self.tick()
            self.assertEqual(len(w['wait']['sent']), count)
            self.assertEqual(w['due'], self.t + 60)
            self.t += 59
            self.tick()
            self.assertEqual(len(self.a.outbox()), count)
            self.t += 1
        self.assertEqual(self.tick()['state'], 'handoff')
        queue = WorkQueue(self.a)
        notices = list(queue.pending_handoffs())
        self.assertEqual({n['target'] for n in notices}, {'owner', 'user'})
        self.assertEqual(len({n['key'] for n in notices}), 2)
        for n in notices:
            queue.ack_handoff(self.mid, n['key'], 'd'*64)
            queue.ack_handoff(self.mid, n['key'], 'd'*64)
        self.assertEqual(list(self.q.pending_handoffs()), [])
        self.follow()
        self.tick()
        self.assertEqual(len(self.a.outbox()), 3)
        self.assertFalse(self.host.actions)

    def test_unknown_effect_no_blind_retry_reopen_database_and_read_back(self):
        initial = self.track()
        real = self.host.perform

        def crash(w):
            real(w)
            raise Crash()

        self.host.perform = crash
        with self.assertRaises(Crash):
            self.tick()
        other = Online(self.a.folder.parent, cipher=self.a.vault.cipher)
        self.addCleanup(other.close)
        self.q = WorkQueue(other, clock=lambda: self.t)
        self.assertEqual(self.q.tick(self.host), [])
        self.t += LEASE + 1
        self.host.perform = real
        self.assertEqual(self.tick()['state'], 'completed')
        self.assertEqual(self.host.actions, [(0, initial['effect'])])

    def test_idempotent_recovery_only_on_proven_absence(self):
        key = self.track()['effect']
        real = self.host.perform
        self.host.perform = lambda w: self.host.actions.append((w['index'], w['effect']))
        self.tick()
        self.assertEqual(self.tick()['state'], 'retry')
        self.assertEqual(len(self.host.actions), 1)
        self.t += 60
        self.host.perform = real
        self.host.results[key] = Observation('absent', retry_safe=True)
        self.assertEqual(self.tick()['state'], 'reconcile')
        self.assertEqual(self.tick()['state'], 'completed')
        self.assertEqual(self.host.actions, [(0, key), (0, key)])

    def test_lost_question_receipt_adopts_same_outbox_entry(self):
        self.track(steps=[('apply', True)])
        send = self.a.send

        def crash(*args, **kwargs):
            send(*args, **kwargs)
            raise Crash()

        with patch.object(self.a, 'send', crash), self.assertRaises(Crash):
            self.tick()
        self.t += LEASE + 1
        with patch.object(self.a, 'send', side_effect=AssertionError('second send')):
            self.assertEqual(self.tick()['wait']['sent'], [self.a.outbox()[0]['mid']])
        self.assertEqual(len(self.a.outbox()), 1)

    def test_retry_after_and_mixed_backoff_exhaustion(self):
        key = self.track(stall=9000)['effect']
        for code, delay in [('network', 30), ('busy', 60), ('rate_limit', 3660)]:
            after = 3660 if code == 'rate_limit' else 0
            self.host.results[key] = Observation.incomplete(code, retry_after=after)
            self.assertEqual(self.tick()['due'], self.t + delay)
            self.t += delay - 1
            self.assertEqual(self.q.tick(self.host), [])
            self.t += 1
        self.host.results[key] = Observation.incomplete()
        self.assertEqual(self.tick()['reason'], 'unknown_exhausted')
        self.assertEqual(len(list(self.q.pending_handoffs())), 2)
        self.assertFalse(self.host.actions)

    def test_off_pause_resume_cancel_stall_and_permanent(self):
        self.track()
        with patch.dict(os.environ, MUNINN_CONTINUE='0'):
            self.assertFalse(action(self.a, 'work', ['list'])['enabled'])
            self.assertEqual(self.q.tick(self.host), [])
        action(self.a, 'work', ['pause', self.mid])
        self.assertEqual(self.tick()['state'], 'paused')
        action(self.a, 'work', ['resume', self.mid])
        action(self.a, 'work', ['cancel', self.mid])
        self.assertEqual(self.tick()['state'], 'cancelled')
        with self.assertRaises(ValueError):
            self.q.control(self.mid, 'resume')
        self.assertFalse(self.host.actions)
        for expected in ('failed', 'handoff', 'expired'):
            self.mid = self.b.send(self.a.address, 'synthetic')['accepted']
            self.a.sync()
            key = self.track()['effect']
            self.host.results[key] = Observation('permanent')
            self.t += {'failed': 0, 'handoff': 3600, 'expired': 6401}[expected]
            self.assertEqual(self.tick()['state'], expected)
        self.assertEqual(len(list(self.q.pending_handoffs())), 6)

    def test_no_scope_expansion_missing_evidence_and_tampered_storage(self):
        w = self.track()
        with self.assertRaises(ValueError):
            self.track(scope='b'*64)
        with self.assertRaises(ValueError):
            self.track(expires=w['expires']+1)
        self.host.results[w['effect']] = Observation('verified')
        self.assertEqual(self.tick()['state'], 'handoff')
        self.assertNotIn('synthetic', json.dumps(action(self.a, 'work', ['list'])))
        blob = self.a.db.execute('SELECT payload FROM work_v1').fetchone()[0]
        self.assertNotIn(b'prepare', blob)
        with self.a.db:
            self.a.db.execute('UPDATE work_v1 SET payload=?', (blob[:-1] + bytes([blob[-1]^1]),))
        with self.assertRaises(StorageError):
            self.q.tick(self.host)

    def test_retired_or_revoked_before_execution(self):
        self.track()
        self.host.allowed = lambda w, op: op != 'execute'
        self.assertEqual(self.tick()['state'], 'expired')
        self.assertFalse(self.host.actions)
        self.mid = self.b.send(self.a.address, 'synthetic')['accepted']
        self.a.sync()
        self.track()
        with self.a.db:
            self.a.db.execute('INSERT INTO retired_received VALUES(?,?)', (self.b.address, self.mid))
        self.assertEqual(self.tick()['reason'], 'authority_lost')

    def test_two_workers_and_cancel_fence(self):
        self.track()
        observing, finish = Event(), Event()

        def observe(w):
            observing.set()
            finish.wait(10)
            return Observation('absent')

        def worker():
            d = Online(self.a.folder.parent, cipher=self.a.vault.cipher)
            try:
                # Never share the synthetic directory's SQLite connection between threads.
                with patch.object(d, 'unregister_notices'), patch.object(
                        d, 'api', return_value=dict(approved=True, card=d.card(self.b.address)[0])):
                    WorkQueue(d, clock=lambda: self.t).tick(self.host)
            finally:
                d.close()

        self.host.observe = observe
        with ThreadPoolExecutor(1) as pool:
            first = pool.submit(worker)
            try:
                self.assertTrue(observing.wait(5))
                self.assertEqual(self.q.tick(self.host), [])
                self.q.control(self.mid, 'cancel')
            finally:
                finish.set()
            first.result()
        self.assertEqual(self.work()['state'], 'cancelled')
        self.assertFalse(self.host.actions)

    def test_message_phase_cannot_validate_goal_even_with_digest(self):
        self.a.send(self.b.address, '[실패] INCOMPLETE', self.mid, phase='failed')
        key = self.track()['effect']
        row, = action(self.a, 'work', ['list'])['work']
        self.assertEqual(row['message_terminal']['phase'], 'failed')
        self.assertEqual(row['state'], 'ready')
        self.host.results[key] = Observation('verified', 'b'*64)
        self.assertEqual(self.tick()['state'], 'handoff')
        self.assertFalse(self.host.actions)

    def test_unknown_write_blocks_revision_and_blind_redispatch(self):
        key = self.track()['effect']
        self.host.perform = lambda work: None
        self.tick()
        self.host.results[key] = Observation.incomplete('revision')
        self.assertEqual(self.tick()['state'], 'retry')
        self.assertFalse(self.a.outbox())
        self.assertEqual(self.work()['effect'], key)

    def test_expiry_during_observe_blocks_dispatch(self):
        self.track(expires=self.t + 15)

        def observe(w):
            self.t += 16
            return Observation('absent')

        self.host.observe = observe
        self.assertEqual(self.tick()['state'], 'expired')
        self.assertFalse(self.host.actions)

    def test_wrong_origin_missing_proof_and_unrelated_followup(self):
        self.track(steps=[('apply', True)])
        self.tick()
        unrelated = self.a.send(self.b.address, 'synthetic unrelated')['accepted']
        self.follow(parent=unrelated)
        self.assertEqual(self.tick()['state'], 'waiting')
        with self.a.db:
            self.a.db.execute('DELETE FROM received_evidence WHERE mid=?', (self.mid,))
        self.assertEqual(self.tick()['state'], 'expired')
        self.assertFalse(self.host.actions)

    def test_cycle_runs_without_new_input_and_keeps_undelivered_local_handoff(self):
        self.host.admissions = lambda: [dict(mid=self.mid, **self.spec)]
        with patch.dict(os.environ, MUNINN_CONTINUE='0'):
            self.assertFalse(work_cycle(self.a, self.host)['enabled'])
            self.assertIsNone(self.work())
        delivered = {}

        def put(notice):
            delivered.setdefault(notice['key'], notice['target'])
            if notice['target'] == 'owner':
                raise TimeoutError('local receipt lost')
            return 'a'*64

        self.host.enqueue_handoff = put
        self.host.observe = lambda w: Observation.incomplete('busy')
        def cycle():
            return work_cycle(self.a, self.host, clock=lambda: self.t)

        cycle()
        self.assertEqual(self.work()['state'], 'retry')
        self.host.admissions = lambda: []
        self.t += self.spec['stall']
        self.assertEqual(cycle()['pending'], 1)
        self.assertEqual(set(delivered.values()), {'owner', 'user'})
        self.assertEqual(self.work()['reason'], 'stalled')
        self.host.enqueue_handoff = lambda n: 'f'*64 if n['key'] in delivered else None
        self.assertEqual(cycle()['pending'], 1)
        self.t += 60
        self.assertEqual(cycle()['pending'], 0)
        self.assertEqual(list(self.q.pending_handoffs()), [])

    def test_retry_limit_readback_even_after_lost_last_write(self):
        key = self.track()['effect']
        self.host.results[key] = Observation('absent', retry_safe=True)

        def timeout(w):
            self.host.actions.append(w['effect'])
            if len(self.host.actions) == 4:
                self.host.submissions.add(key)
                self.host.results[key] = Observation('verified', 'b'*64)
            raise TimeoutError()

        self.host.perform = timeout
        for delay in (30, 120, 600, 600):
            self.assertEqual(self.tick()['due'], self.t + delay)
            self.t += delay
        self.assertEqual(self.tick()['state'], 'completed')
        self.assertEqual(self.host.actions, [key]*4)

    def test_switch_off_and_late_expiry_cannot_bypass_approval(self):
        self.track(steps=[('apply', True)], expires=self.t + 60)
        self.tick()
        self.follow()
        self.q.control(self.mid, 'pause')
        with patch.dict(os.environ, MUNINN_CONTINUE='0'):
            with self.assertRaises(ValueError):
                self.q.control(self.mid, 'resume')
        self.t += 60
        self.assertEqual(self.tick()['state'], 'expired')
        self.assertFalse(self.host.actions)

    def test_public_gateway_does_not_replay_tracked_input_even_when_disabled(self):
        from gateway_input import eligible, after_poll
        self.host.admissions = lambda: [dict(mid=self.mid, **self.spec)]
        rows = action(self.a, 'poll', [])
        self.assertTrue(eligible(rows[0], self.b.address))
        with patch('online.locked_device') as lock:
            lock.return_value.__enter__.return_value = self.a
            after_poll(rows, self.b.address, self.host)
            self.assertFalse(eligible(rows[0], self.b.address))
            self.assertEqual(len(self.host.actions), 1)
            self.host.admissions = lambda: []
            after_poll([], self.b.address, self.host)
            self.assertEqual(self.work()['state'], 'completed')
        with patch.dict(os.environ, MUNINN_CONTINUE='0'):
            saved = action(self.a, 'poll', [])[0]
            self.assertEqual(saved['reply_action'], 'hold')
            self.assertFalse(eligible(saved, self.b.address))

    def test_cycle_rejects_cross_peer_and_limits_local_delivery_attempts(self):
        self.host.admissions = lambda: [dict(mid=self.mid, **self.spec)]
        res = work_cycle(self.a, self.host, clock=lambda: self.t, peer=self.c.address)
        self.assertEqual(res['rejected'], [self.mid])
        self.assertIsNone(self.work())
        self.track()
        self.host.admissions = lambda: []
        self.host.observe = lambda w: Observation('permanent')
        seen = []

        def reject(notice):
            seen.append(notice)
            raise TimeoutError()

        self.host.enqueue_handoff = reject
        for _ in range(6):
            work_cycle(self.a, self.host, clock=lambda: self.t, peer=self.b.address)
            self.t += 1000
        self.assertEqual(len(seen), 6)
        self.assertEqual(seen[:2], seen[-2:])
        self.assertEqual(len(list(self.q.pending_handoffs())), 2)

    def test_waiting_is_idle_and_removed_approval_proof_blocks_effect(self):
        self.track(steps=[('apply', True)])
        self.tick()
        with patch.object(self.a, 'api', side_effect=AssertionError('idle directory lookup')):
            self.assertEqual(self.q.tick(self.host), [])
        approval = self.follow()

        def observe(w):
            with self.a.db:
                self.a.db.execute('DELETE FROM received_evidence WHERE mid=?', (approval,))
            return Observation('absent')

        self.host.observe = observe
        self.assertEqual(self.tick()['state'], 'expired')
        self.assertFalse(self.host.actions)

    def test_notification_permission_must_hold_at_arrival_and_at_send(self):
        self.track(steps=[('apply', True)])
        action(self.a, 'reply-policy', [self.b.address, 'off'])
        self.assertEqual(self.tick()['reason'], 'reply_not_authorized')
        self.mid = self.b.send(self.a.address, 'synthetic')['accepted']
        self.a.sync()
        action(self.a, 'reply-policy', [self.b.address, 'auto'])
        self.track(steps=[('apply', True)])
        self.assertEqual(self.tick()['reason'], 'reply_not_authorized')
        self.assertFalse(self.a.outbox())
        self.assertFalse(self.host.actions)

    def delay_directory(self, change):
        api = self.a.api
        changed = False

        def lookup(path, *args, **kwargs):
            nonlocal changed
            result = api(path, *args, **kwargs)
            if not changed and path == '/card/' + self.b.address and self.a.outbox():
                changed = True
                change()
            return result

        return patch.object(self.a, 'api', lookup)

    def assert_no_notification(self):
        row, = self.a.outbox()
        self.assertEqual(row['state'], 'suppressed')
        self.assertEqual(self.b.sync()['saved'], 0)
        self.assertFalse(self.b.inbox())
        other = Online(self.a.folder.parent, cipher=self.a.vault.cipher)
        self.addCleanup(other.close)
        with self.assertRaises(ValueError):
            action(other, 'retry', [row['mid']])
        key, = other.db.execute('SELECT id FROM app_sends WHERE mid=?', (row['mid'],)).fetchone()
        with self.assertRaises(ValueError):
            other.send(self.b.address, 'synthetic approval', self.mid, app_key=key)
        self.assertEqual(self.b.sync()['saved'], 0)

    def test_question_expiry_during_directory_check_is_not_retryable(self):
        self.track(steps=[('apply', True)], expires=self.t + 5)
        with self.delay_directory(lambda: setattr(self, 't', self.t + 5)):
            self.assertEqual(self.tick()['state'], 'expired')
        self.assert_no_notification()

    def test_cancel_during_directory_check_suppresses_question(self):
        self.track(steps=[('apply', True)])
        with self.delay_directory(lambda: self.q.control(self.mid, 'cancel')):
            self.assertEqual(self.tick()['state'], 'cancelled')
        self.assert_no_notification()

    def test_permission_revoked_during_directory_check(self):
        self.track(steps=[('apply', True)])

        def revoke():
            self.host.allowed = lambda w, action: action != 'request'

        with self.delay_directory(revoke):
            self.assertEqual(self.tick()['state'], 'expired')
        self.assert_no_notification()

    def test_policy_changed_before_reminder(self):
        self.track(steps=[('apply', True)])
        self.tick()
        self.assertEqual(self.b.sync()['saved'], 1)
        self.t += 60
        api = self.a.api

        def revoke(path, *args, **kwargs):
            result = api(path, *args, **kwargs)
            if path == '/card/' + self.b.address and len(self.a.outbox()) == 2:
                action(self.a, 'reply-policy', [self.b.address, 'off'])
            return result

        with patch.object(self.a, 'api', revoke):
            self.assertIn(self.tick()['state'], ('expired', 'handoff'))
        self.assertEqual(self.b.sync()['saved'], 0)
        self.assertEqual(len(self.b.inbox()), 1)

    def test_execute_check_timeout_does_not_spend_attempt(self):
        key = self.track()['effect']
        allowed = self.host.allowed

        def timeout(w, op):
            if op == 'execute':
                raise TimeoutError()
            return allowed(w, op)

        with patch.object(self.host, 'allowed', timeout):
            w = self.tick()
            self.assertFalse(self.host.actions)
            self.assertEqual(w['attempts'], 0)
            self.assertEqual(w['due'], self.t + 30)
        self.t = w['due']
        self.assertEqual(self.tick()['attempts'], 1)
        self.assertEqual(self.tick()['state'], 'completed')
        self.assertEqual(self.host.actions, [(0, key)])

    def test_rejected_admission_survives_poll_restart_and_disable(self):
        from gateway_input import after_poll, eligible
        self.host.admissions = lambda: [dict(self.spec, mid=self.mid, expires=self.t-1)]
        with patch('online.locked_device') as lock:
            lock.return_value.__enter__.return_value = self.a
            rows = action(self.a, 'poll', [])
            after_poll(rows, self.b.address, self.host)
            self.assertFalse(eligible(rows[0], self.b.address))
            self.host.admissions = lambda: []
            rows = action(self.a, 'poll', [])
            after_poll(rows, self.b.address, self.host)
            self.assertFalse(eligible(rows[0], self.b.address))
        self.assertIsNone(self.work())
        other = Online(self.a.folder.parent, cipher=self.a.vault.cipher)
        self.addCleanup(other.close)
        with patch.dict(os.environ, MUNINN_CONTINUE='0'):
            row, = action(other, 'poll', [])
            self.assertEqual(row['reply_action'], 'hold')
            self.assertFalse(eligible(row, self.b.address))
        self.assertFalse(self.host.actions)
        self.assertFalse(self.a.outbox())
        # Only an explicitly valid admission can take over the held original.
        self.track()
        self.assertEqual(self.tick()['state'], 'reconcile')

    def test_invalid_admissions_do_not_starve_existing_or_later_work(self):
        self.track()
        self.tick()
        second = self.b.send(self.a.address, 'second')['accepted']
        self.a.sync()
        self.host.admissions = lambda: [
            None, dict(self.spec, mid='invalid'), {'mid': []}, {}, dict(self.spec, mid=second)]
        delivered = []
        self.host.enqueue_handoff = lambda n: delivered.append(n['target']) or 'd'*64
        perform = self.host.observe
        self.host.observe = lambda w: (Observation('permanent') if w['id'] == second else perform(w))
        result = work_cycle(self.a, self.host, clock=lambda: self.t, peer=self.b.address)
        self.assertEqual(result['invalid'], 4)
        self.assertEqual(result['rejected'], [])
        self.assertEqual(self.work()['state'], 'completed')
        self.assertEqual(self.q.get(second)['state'], 'failed')
        self.assertCountEqual(delivered, ['owner', 'user'])

    def test_pause_during_request_signing_stops_before_transport(self):
        from network import issue_request
        self.track(steps=[('apply', True)])

        def delay(address, signer, path, payload):
            packet = issue_request(address, signer, path, payload)
            if path == '/envelopes':
                self.q.control(self.mid, 'pause')
            return packet

        with patch('online.issue_request', delay):
            self.assertEqual(self.tick()['state'], 'paused')
        self.assert_no_notification()
        self.q.control(self.mid, 'resume')
        self.assertEqual(self.tick()['reason'], 'notification_blocked')
        self.assertFalse(self.b.inbox())

    def test_guarded_send_lost_receipt_reconciles_without_retry(self):
        self.track(steps=[('apply', True)])
        send = self.a.transports['local'].send

        def timeout(*args, **kwargs):
            send(*args, **kwargs)
            raise TimeoutError()

        with patch.object(self.a.transports['local'], 'send', timeout):
            self.assertEqual(self.tick()['state'], 'retry')
        row, = self.a.outbox()
        self.assertEqual(row['state'], 'guarded')
        with self.assertRaises(ValueError):
            self.a.retry(row['mid'])
        self.assertEqual(self.b.sync()['saved'], 1)
        self.t += 30
        self.assertEqual(self.tick()['wait']['sent'], [row['mid']])
        self.assertEqual(self.a.outbox()[0]['state'], 'accepted')
        with self.assertRaises(ValueError):
            self.a.retry(row['mid'])
        self.assertEqual(self.b.sync()['saved'], 0)
        self.assertEqual(len(self.a.outbox()), 1)

    def test_dispatch_checkpoint_failure_does_not_spend_attempt(self):
        self.track()
        save = self.q._save

        def fail(w):
            if w['reason'] == 'dispatch':
                raise TimeoutError()
            save(w)

        with patch.object(self.q, '_save', fail):
            self.assertEqual(self.tick()['attempts'], 0)
        self.assertFalse(self.host.actions)
        self.t += 30
        self.assertEqual(self.tick()['attempts'], 1)
        self.assertEqual(self.tick()['state'], 'completed')

    def test_rejection_is_bound_to_local_sender_and_original(self):
        from gateway_input import eligible
        self.host.admissions = lambda: [dict(self.spec, mid=self.mid, expires=self.t-1)]
        work_cycle(self.a, self.host, peer=self.c.address)
        self.assertTrue(eligible(action(self.a, 'poll', [])[0], self.b.address))
        work_cycle(self.a, self.host, peer=self.b.address)
        other = self.b.send(self.a.address, 'unrelated')['accepted']
        rows = {r['mid']: r for r in action(self.a, 'poll', [])}
        self.assertFalse(eligible(rows[self.mid], self.b.address))
        self.assertTrue(eligible(rows[other], self.b.address))
        self.assertEqual(rows[other]['reply_action'], 'agent')

    def test_directory_refusal_before_post_is_suppressed_not_ambiguous(self):
        self.track(steps=[('apply', True)])
        api = self.a.api

        def refuse(path, *args, **kwargs):
            info = api(path, *args, **kwargs)
            if path == '/card/' + self.b.address and self.a.outbox():
                return dict(info, approved=False, first_contact='contacts')
            return info

        with patch.object(self.a, 'api', refuse), patch.object(
                self.a.transports['local'], 'send') as send:
            w = self.tick()
            send.assert_not_called()
        self.assertEqual((w['state'], w['reason']), ('expired', 'authority_lost'))
        self.assert_no_notification()

    def test_early_network_rechecks_do_not_use_up_approval_reminders(self):
        start = self.t
        self.track(steps=[('apply', True)], interval=3600, stall=9000)
        initial = self.tick()
        for offset in (1, 32, 63):
            self.t = start + offset
            self.follow('not an approval')
            with patch.object(self.host, 'accept', side_effect=TimeoutError):
                self.assertEqual(self.tick()['due'], self.t + 30)
            self.t += 30
            self.tick()
        self.assertEqual((len(self.a.outbox()), self.work()['state']), (1, 'waiting'))
        self.assertEqual(self.work()['due'], start + 3600)
        self.assertEqual(self.work()['progress'], start)
        self.assertEqual(self.work()['wait']['key'], initial['wait']['key'])
        self.assertEqual(len(self.work()['wait']['ignored']), 3)
        self.assertFalse(list(self.q.pending_handoffs()))
        self.t = start + 120
        approved = self.follow()
        self.assertEqual(self.tick()['approval'], approved)
        self.assertEqual(self.tick()['state'], 'completed')
        self.assertEqual(self.host.actions, [(0, initial['effect'])])

    def test_reopen_pause_resume_preserves_revision_and_reminder_clock(self):
        key = self.track()['effect']
        self.host.results[key] = Observation.incomplete('revision')
        first = self.tick()
        self.t += 1
        self.follow('not a revision')
        with patch.object(self.host, 'allowed', side_effect=TimeoutError):
            retry = self.tick()
        self.q.control(self.mid, 'pause')
        other = Online(self.a.folder.parent, cipher=self.a.vault.cipher)
        self.addCleanup(other.close)
        self.q = WorkQueue(other, clock=lambda: self.t)
        self.q.control(self.mid, 'resume')
        self.t = retry['due'] - 1
        self.assertEqual(self.q.tick(self.host), [])
        self.t += 1
        w = self.tick()
        self.assertEqual((w['state'], w['reason'], w['due']), ('waiting', None, first['due']))
        self.assertEqual(self.q.summary()['work'][0]['next'], 'revision')
        self.assertEqual(self.q.tick(self.host), [])
        self.t = first['due'] - 1
        self.assertEqual(self.q.tick(self.host), [])
        self.t += 1
        self.assertEqual(len(self.tick()['wait']['sent']), 2)
        self.assertEqual(self.work()['due'], self.t + 60)
        self.assertEqual(self.q.tick(self.host), [])
        self.follow()
        self.assertEqual(self.tick()['state'], 'reconcile')
        self.assertEqual(self.tick()['state'], 'completed')

    def test_recheck_budget_persists_and_does_not_bypass_backoff(self):
        self.track(steps=[('apply', True)], interval=3600, stall=9000)
        self.tick()
        self.t += 1
        with patch.object(self.host, 'accept', side_effect=TimeoutError) as check:
            for count, delay in enumerate((30, 120, 600), 1):
                self.follow('not an approval')
                w = self.tick()
                self.assertEqual((w['state'], w['due'], w['errors']), ('retry', self.t + delay, count))
                self.q = WorkQueue(self.a, clock=lambda: self.t)
                self.t += delay - 1
                self.assertEqual(self.q.tick(self.host), [])
                self.t += 1
            self.assertEqual(self.tick()['reason'], 'network_exhausted')
            self.assertEqual(check.call_count, 4)
        self.assertEqual(len(self.a.outbox()), 1)
        self.assertEqual(len(list(self.q.pending_handoffs())), 2)

    def test_retry_past_reminder_does_not_send_before_backoff_or_catch_up(self):
        self.track(steps=[('apply', True)], interval=10)
        self.tick()
        self.t += 1
        self.follow('not an approval')
        with patch.object(self.host, 'accept', side_effect=TimeoutError):
            retry = self.tick()
        self.t += 9
        self.assertEqual(self.q.tick(self.host), [])
        self.t = retry['due']
        self.assertEqual(len(self.tick()['wait']['sent']), 2)
        self.assertEqual(self.work()['due'], self.t + 10)
        self.assertEqual(self.q.tick(self.host), [])

    def test_legacy_wait_keeps_known_deadline_on_next_error(self):
        self.track(steps=[('apply', True)])
        old = self.tick()
        old['wait'].pop('reminder_due', None)
        with self.q._write():
            self.q._save(old)
        self.t += 2
        self.follow('not an approval')
        with patch.object(self.host, 'allowed', side_effect=TimeoutError):
            retry = self.tick()
        self.t = retry['due']
        self.assertEqual(self.tick()['due'], old['due'])
        self.assertEqual(len(self.a.outbox()), 1)
        self.t = old['due']
        self.assertEqual(len(self.tick()['wait']['sent']), 2)

    def test_legacy_retry_without_deadline_defers_once_and_accepts_reply(self):
        self.track(steps=[('apply', True)])
        old = self.tick()
        self.follow('not an approval')
        old['wait'].pop('reminder_due', None)
        old.update(state='retry', reason='network', errors=1, due=self.t+31)
        with self.q._write():
            self.q._save(old)
        self.t = old['due']
        restored = self.tick()
        self.assertEqual((restored['state'], len(self.a.outbox())), ('waiting', 1))
        self.assertEqual(restored['due'], self.t + 60)
        self.q = WorkQueue(self.a, clock=lambda: self.t)
        self.t += 1
        self.assertEqual(self.q.tick(self.host), [])
        approved = self.follow()
        self.assertEqual(self.tick()['approval'], approved)

    def test_verification_must_finish_before_previous_step_deadline(self):
        for steps in ([('prepare', False)], [('prepare', False), ('apply', False)]):
            for elapsed in (89, 90, 91):
                with self.subTest(steps=len(steps), elapsed=elapsed):
                    self.t += 1001  # isolate even a failed subcase from the next tick
                    self.mid = self.b.send(self.a.address, 'synthetic timed goal')['accepted']
                    self.a.sync()
                    self.host = Adapter()
                    first = self.track(steps=steps, stall=90, expires=self.t+1000)
                    self.tick()
                    verify = self.host.verify_goal

                    def slow_verify(w, evidence):
                        self.t += elapsed
                        return verify(w, evidence)

                    with patch.object(self.host, 'verify_goal', slow_verify):
                        w = self.tick()
                    if elapsed >= 90:
                        self.assertEqual((w['state'], w['reason']), ('handoff', 'stalled'))
                        self.assertEqual((w['index'], w['progress']), (0, first['progress']))
                        self.assertFalse(w['history'])
                        self.assertEqual(len(w['notices']), 2)
                        self.tick()
                        self.assertEqual(self.host.actions, [(0, first['effect'])])
                    else:
                        if len(steps) == 2:
                            self.assertEqual((w['state'], w['index'], w['progress']), ('ready', 1, self.t))
                            self.tick()
                        self.assertEqual(self.tick()['state'], 'completed')
                        self.assertEqual(len(self.host.actions), len(steps))

    def test_legacy_retry_reconciles_existing_reminder_without_resend(self):
        self.track(steps=[('apply', True)])
        self.tick()
        self.t += 60
        send = self.a.transports['local'].send

        def timeout(*args, **kwargs):
            send(*args, **kwargs)
            raise TimeoutError()

        with patch.object(self.a.transports['local'], 'send', timeout):
            old = self.tick()
        self.assertEqual(old['state'], 'retry')
        old['wait'].pop('reminder_due', None)
        with self.q._write():
            self.q._save(old)
        self.b.sync()
        self.t = old['due']
        with patch.object(self.a, 'send', side_effect=AssertionError('duplicate reminder')):
            restored = self.tick()
        self.assertEqual((restored['state'], len(restored['wait']['sent'])), ('waiting', 2))
        self.assertEqual(restored['due'], self.t + 60)
        self.assertEqual(len(self.a.outbox()), 2)

    def test_expiry_wins_when_verification_hits_both_deadlines(self):
        self.track(steps=[('prepare', False), ('apply', False)], stall=90, expires=self.t+90)
        self.tick()
        observe = self.host.observe

        def slow_observe(w):
            self.t += 90
            return observe(w)

        with patch.object(self.host, 'observe', slow_observe):
            w = self.tick()
        self.assertEqual((w['state'], w['reason'], w['index']), ('expired', 'authority_expired', 0))
        self.assertFalse(w['history'])
        self.assertEqual(len(self.host.actions), 1)
