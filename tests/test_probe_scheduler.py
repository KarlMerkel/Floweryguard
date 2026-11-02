"""Общий ограниченный поиск: продолжение, совместное ожидание, отмена и очередность."""
from concurrent.futures import ThreadPoolExecutor
import threading
import time
import unittest

from flowguard.probe_scheduler import ProbeScheduler


class ProbeSchedulerTests(unittest.TestCase):
    def make(self, probe, **kwargs):
        scheduler = ProbeScheduler(probe, **kwargs)
        self.addCleanup(scheduler.close)
        return scheduler

    def wait_for(self, predicate):
        deadline = time.monotonic() + 1
        while not predicate() and time.monotonic() < deadline:
            time.sleep(.005)
        self.assertTrue(predicate())

    def test_third_candidate_is_tried_in_same_call(self):
        calls = []
        scheduler = self.make(lambda scope, pair, timeout: calls.append(pair) or pair == 'third')
        result = scheduler.run(('wifi', 'host', 443), ['first', 'second', 'third'], 1)
        self.assertEqual((result.status, result.route), ('found', 'third'))
        self.assertEqual(set(calls), {'first', 'second', 'third'})

    def test_identical_search_is_shared_and_one_cancel_does_not_cancel_another(self):
        entered, release, cancelled = threading.Event(), threading.Event(), threading.Event()
        calls = []

        def probe(scope, pair, timeout):
            calls.append(pair)
            entered.set()
            release.wait(2)
            return True

        scheduler = self.make(probe)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(scheduler.run, ('wifi', 'host', 443), ['one'], 1, cancelled.is_set)
            self.assertTrue(entered.wait(1))
            second = pool.submit(scheduler.run, ('wifi', 'host', 443), ['one'], 1)
            try:
                self.wait_for(lambda: scheduler.snapshot()['waiters'] == 2)
                cancelled.set()
                self.assertEqual(first.result(.5).status, 'cancelled')
                self.assertFalse(second.done())
            finally:
                release.set()
            self.assertEqual(second.result(1).status, 'found')
        self.assertEqual(calls, ['one'])

    def test_slow_losing_probe_does_not_block_free_slot_for_other_host(self):
        entered, release = threading.Event(), threading.Event()

        def probe(scope, pair, timeout):
            if pair == 'slow':
                entered.set()
                release.wait(2)
                return False
            if pair == 'winner':
                entered.wait(1)
            return True

        scheduler = self.make(probe)
        try:
            self.assertEqual(scheduler.run(('wifi', 'one', 443), ['slow', 'winner'], 1).status, 'found')
            self.assertEqual(scheduler.run(('wifi', 'two', 443), ['other'], .5).status, 'found')
        finally:
            release.set()

    def test_other_host_gets_turn_before_current_host_exhausts_candidates(self):
        first_two = threading.Barrier(3)
        release = threading.Event()
        calls = []
        active = [0, 0]
        lock = threading.Lock()

        def probe(scope, pair, timeout):
            with lock:
                calls.append((scope[1], pair))
                active[0] += 1
                active[1] = max(active)
            try:
                if pair in (0, 1):
                    first_two.wait(1)
                    release.wait(2)
                return scope[1] == 'two'
            finally:
                with lock:
                    active[0] -= 1

        scheduler = self.make(probe)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(scheduler.run, ('wifi', 'one', 443), list(range(8)), 1)
            first_two.wait(1)
            second = pool.submit(scheduler.run, ('wifi', 'two', 443), ['other'], 1)
            try:
                self.wait_for(lambda: scheduler.snapshot()['searches'] == 2)
            finally:
                release.set()
            self.assertEqual(second.result(1).status, 'found')
            self.assertEqual(first.result(1).status, 'exhausted')
        self.assertEqual(calls[2][0], 'two')
        self.assertLessEqual(active[1], 2)

    def test_search_capacity_waits_until_deadline_without_unbounded_queue(self):
        entered, release = threading.Event(), threading.Event()

        def probe(*args):
            entered.set()
            release.wait(2)
            return True

        scheduler = self.make(probe, max_searches=1)
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(scheduler.run, ('wifi', 'one', 443), ['one'], 1)
            self.assertTrue(entered.wait(1))
            try:
                start = time.monotonic()
                result = scheduler.run(('wifi', 'two', 443), ['two'], .1)
                self.assertEqual(result.status, 'capacity_timeout')
                self.assertGreaterEqual(time.monotonic() - start, .08)
                self.assertEqual(scheduler.snapshot()['searches'], 1)
            finally:
                release.set()
            first.result(1)

    def test_close_interrupts_wait_and_never_starts_queued_candidates(self):
        entered, release = threading.Event(), threading.Event()
        calls = []

        def probe(scope, pair, timeout):
            calls.append(pair)
            entered.set()
            release.wait(2)
            return False

        scheduler = self.make(probe, max_active=1)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(scheduler.run, ('wifi', 'one', 443), [1, 2, 3], 1)
            self.assertTrue(entered.wait(1))
            try:
                scheduler.close()
                self.assertEqual(future.result(.5).status, 'closed')
            finally:
                release.set()
        self.wait_for(lambda: scheduler.snapshot()['active'] == 0)
        self.assertEqual(calls, [1])

    def test_expired_waiter_does_not_launch_more_work(self):
        release = threading.Event()
        calls = []

        def probe(scope, pair, timeout):
            calls.append(pair)
            release.wait(1)
            return False

        scheduler = self.make(probe, max_active=1)
        try:
            result = scheduler.run(('wifi', 'one', 443), [1, 2], .05)
            self.assertEqual(result.status, 'timeout')
        finally:
            release.set()
        self.wait_for(lambda: scheduler.snapshot()['active'] == 0)
        self.assertEqual(calls, [1])

    def test_probe_exception_does_not_abort_remaining_candidates(self):
        def probe(scope, pair, timeout):
            if pair == 1:
                raise OSError('test')
            return True
        scheduler = self.make(probe, max_active=1)
        self.assertEqual(scheduler.run(('wifi', 'one', 443), [1, 2], 1).route, 2)
