"""Результат передачи управляет точной парой маршрута без правил по сайтам."""
import socket
import threading
import unittest
from unittest.mock import Mock, patch

from flowguard.proxy import DPIBypassProxy, _set_socket_meta
from flowguard.route_evidence import RouteEvidence, RouteKey, Observation
from flowguard.route_health import RouteHealth, TransferProgress


def records(count=5):
    return (b'\x17\x03\x03\x40\x00' + b'x' * 16384) * count


class RouteFeedbackTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.proxy = object.__new__(DPIBypassProxy)
        self.proxy.config = None
        self.proxy.timeout, self.proxy.buffer_size = 15, 65536
        self.proxy.is_running = True
        self.proxy.bytes_rx = self.proxy.bytes_tx = 0
        self.proxy.route_health = RouteHealth(clock=lambda: self.now)
        self.proxy.route_evidence = RouteEvidence(clock=lambda: self.now)
        self.proxy.strategy_engine = Mock(_current_network='wifi')
        self.proxy.strategy_engine.get_user_override.return_value = None
        self.proxy.strategy_engine.allowed_strategy.side_effect = lambda name: name
        self.proxy.strategy_engine.get_fallback_strategy.return_value = 'tls_record_frag'
        self.proxy._whitelist_lock = threading.Lock()
        self.proxy.whitelist_domains = set()
        self.host, self.ip, self.method = 'arbitrary.example', '104.21.32.39', 'direct'
        self.scope = ('wifi', self.host, 443, self.ip)

    def pipe(self, long_lived=False):
        client, upstream = Mock(spec=socket.socket), Mock(spec=socket.socket)
        _set_socket_meta(upstream, self.ip, .01)
        self.proxy._pipe_tls(client, upstream, self.host, self.method, 443,
                             long_lived, 'wifi')

    def test_server_error_after_complete_records_changes_next_strategy(self):
        for long_lived in (False, True):
            with self.subTest(long_lived=long_lived):
                progress = TransferProgress()
                data = records(1)
                progress.received(len(data), self.now, data=data)
                with patch('flowguard.proxy.time.monotonic', side_effect=lambda: self.now), \
                        patch('flowguard.proxy.relay_tls', return_value=(progress, 'server_error')):
                    self.pipe(long_lived)
                self.assertEqual(self.proxy.route_health.status(*self.scope), 'suspect')
                self.assertNotEqual(self.proxy._strategy_after_stall(
                    self.host, 443, self.ip, self.method), self.method)
        self.proxy.strategy_engine.record_success.assert_not_called()
        self.proxy.strategy_engine.record_failure.assert_not_called()

    def test_old_progress_and_close_cannot_erase_new_failure_or_reward_it(self):
        calls = [0]

        def relay(client, upstream, running, timeout, capacity, account, on_progress, **kwargs):
            calls[0] += 1
            progress = TransferProgress()
            data = records()
            progress.received(len(data), self.now, data=data)
            account('rx', len(data))
            if calls[0] == 2:
                self.now = 103.0
                return progress, 'server_error'
            self.now = 101.0
            on_progress()
            self.now = 102.0
            self.pipe()
            self.now = 104.0
            on_progress()
            return progress, 'server_eof'

        with patch('flowguard.proxy.time.monotonic', side_effect=lambda: self.now), \
                patch('flowguard.proxy.relay_tls', side_effect=relay), \
                patch('flowguard.proxy.mark_ip_working') as working:
            self.pipe()
        self.assertEqual(self.proxy.route_health.status(*self.scope), 'suspect')
        self.assertIn(self.method, self.proxy.route_health.stalled_strategies(*self.scope))
        self.proxy.strategy_engine.record_success.assert_not_called()
        self.assertEqual(working.call_count, 1)

    def test_evidence_rejects_stale_positive_hint_for_same_pair_only(self):
        route = RouteKey('wifi', self.host, 443, self.ip, self.method)
        self.proxy.route_evidence.record(Observation(route, 'failed', 'client', 'server_error', 98, 99))
        self.proxy.route_health.record_strategy(*self.scope, self.method, 'progress')
        self.assertNotEqual(self.proxy._strategy_after_stall(self.host, 443, self.ip, self.method), self.method)
        self.assertEqual(self.proxy._strategy_after_stall('other.example', 443, self.ip, self.method), self.method)

    def test_complete_short_close_does_not_become_failure(self):
        progress = TransferProgress()
        data = records(1)
        progress.received(len(data), self.now, data=data)
        with patch('flowguard.proxy.time.monotonic', side_effect=lambda: self.now), \
                patch('flowguard.proxy.relay_tls', return_value=(progress, 'server_eof')):
            self.pipe()
        self.assertEqual(self.proxy.route_health.status(*self.scope), 'unknown')

    def test_new_client_progress_can_recover_but_certificate_probe_cannot(self):
        route = RouteKey('wifi', self.host, 443, self.ip, self.method)
        self.proxy.route_evidence.record(Observation(route, 'failed', 'client', 'server_error', 98, 99))
        self.proxy.route_evidence.record(Observation(route, 'probe', 'probe', 'tls_verified', 99, 100))
        self.assertIn(self.method, self.proxy.route_evidence.suspect_strategies(*self.scope))

        def relay(client, upstream, running, timeout, capacity, account, on_progress, **kwargs):
            self.now = 102.0
            data = records()
            progress = TransferProgress()
            progress.received(len(data), self.now, data=data)
            account('rx', len(data))
            on_progress()
            return progress, 'server_eof'

        self.now = 101.0
        with patch('flowguard.proxy.time.monotonic', side_effect=lambda: self.now), \
                patch('flowguard.proxy.relay_tls', side_effect=relay), \
                patch('flowguard.proxy.mark_ip_working'):
            self.pipe()
        self.assertEqual(self.proxy.route_health.status(*self.scope), 'progress')
        self.assertNotIn(self.method, self.proxy.route_evidence.suspect_strategies(*self.scope))
        self.proxy.strategy_engine.record_success.assert_called_once()

    def test_manual_strategy_still_has_priority_over_automatic_evidence(self):
        route = RouteKey('wifi', self.host, 443, self.ip, self.method)
        self.proxy.route_evidence.record(Observation(route, 'failed', 'client', 'server_error', 98, 99))
        self.proxy.strategy_engine.get_user_override.return_value = self.method
        self.assertEqual(self.proxy._strategy_after_stall(self.host, 443, self.ip, self.method), self.method)

    def test_progress_cache_update_is_serialized_with_failure_observation(self):
        route = RouteKey('wifi', self.host, 443, self.ip, self.method)
        entered, release, attempted, finished = (threading.Event() for _ in range(4))
        order = []

        def publish():
            entered.set()
            release.wait(2)
            order.append('progress')

        def failure():
            attempted.set()
            self.proxy.route_evidence.record(Observation(route, 'failed', 'client', 'server_error', 98, 99))
            order.append('failure')
            finished.set()

        writer = threading.Thread(target=lambda: self.proxy.route_evidence.publish_progress(route, publish))
        failed = threading.Thread(target=failure)
        writer.start()
        try:
            self.assertTrue(entered.wait(1))
            failed.start()
            self.assertTrue(attempted.wait(1))
            self.assertFalse(finished.wait(.05))
        finally:
            release.set()
            writer.join(3)
            if failed.ident is not None:
                failed.join(3)
        self.assertFalse(writer.is_alive())
        self.assertFalse(failed.is_alive())
        self.assertEqual(order, ['progress', 'failure'])
        self.assertFalse(self.proxy.route_evidence.publish_progress(route, lambda: order.append('stale')))
