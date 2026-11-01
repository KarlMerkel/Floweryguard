"""Доказательства маршрута не подменяют неизвестное завершение HTTPS успехом."""
import unittest

from flowguard.route_evidence import RouteEvidence, RouteKey, Observation


class RouteEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.now = 10.0
        self.store = RouteEvidence(clock=lambda: self.now, ttl=300, max_routes=3, max_attempts=4)
        self.route = RouteKey('wifi', 'CDN.DiscordApp.COM.', 443, '192.0.2.1', 'direct')

    def event(self, attempt='one', outcome='transfer_progress', start=0, stamp=1,
              route=None, source='client', received=80000):
        return Observation(route or self.route, attempt, source, outcome, start, stamp,
                           received_bytes=received)

    def test_tls_and_bytes_do_not_confirm_http_completion(self):
        for source, outcome in (('probe', 'tls_verified'), ('client', 'transfer_progress'),
                                ('client', 'transport_closed')):
            event = self.event(attempt=outcome, source=source, outcome=outcome)
            self.assertIsNone(event.http_complete)
            self.store.record(event)
        summary = self.store.summary(self.route)
        self.assertEqual(summary.completed_controls, 0)
        self.assertEqual(summary.tls_verified, 1)
        self.assertEqual(summary.progress, 1)

    def test_repeated_progress_is_one_observation_and_expired_duplicates_do_not_refresh(self):
        self.store.record(self.event())
        self.assertFalse(self.store.record(self.event()))
        self.store.record(self.event(stamp=5, received=160000))
        self.assertEqual(self.store.summary(self.route).progress, 1)
        self.now = 306
        self.assertFalse(self.store.record(self.event(stamp=5)))
        self.assertEqual(self.store.summary(self.route).attempts, 0)

    def test_late_progress_from_old_connection_cannot_erase_new_failure(self):
        self.store.record(self.event(start=0, stamp=2))
        self.store.record(self.event('two', 'incomplete_record', start=3, stamp=5))
        self.store.record(self.event(start=0, stamp=9))
        summary = self.store.summary(self.route)
        self.assertEqual(summary.suspect, 1)
        self.assertEqual(summary.preference, 'mixed')
        self.store.record(self.event('three', start=6, stamp=10))
        self.assertEqual(self.store.summary(self.route).preference, 'progress')

    def test_final_failure_replaces_progress_of_same_attempt(self):
        self.store.record(self.event())
        self.store.record(self.event(outcome='incomplete_record', stamp=5))
        self.assertEqual(self.store.summary(self.route).preference, 'suspect')
        self.assertFalse(self.store.record(self.event(stamp=3)))
        self.assertFalse(self.store.record(self.event(stamp=7)))

    def test_cancellation_after_bytes_is_not_a_failure_or_completion(self):
        self.store.record(self.event(outcome='client_closed'))
        summary = self.store.summary(self.route)
        self.assertEqual(summary.suspect, 0)
        self.assertEqual(summary.preference, 'unknown')
        self.assertEqual(summary.completed_controls, 0)

    def test_probe_failure_does_not_cancel_client_progress(self):
        self.store.record(self.event())
        self.store.record(self.event('probe', 'tls_timeout', start=2, stamp=4, source='probe'))
        summary = self.store.summary(self.route)
        self.assertEqual(summary.preference, 'progress')
        self.assertEqual(summary.probe_failures, 1)

    def test_only_control_request_can_confirm_its_own_completion(self):
        event = self.event(source='control', outcome='control_complete')
        self.assertTrue(event.http_complete)
        self.store.record(event)
        self.assertEqual(self.store.summary(self.route).completed_controls, 1)
        with self.assertRaises(ValueError):
            self.event(source='client', outcome='control_complete')

    def test_scope_is_exact(self):
        self.store.record(self.event())
        alternatives = [RouteKey('other', 'cdn.discordapp.com', 443, '192.0.2.1', 'direct'),
                        RouteKey('wifi', 'media.discordapp.net', 443, '192.0.2.1', 'direct'),
                        RouteKey('wifi', 'cdn.discordapp.com', 8443, '192.0.2.1', 'direct'),
                        RouteKey('wifi', 'cdn.discordapp.com', 443, '192.0.2.2', 'direct'),
                        RouteKey('wifi', 'cdn.discordapp.com', 443, '192.0.2.1', 'multi_split')]
        for route in alternatives:
            self.assertEqual(self.store.summary(route).attempts, 0)
        self.assertEqual(self.route.host, 'cdn.discordapp.com')

    def test_memory_is_bounded_and_cleared(self):
        for i in range(20):
            self.store.record(self.event(str(i)))
        self.assertEqual(self.store.summary(self.route).attempts, 4)
        for i in range(4):
            route = RouteKey('wifi', 'host%d.example' % i, 443, '192.0.2.1', 'direct')
            self.store.record(self.event(route=route))
        self.assertEqual(self.store.summary(self.route).attempts, 0)
        self.store.clear()
        self.assertEqual(self.store.summary(route).attempts, 0)

    def test_invalid_times_and_negative_bytes_are_rejected(self):
        for start, stamp in ((5, 1), (0, float('nan')), (0, float('inf'))):
            with self.assertRaises(ValueError):
                self.event(start=start, stamp=stamp)
        with self.assertRaises(ValueError):
            self.event(received=-1)

    def test_new_probe_does_not_overrule_client_truncation(self):
        self.store.record(self.event(outcome='incomplete_record', stamp=2))
        self.store.record(self.event('probe', 'tls_verified', start=3, stamp=5, source='probe'))
        self.assertEqual(self.store.summary(self.route).preference, 'suspect')

    def test_future_events_and_changed_attempt_origin_are_rejected(self):
        self.assertFalse(self.store.record(self.event(stamp=11)))
        self.store.record(self.event())
        self.assertFalse(self.store.record(self.event(start=2, stamp=5)))
        self.assertEqual(self.store.summary(self.route).attempts, 1)

    def test_shared_store_handles_concurrent_connections(self):
        from concurrent.futures import ThreadPoolExecutor
        store = RouteEvidence(clock=lambda: self.now, max_attempts=16)
        with ThreadPoolExecutor(max_workers=8) as pool:
            accepted = list(pool.map(lambda i: store.record(self.event(str(i))), range(8)))
        self.assertTrue(all(accepted))
        self.assertEqual(store.summary(self.route).attempts, 8)
