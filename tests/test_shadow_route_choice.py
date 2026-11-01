"""Новый выбор сравнивается со старым, не изменяя выполняемые попытки."""
import time
import unittest
from unittest.mock import Mock

from flowguard.proxy import DPIBypassProxy
from flowguard.route_recovery import CDN_RECOVERY_CANDIDATES
from flowguard.route_evidence import RouteEvidence, RouteKey, Observation


class ShadowRouteChoiceTests(unittest.TestCase):
    def test_unknown_candidates_keep_their_order(self):
        evidence = RouteEvidence()
        routes = [RouteKey('wifi', 'discord.com', 443, ip, 'direct')
                  for ip in ('192.0.2.3', '192.0.2.1', '192.0.2.2')]
        self.assertEqual(evidence.rank(routes), routes)

    def test_recent_client_evidence_precedes_probe_only(self):
        evidence = RouteEvidence()
        now = time.monotonic()
        first = RouteKey('wifi', 'discord.com', 443, '192.0.2.1', 'direct')
        second = RouteKey('wifi', 'discord.com', 443, '192.0.2.2', 'multi_split')
        evidence.record(Observation(first, 'one', 'probe', 'tls_verified', now, now))
        evidence.record(Observation(second, 'two', 'client', 'transfer_progress', now, now))
        self.assertEqual(evidence.rank([first, second]), [second, first])

    def test_observer_does_not_reorder_candidates_or_start_more_probes(self):
        proxy = object.__new__(DPIBypassProxy)
        proxy.is_running = True
        proxy.config = None
        proxy.route_recovery = Mock()
        proxy.route_recovery.find.return_value = None
        proxy.route_evidence = RouteEvidence()
        proxy.route_health = Mock()
        proxy.route_health.proven_ips.return_value = []
        proxy.route_health.stalled_strategies.return_value = set()
        proxy.strategy_engine = Mock(_current_network='wifi')
        proxy.strategy_engine.allowed_strategy.side_effect = lambda name: name
        proxy._fixed_strategy = Mock(return_value=None)
        now = time.monotonic()
        preferred_by_evidence = RouteKey('wifi', 'discord.com', 443,
                                         CDN_RECOVERY_CANDIDATES[-1], 'tls_record_frag')
        proxy.route_evidence.record(Observation(
            preferred_by_evidence, 'previous', 'client', 'transfer_progress', now, now))
        with self.assertLogs('Flowery.Proxy', level='DEBUG') as captured:
            result = proxy._discover_tls_route('discord.com', 443, 'direct', 2.5)
        self.assertIsNone(result)
        self.assertEqual(proxy.route_recovery.find.call_count, 1)
        pairs = proxy.route_recovery.find.call_args.args[3]
        self.assertEqual(pairs[0], (CDN_RECOVERY_CANDIDATES[0], 'direct'))
        self.assertIn((preferred_by_evidence.ip, preferred_by_evidence.strategy), pairs)
        self.assertTrue(any('режим=наблюдение' in line and 'tls_record_frag' in line
                            for line in captured.output))
        proxy.strategy_engine.record_success.assert_not_called()
        proxy.strategy_engine.record_failure.assert_not_called()

    def test_manual_technique_is_not_added_to_by_observer(self):
        evidence = RouteEvidence()
        now = time.monotonic()
        learned = RouteKey('wifi', 'discord.com', 443, '192.0.2.1', 'multi_split')
        evidence.record(Observation(learned, 'old', 'client', 'transfer_progress', now, now))
        manual = RouteKey('wifi', 'discord.com', 443, '192.0.2.1', 'direct')
        self.assertEqual(evidence.rank([manual]), [manual])
