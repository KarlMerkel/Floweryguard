"""Режим наблюдения подключён к клиентской передаче, но не управляет ею."""
import socket
import time
import unittest
from unittest.mock import Mock, patch

from flowguard.proxy import DPIBypassProxy
from flowguard.route_evidence import RouteEvidence, RouteKey
from flowguard.route_health import TransferProgress


class EvidenceIntegrationTests(unittest.TestCase):
    def run_transfer(self, reason, partial=False, switched=False):
        proxy = object.__new__(DPIBypassProxy)
        proxy.timeout, proxy.buffer_size = 15, 65536
        proxy.is_running = True
        proxy.bytes_rx = proxy.bytes_tx = 0
        proxy.route_health = Mock()
        proxy.route_evidence = RouteEvidence()
        proxy.route_recovery = None
        proxy.strategy_engine = Mock()
        proxy.strategy_engine._current_network = 'wifi'
        client, upstream = Mock(spec=socket.socket), Mock(spec=socket.socket)
        upstream.getpeername.return_value = ('192.0.2.1', 443)

        def relay(client, upstream, running, timeout, size, account, on_progress, **kwargs):
            progress = TransferProgress()
            data = (b'\x17\x03\x03\x40\x00' + b'x' * 16384) * 6
            progress.received(len(data), time.monotonic(), data=data)
            account('rx', len(data))
            on_progress()
            on_progress()
            if switched:
                proxy.strategy_engine._current_network = 'other'
            if partial:
                data = b'\x17\x03\x03\x40\x00' + b'x' * 400
                progress.received(len(data), time.monotonic(), data=data)
                account('rx', len(data))
            return progress, reason

        with patch('flowguard.proxy.relay_tls', side_effect=relay), \
                patch('flowguard.proxy.mark_ip_working'):
            proxy._pipe_tls(client, upstream, 'cdn.discordapp.com', 'direct', 443, False, 'wifi')
        route = RouteKey('wifi', 'cdn.discordapp.com', 443, '192.0.2.1', 'direct')
        return proxy, proxy.route_evidence.summary(route)

    def test_one_attempt_with_multiple_progress_notifications(self):
        proxy, summary = self.run_transfer('server_eof')
        self.assertEqual(summary.attempts, 1)
        self.assertEqual(summary.progress, 1)
        self.assertEqual(summary.completed_controls, 0)
        # Новая модель не меняет число наград старого селектора.
        self.assertEqual(proxy.strategy_engine.record_success.call_count, 1)

    def test_partial_transfer_replaces_provisional_preference(self):
        proxy, summary = self.run_transfer('server_eof', partial=True)
        self.assertEqual(summary.preference, 'suspect')
        self.assertEqual(summary.attempts, 1)
        proxy.strategy_engine.record_success.assert_not_called()

    def test_client_cancellation_remains_uncertain_in_new_model(self):
        _, summary = self.run_transfer('client_reset', partial=True)
        self.assertEqual(summary.suspect, 0)
        self.assertEqual(summary.completed_controls, 0)

    def test_network_change_keeps_observation_in_original_context(self):
        proxy, summary = self.run_transfer('server_eof', switched=True)
        self.assertEqual(summary.attempts, 1)
        other = RouteKey('other', 'cdn.discordapp.com', 443, '192.0.2.1', 'direct')
        self.assertEqual(proxy.route_evidence.summary(other).attempts, 0)
        proxy.strategy_engine.record_success.assert_not_called()
