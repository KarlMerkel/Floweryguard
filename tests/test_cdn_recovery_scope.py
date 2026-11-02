"""Поиск резервов определяется свежим DNS, а не названием сайта."""
import time
import socket
import unittest
from unittest.mock import Mock, patch

from flowguard.proxy import DPIBypassProxy, _RESOLVED_IPS_CACHE, _WORKING_IP_CACHE, _get_socket_meta
from flowguard.route_health import RouteHealth


class CdnRecoveryScopeTests(unittest.TestCase):
    def setUp(self):
        _RESOLVED_IPS_CACHE.clear()
        self.addCleanup(_RESOLVED_IPS_CACHE.clear)
        _WORKING_IP_CACHE.clear()
        self.addCleanup(_WORKING_IP_CACHE.clear)
        self.proxy = object.__new__(DPIBypassProxy)
        self.proxy.is_running = True
        self.proxy.config = None
        self.proxy.dns_failover = self.proxy.doh_harvester = None
        self.proxy.route_recovery = Mock()
        self.proxy.route_recovery.find.return_value = ('8.6.112.0', 'tls_record_frag')
        self.proxy.strategy_engine = Mock(_current_network='wifi')
        self.proxy.strategy_engine.select_strategy.return_value = 'tls_record_frag'
        self.proxy.strategy_engine.allowed_strategy.side_effect = lambda value: value
        self.proxy._fixed_strategy = Mock(return_value=None)
        self.proxy.route_health = RouteHealth()

    def remember(self, host='site.example', ip='104.21.32.39', age=0, network='wifi'):
        _RESOLVED_IPS_CACHE.set((network, host), (time.time() - age, [ip]))

    def test_any_hostname_on_observed_cdn_can_discover_verified_reserve(self):
        self.remember()
        self.assertEqual(self.proxy._discover_tls_route('SITE.EXAMPLE.', 443, 'tls_record_frag', 1),
                         ('8.6.112.0', 'tls_record_frag'))
        self.proxy.strategy_engine.record_success.assert_not_called()

    def test_tcp_failure_uses_reserve_for_observed_cdn(self):
        self.remember()
        self.proxy._connect_target = Mock(return_value=None)
        target = Mock()
        self.proxy._try_direct_connect = Mock(return_value=target)
        self.assertIs(self.proxy._connect_with_recovery('site.example', 443, 'wifi'), target)
        self.proxy._try_direct_connect.assert_called_once_with('8.6.112.0', 443, timeout=1.0)

    def test_stale_other_network_non_cdn_literal_and_wrong_port_are_excluded(self):
        for kwargs in ({'age': 301}, {'network': 'phone'}, {'ip': '93.184.215.14'},
                       {'ip': '127.0.0.1'}, {'ip': '104.21.invalid'}):
            _RESOLVED_IPS_CACHE.clear()
            self.remember(**kwargs)
            self.assertFalse(self.proxy._recovery_enabled_for('site.example', 443), kwargs)
        self.remember()
        self.assertFalse(self.proxy._recovery_enabled_for('site.example', 80))
        self.remember(host='104.21.32.39')
        self.assertFalse(self.proxy._recovery_enabled_for('104.21.32.39', 443))

    def test_manual_mapping_and_stop_still_prevent_recovery(self):
        self.remember()
        with patch('flowguard.proxy._configured_host_ip', return_value='1.1.1.1'):
            self.assertFalse(self.proxy._recovery_enabled_for('site.example', 443))
        self.proxy.is_running = False
        self.assertFalse(self.proxy._recovery_enabled_for('site.example', 443))

    def test_next_connection_waits_for_reserve_after_recent_stall(self):
        self.remember()
        self.proxy.timeout = 5
        self.proxy.route_health.record('wifi', 'site.example', 443, '104.21.32.39', 'suspect')
        self.proxy.route_recovery.get.side_effect = [None, ('8.6.112.0', 'tls_record_frag')]
        sock = Mock(spec=socket.socket)
        sock.connect_ex.return_value = 0
        with patch('flowguard.proxy.socket.socket', return_value=sock):
            result = self.proxy._connect_target('site.example', 443)
        self.assertEqual(_get_socket_meta(result)['target_ip'], '8.6.112.0')
        self.proxy.route_recovery.find.assert_called_once()

    def test_progress_route_does_not_wait_for_probe(self):
        self.remember()
        self.proxy.timeout = 5
        self.proxy.route_health.record('wifi', 'site.example', 443, '104.21.32.39', 'progress')
        self.proxy.route_recovery.get.return_value = None
        sock = Mock(spec=socket.socket)
        sock.connect_ex.return_value = 0
        with patch('flowguard.proxy.socket.socket', return_value=sock):
            self.proxy._connect_target('site.example', 443)
        self.proxy.route_recovery.find.assert_not_called()
