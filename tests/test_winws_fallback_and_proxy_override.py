"""Тесты пропуска повторного direct Fast-Fallback на suspect-маршруте при winws2 и ProxyOverride."""
import struct
import threading
import unittest
from unittest.mock import MagicMock, Mock, patch

from flowguard.proxy import DPIBypassProxy
from flowguard.route_health import RouteHealth
from flowguard.system_proxy import build_proxy_override


def _build_client_hello(sni: str = "arbitrary.example") -> bytes:
    sb = sni.encode("ascii")
    sni_list = b"\x00" + struct.pack("!H", len(sb)) + sb
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list) + 2) + struct.pack("!H", len(sni_list)) + sni_list
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _make_proxy(route_health):
    proxy = object.__new__(DPIBypassProxy)
    proxy.is_running = True
    proxy.buffer_size = 65536
    proxy.config = Mock(whitelist_whitelisted_sni="gosuslugi.ru", fragment_delay=0.0, ipv6_mode="disabled")
    proxy.whitelist_domains = set()
    proxy._whitelist_lock = threading.Lock()
    proxy._logged_whitelisted = set()
    proxy._logged_whitelisted_lock = threading.Lock()
    proxy.strategy_engine = Mock(_current_network="net-test")
    proxy.strategy_engine.get_user_override.return_value = None
    proxy.strategy_engine.allowed_strategy.side_effect = lambda s: s
    proxy.strategy_engine.select_strategy.return_value = "combo_tlsrec_tcpsplit"
    proxy.strategy_engine.get_fallback_strategy.return_value = "combo_tlsrec_tcpsplit"
    proxy.route_health = route_health
    proxy.route_evidence = None
    proxy._fixed_strategy = Mock(return_value=None)
    proxy._discover_tls_route = Mock(return_value=None)
    proxy._try_direct_connect = Mock(return_value=MagicMock())
    proxy._safe_execute_strategy = Mock(return_value=True)
    proxy._send_tls_client_hello_with_bypass = Mock(return_value=("direct", "edge.example"))
    proxy._strategy_after_stall = Mock(return_value="combo_tlsrec_tcpsplit")
    proxy._tls_probe_timeout = Mock(return_value=1.2)
    proxy._continue_tls_selection = Mock(return_value=(None, "direct", "edge.example", None))
    return proxy


class TestWinwsFallbackAndProxyOverride(unittest.TestCase):
    def test_first_silent_drop_same_ip_retries_direct_and_records_suspect(self):
        rh = RouteHealth()
        proxy = _make_proxy(rh)
        proxy._record_route_failure = Mock(wraps=lambda h, p, ip, net=None: rh.record(net or "net-test", h, p, ip, "suspect"))
        same_sock = MagicMock()
        proxy._connect_target = Mock(side_effect=[None, same_sock])
        proxy._probe_socket_response = Mock(side_effect=[
            ("silent_drop", None, 1200.0),
            ("silent_drop", None, 1200.0),
        ])
        client_sock = MagicMock()
        target_sock = MagicMock()
        hello = _build_client_hello("edge.example")

        with patch("flowguard.proxy.is_winws_tcp_filtering_active", return_value=True), \
             patch("flowguard.proxy._get_socket_meta", return_value={"target_ip": "198.51.100.10", "connect_rtt": 0.02}), \
             patch("flowguard.proxy._configured_host_ip", return_value=None):
            res = proxy._handshake_with_fast_fallback(client_sock, target_sock, "edge.example", 443, hello)

        self.assertEqual(res, (None, "direct", "edge.example", None))
        # На свежем (unknown) IP Попытка 3 с direct выполняется один раз
        self.assertEqual(proxy._safe_execute_strategy.call_count, 1)
        proxy._safe_execute_strategy.assert_called_once_with("direct", same_sock, hello, host="edge.example")
        self.assertEqual(proxy._probe_socket_response.call_count, 2)
        self.assertEqual(rh.status("net-test", "edge.example", 443, "198.51.100.10"), "suspect")
        self.assertGreaterEqual(proxy._record_route_failure.call_count, 2)
        same_sock.close.assert_called()
        proxy._continue_tls_selection.assert_called_once()

    def test_already_suspect_same_ip_skips_redundant_direct_retry_when_winws_active(self):
        rh = RouteHealth()
        rh.record("net-test", "edge.example", 443, "198.51.100.10", "suspect")
        proxy = _make_proxy(rh)
        proxy._record_route_failure = Mock(wraps=lambda h, p, ip, net=None: rh.record(net or "net-test", h, p, ip, "suspect"))
        dup_sock = MagicMock()
        proxy._connect_target = Mock(side_effect=[None, dup_sock])
        proxy._probe_socket_response = Mock(return_value=("silent_drop", None, 1200.0))
        client_sock = MagicMock()
        target_sock = MagicMock()
        hello = _build_client_hello("edge.example")

        with patch("flowguard.proxy.is_winws_tcp_filtering_active", return_value=True), \
             patch("flowguard.proxy._get_socket_meta", return_value={"target_ip": "198.51.100.10", "connect_rtt": 0.02}), \
             patch("flowguard.proxy._configured_host_ip", return_value=None):
            res = proxy._handshake_with_fast_fallback(client_sock, target_sock, "edge.example", 443, hello)

        self.assertEqual(res, (None, "direct", "edge.example", None))
        # Повторный direct-дубль на уже suspect IP пропускается
        proxy._safe_execute_strategy.assert_not_called()
        self.assertEqual(proxy._probe_socket_response.call_count, 1)
        dup_sock.close.assert_called()
        proxy._continue_tls_selection.assert_called_once()
        # Отказ повторно зафиксирован для обновления TTL
        proxy._record_route_failure.assert_any_call("edge.example", 443, "198.51.100.10", "net-test")
        self.assertEqual(rh.status("net-test", "edge.example", 443, "198.51.100.10"), "suspect")

    def test_rotated_ip_still_executes_direct_even_if_old_ip_suspect(self):
        rh = RouteHealth()
        rh.record("net-test", "edge.example", 443, "198.51.100.10", "suspect")
        proxy = _make_proxy(rh)
        proxy._record_route_failure = Mock()
        old_sock = MagicMock()
        new_sock = MagicMock()
        proxy._connect_target = Mock(side_effect=[None, new_sock])
        proxy._probe_socket_response = Mock(side_effect=[
            ("silent_drop", None, 1200.0),
            ("success", b"\x16\x03\x03\x00\x05hello", 45.0),
        ])
        client_sock = MagicMock()
        hello = _build_client_hello("edge.example")

        def _meta(sock):
            if sock is old_sock:
                return {"target_ip": "198.51.100.10", "connect_rtt": 0.02}
            return {"target_ip": "203.0.113.20", "connect_rtt": 0.02}

        with patch("flowguard.proxy.is_winws_tcp_filtering_active", return_value=True), \
             patch("flowguard.proxy._get_socket_meta", side_effect=_meta), \
             patch("flowguard.proxy._configured_host_ip", return_value=None):
            res_sock, res_strat, _, _ = proxy._handshake_with_fast_fallback(
                client_sock, old_sock, "edge.example", 443, hello
            )

        self.assertIs(res_sock, new_sock)
        self.assertEqual(res_strat, "direct")
        proxy._safe_execute_strategy.assert_called_once_with("direct", new_sock, hello, host="edge.example")

    def test_proxy_override_includes_epicgames_dev_without_generic_cdns(self):
        for proxy_discord in (True, False):
            for proxy_youtube in (True, False):
                parts = build_proxy_override(proxy_discord=proxy_discord, proxy_youtube=proxy_youtube).split(";")
                self.assertIn("*.epicgames.com", parts)
                self.assertIn("epicgames.com", parts)
                self.assertIn("*.epicgames.dev", parts)
                self.assertIn("epicgames.dev", parts)
                self.assertIn("*.helldivers2.dev", parts)
                self.assertIn("helldivers2.dev", parts)
                # Общие CDN не должны быть добавлены в ProxyOverride
                joined = ";".join(parts).lower()
                self.assertNotIn("akamaized.net", joined)
                self.assertNotIn("cloudfront.net", joined)


if __name__ == "__main__":
    unittest.main()
