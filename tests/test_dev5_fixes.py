"""Регрессионные тесты общих исправлений алгоритма сборки 1.4.0-dev.5."""
import configparser
import socket
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from flowguard.config import Config
from flowguard.proxy import (
    DPIBypassProxy,
    _DNS_CACHE,
    _DEAD_IP_CACHE,
    _RESOLVED_IPS_CACHE,
    _SUSPECT_DOH_REFRESH_CACHE,
    _WORKING_IP_CACHE,
    _get_socket_meta,
    _set_socket_meta,
)
from flowguard.route_evidence import Observation, RouteEvidence, RouteKey
from flowguard.route_health import RouteHealth
from flowguard.route_recovery import CDN_RECOVERY_CANDIDATES


class TestDev5Fixes(unittest.TestCase):
    def setUp(self):
        for cache in (
            _DNS_CACHE,
            _DEAD_IP_CACHE,
            _RESOLVED_IPS_CACHE,
            _SUSPECT_DOH_REFRESH_CACHE,
            _WORKING_IP_CACHE,
        ):
            cache.clear()
            self.addCleanup(cache.clear)
        self.proxy = object.__new__(DPIBypassProxy)
        self.proxy.is_running = True
        self.proxy.timeout = 1.5
        self.proxy.buffer_size = 65536
        self.proxy.bytes_tx = 0
        self.proxy.bytes_rx = 0
        self.proxy.config = None
        self.proxy.dns_failover = None
        self.proxy.doh_harvester = None
        self.proxy.route_recovery = None
        self.proxy.route_health = RouteHealth()
        self.proxy.route_evidence = RouteEvidence()
        self.proxy.whitelist_domains = set()
        self.proxy._whitelist_lock = threading.Lock()
        self.proxy._check_reload_whitelist = Mock()
        self.proxy.strategy_engine = Mock(_current_network='wifi')
        self.proxy.strategy_engine.get_user_override.return_value = None
        self.proxy.strategy_engine.allowed_strategy.side_effect = lambda name: name
        self.proxy.strategy_engine.select_strategy.return_value = 'direct'
        self.proxy.strategy_engine.get_fallback_strategy.return_value = 'tls_record_frag'

    def test_hung_system_dns_times_out_and_falls_back_to_doh(self):
        release_dns = threading.Event()
        self.addCleanup(release_dns.set)

        def hung_getaddrinfo(*args, **kwargs):
            release_dns.wait(timeout=3.0)
            return []

        self.proxy.doh_harvester = Mock()
        self.proxy.doh_harvester.harvest.return_value = ['93.184.216.34']
        self.proxy.timeout = 1.0

        sock = Mock(spec=socket.socket)
        sock.connect_ex.return_value = 0

        started = time.monotonic()
        with patch('flowguard.proxy.socket.getaddrinfo', side_effect=hung_getaddrinfo), \
             patch('flowguard.proxy.socket.socket', return_value=sock):
            result = self.proxy._connect_target('arbitrary.example', 443)
        elapsed = time.monotonic() - started

        self.assertIs(result, sock)
        self.assertEqual(_get_socket_meta(result)['target_ip'], '93.184.216.34')
        self.assertLess(elapsed, 2.2)
        self.proxy.doh_harvester.harvest.assert_called_once_with('arbitrary.example')

    def test_stopped_proxy_aborts_connect_and_does_not_send_200(self):
        self.proxy.route_recovery = None
        self.proxy.warmup_harvester = None
        self.proxy.strategy_engine.save_scores = Mock()
        self.proxy.server_sock = None
        self.proxy.stop()
        self.assertTrue(self.proxy._stopping)
        _RESOLVED_IPS_CACHE.set(('wifi', 'arbitrary.example'), (time.time(), ['93.184.216.34']))
        with patch('flowguard.proxy.socket.socket') as create_sock:
            self.assertIsNone(self.proxy._connect_target('arbitrary.example', 443))
        create_sock.assert_not_called()

        self.proxy._stopping = False
        self.proxy.is_running = True
        self.proxy._lock = threading.Lock()
        self.proxy._concurrency_sem = threading.BoundedSemaphore(1)
        self.proxy._concurrency_sem.acquire()
        self.proxy.active_connections = 1

        client = Mock(spec=socket.socket)
        client.recv.return_value = b'CONNECT arbitrary.example:443 HTTP/1.1\r\nHost: arbitrary.example:443\r\n\r\n'
        upstream = Mock(spec=socket.socket)

        def connect_then_stop(host, port, network):
            self.proxy._stopping = True
            self.proxy.is_running = False
            return upstream

        self.proxy._connect_with_recovery = Mock(side_effect=connect_then_stop)
        self.proxy._handshake_with_fast_fallback = Mock()

        self.proxy._handle_client(client, ('127.0.0.1', 12345))

        upstream.close.assert_called()
        client.sendall.assert_not_called()
        self.proxy._handshake_with_fast_fallback.assert_not_called()

    def test_all_suspect_cached_ips_trigger_doh_refresh_with_cooldown(self):
        _RESOLVED_IPS_CACHE.set(('wifi', 'arbitrary.example'), (time.time(), ['198.51.100.1']))
        self.proxy.route_health.record('wifi', 'arbitrary.example', 443, '198.51.100.1', 'suspect')

        self.proxy.doh_harvester = Mock()
        self.proxy.doh_harvester.harvest.return_value = ['198.51.100.2']

        sock = Mock(spec=socket.socket)
        sock.connect_ex.return_value = 0
        with patch('flowguard.proxy.socket.socket', return_value=sock):
            first = self.proxy._connect_target('arbitrary.example', 443)
        self.assertEqual(_get_socket_meta(first)['target_ip'], '198.51.100.2')
        self.proxy.doh_harvester.harvest.assert_called_once_with('arbitrary.example')

        self.proxy.route_health.record('wifi', 'arbitrary.example', 443, '198.51.100.2', 'suspect')
        with patch('flowguard.proxy.socket.socket', return_value=sock):
            self.proxy._connect_target('arbitrary.example', 443)
        self.proxy.doh_harvester.harvest.assert_called_once()

    def test_http_request_passes_port_80_network_and_records_silent_drop(self):
        cfg = MagicMock()
        cfg.ncsi_spoof = False
        cfg.force_https = False
        cfg.http_host_obfuscation = True
        cfg.whitelist_spoof_sni = False
        cfg.tcp_split = False
        self.proxy.config = cfg

        client, upstream = Mock(spec=socket.socket), Mock(spec=socket.socket)
        self.proxy._connect_target = Mock(return_value=upstream)
        self.proxy._pipe_sockets = Mock()

        req = b'GET http://arbitrary.example/path HTTP/1.1\r\nHost: arbitrary.example\r\nProxy-Connection: keep-alive\r\n\r\n'
        with self.assertLogs('Flowery.Proxy', level='DEBUG') as captured:
            self.proxy._handle_http_request(client, req, 'http://arbitrary.example/path')

        self.assertTrue(any('[HTTP] arbitrary.example:80 GET' in line for line in captured.output))
        kwargs = self.proxy._pipe_sockets.call_args.kwargs
        self.assertEqual(kwargs['target_port'], 80)
        self.assertEqual(kwargs['route_network'], 'wifi')
        self.assertTrue(kwargs['initial_client_request'])

        sent_bytes = upstream.sendall.call_args[0][0]
        self.assertNotIn(b'Proxy-Connection:', sent_bytes)
        self.assertIn(b'hoSt: arbitrary.example', sent_bytes)

        # Проверка фиксации silent_drop в _pipe_sockets для HTTP (порт 80)
        real_client, real_upstream = Mock(spec=socket.socket), Mock(spec=socket.socket)
        _set_socket_meta(real_upstream, '198.51.100.10', 0.01)
        pipe_proxy = object.__new__(DPIBypassProxy)
        pipe_proxy.is_running = True
        pipe_proxy.timeout = 1.0
        pipe_proxy.buffer_size = 65536
        pipe_proxy.bytes_tx = 0
        pipe_proxy.bytes_rx = 0
        pipe_proxy.route_health = RouteHealth()
        pipe_proxy.route_evidence = RouteEvidence()
        pipe_proxy.strategy_engine = Mock(_current_network='wifi')
        pipe_proxy.route_recovery = None

        with patch('flowguard.proxy.select.select', return_value=([], [], [])), \
             self.assertLogs('Flowery.Proxy', level='DEBUG') as pipe_logs:
            pipe_proxy._pipe_sockets(
                real_client, real_upstream, host='arbitrary.example', strategy='http',
                target_port=80, route_network='wifi', initial_client_request=True,
            )

        self.assertEqual(pipe_proxy.route_health.status('wifi', 'arbitrary.example', 80, '198.51.100.10'), 'suspect')
        summary = pipe_proxy.route_evidence.summary(
            RouteKey('wifi', 'arbitrary.example', 80, '198.51.100.10', 'http')
        )
        self.assertEqual(summary.preference, 'suspect')
        self.assertTrue(any('[HTTP-маршрут]' in line for line in pipe_logs.output))

    def test_http_get_fast_fallback_recovers_on_rst_and_strips_proxy_connection(self):
        cfg = Config.__new__(Config)
        cfg._parser = configparser.ConfigParser()
        cfg._overrides = {
            'http_host_obfuscation': True,
            'tcp_split': True,
            'force_https': False,
            'ncsi_spoof': False,
            'whitelist_spoof_sni': False,
        }
        cfg._profile_overrides = {}
        self.proxy.config = cfg

        browser, client_sock = socket.socketpair()
        upstream1, server1 = socket.socketpair()
        upstream2, server2 = socket.socketpair()
        for s in (browser, client_sock, upstream1, server1, upstream2, server2):
            s.settimeout(3.0)
            self.addCleanup(s.close)

        _set_socket_meta(upstream1, '198.51.100.1', 0.01)
        _set_socket_meta(upstream2, '198.51.100.2', 0.01)

        received_on_2 = bytearray()

        def serve1():
            try:
                server1.recv(4096)
            finally:
                server1.close()

        def serve2():
            server2.settimeout(2.0)
            while b'\r\n\r\n' not in received_on_2:
                chunk = server2.recv(4096)
                if not chunk:
                    break
                received_on_2.extend(chunk)
            server2.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
            server2.close()

        t1 = threading.Thread(target=serve1, daemon=True)
        t2 = threading.Thread(target=serve2, daemon=True)
        t1.start()
        t2.start()

        self.proxy._connect_target = Mock(side_effect=[upstream1, upstream2])
        raw_req = (
            b'GET http://arbitrary.example/page HTTP/1.1\r\n'
            b'Host: arbitrary.example\r\n'
            b'Proxy-Connection: keep-alive\r\n\r\n'
        )
        self.proxy._handle_http_request(client_sock, raw_req, 'http://arbitrary.example/page')
        client_sock.close()

        t1.join(2.0)
        t2.join(2.0)
        resp = bytearray()
        while True:
            try:
                chunk = browser.recv(4096)
            except OSError:
                break
            if not chunk:
                break
            resp.extend(chunk)

        self.assertEqual(bytes(resp), b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
        self.assertIn(b'GET /page HTTP/1.1', bytes(received_on_2))
        self.assertNotIn(b'Proxy-Connection:', bytes(received_on_2))
        self.assertEqual(self.proxy.route_health.status('wifi', 'arbitrary.example', 80, '198.51.100.1'), 'suspect')
        self.assertEqual(self.proxy._connect_target.call_count, 2)

    def test_http_unsplit_first_and_ocsp_crl_kept_clean(self):
        cfg = MagicMock()
        cfg.ncsi_spoof = False
        cfg.force_https = False
        cfg.http_host_obfuscation = True
        cfg.whitelist_spoof_sni = False
        cfg.tcp_split = True
        cfg.fragment_delay = 0.0
        self.proxy.config = cfg

        def run_once(raw_req, target_url):
            browser, client = socket.socketpair()
            upstream, server = socket.socketpair()
            for s in (browser, client, upstream, server):
                s.settimeout(2.0)
                self.addCleanup(s.close)
            _set_socket_meta(upstream, '198.51.100.5', 0.01)
            received = bytearray()

            def serve():
                while b'\r\n\r\n' not in received:
                    chunk = server.recv(4096)
                    if not chunk:
                        break
                    received.extend(chunk)
                server.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
                server.close()

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            self.proxy._connect_target = Mock(return_value=upstream)
            self.proxy._send_http_with_split = Mock()
            self.proxy._pipe_sockets = Mock()
            self.proxy._handle_http_request(client, raw_req, target_url)
            t.join(2.0)
            return bytes(received), self.proxy._send_http_with_split.call_count, self.proxy._pipe_sockets.call_args.kwargs['strategy']

        # 1. Обычный HTTP GET: сначала без http_split
        req = b'GET http://arbitrary.example/big.bin HTTP/1.1\r\nHost: arbitrary.example\r\n\r\n'
        sent1, split_calls1, strat1 = run_once(req, 'http://arbitrary.example/big.bin')
        self.assertEqual(split_calls1, 0)
        self.assertEqual(strat1, 'http')
        self.assertIn(b'GET /big.bin HTTP/1.1', sent1)

        # 2. Запрос CRL: без http_split и без искажения заголовка Host
        crl_req = b'GET http://example.crl/test.crl HTTP/1.1\r\nHost: example.crl\r\n\r\n'
        sent2, split_calls2, strat2 = run_once(crl_req, 'http://example.crl/test.crl')
        self.assertEqual(split_calls2, 0)
        self.assertEqual(strat2, 'http')
        self.assertIn(b'Host: example.crl', sent2)
        self.assertNotIn(b'hoSt:', sent2)

    def test_http_post_never_replays_on_failure(self):
        cfg = MagicMock()
        cfg.ncsi_spoof = False
        cfg.force_https = False
        cfg.http_host_obfuscation = True
        cfg.whitelist_spoof_sni = False
        cfg.tcp_split = True
        self.proxy.config = cfg

        browser, client_sock = socket.socketpair()
        upstream, server = socket.socketpair()
        for s in (browser, client_sock, upstream, server):
            s.settimeout(2.0)
            self.addCleanup(s.close)
        _set_socket_meta(upstream, '198.51.100.1', 0.01)

        def serve():
            try:
                server.recv(4096)
            finally:
                server.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self.proxy._connect_target = Mock(return_value=upstream)
        raw_req = (
            b'POST http://arbitrary.example/submit HTTP/1.1\r\n'
            b'Host: arbitrary.example\r\n'
            b'Content-Length: 3\r\n\r\nabc'
        )
        self.proxy._handle_http_request(client_sock, raw_req, 'http://arbitrary.example/submit')
        t.join(2.0)
        self.proxy._connect_target.assert_called_once_with('arbitrary.example', 80)

    def test_discover_tls_route_skips_evidence_suspect_pairs(self):
        self.proxy.route_recovery = Mock()
        self.proxy.route_recovery.find.return_value = None
        _RESOLVED_IPS_CACHE.set(('wifi', 'arbitrary.example'), (time.time(), ['104.21.32.39']))
        now = time.monotonic()
        bad_route = RouteKey('wifi', 'arbitrary.example', 443, CDN_RECOVERY_CANDIDATES[0], 'direct')
        self.proxy.route_evidence.record(Observation(bad_route, 'fail1', 'client', 'server_error', now - 1, now))

        self.proxy._discover_tls_route('arbitrary.example', 443, 'direct', 2.0)
        pairs = self.proxy.route_recovery.find.call_args.args[3]
        self.assertNotIn((CDN_RECOVERY_CANDIDATES[0], 'direct'), pairs)
        self.assertIn((CDN_RECOVERY_CANDIDATES[1], 'direct'), pairs)

    def test_handshake_failure_records_client_evidence(self):
        upstream = Mock(spec=socket.socket)
        _set_socket_meta(upstream, '198.51.100.5', 0.02)
        client = Mock(spec=socket.socket)

        self.proxy._send_tls_client_hello_with_bypass = Mock(return_value=('direct', 'arbitrary.example'))
        self.proxy._probe_socket_response = Mock(return_value=('silent_drop', None, 1200.0))
        self.proxy._connect_target = Mock(return_value=None)

        with patch('flowguard.proxy.is_tls_client_hello', return_value=True), \
             patch('flowguard.proxy.is_replayable_client_hello', return_value=True), \
             patch.object(self.proxy, '_continue_tls_selection', return_value=(None, 'direct', 'arbitrary.example', None)):
            self.proxy._handshake_with_fast_fallback(
                client, upstream, 'arbitrary.example', 443, b'\x16\x03\x01\x00\x20'
            )

        summary1 = self.proxy.route_evidence.summary(
            RouteKey('wifi', 'arbitrary.example', 443, '198.51.100.5', 'direct')
        )
        self.assertEqual(summary1.preference, 'suspect')

    def test_continue_tls_selection_records_client_evidence(self):
        client = Mock(spec=socket.socket)
        sock2 = Mock(spec=socket.socket)
        _set_socket_meta(sock2, '198.51.100.6', 0.02)
        sock2.recv.return_value = b''
        self.proxy._try_direct_connect = Mock(return_value=sock2)
        self.proxy._safe_execute_strategy = Mock(return_value=True)
        self.proxy.strategy_engine.select_strategy.return_value = 'tls_record_frag'
        self.proxy.strategy_engine.get_fallback_strategy.return_value = 'tls_record_frag'

        def fake_select(rlist, wlist, xlist, timeout=None):
            if rlist == [client]:
                return [], [], []
            return [sock2], [], []

        with patch('flowguard.proxy.is_replayable_client_hello', return_value=True), \
             patch('flowguard.proxy.is_winws_tcp_filtering_active', return_value=False), \
             patch('flowguard.proxy.select.select', side_effect=fake_select):
            self.proxy._continue_tls_selection(
                client, 'arbitrary.example', 'arbitrary.example', 443,
                b'\x16\x03\x01\x00\x20', 'wifi', ['198.51.100.6'], 'tls_record_frag',
                time.monotonic() + 2.0
            )

        summary2 = self.proxy.route_evidence.summary(
            RouteKey('wifi', 'arbitrary.example', 443, '198.51.100.6', 'tls_record_frag')
        )
        self.assertEqual(summary2.preference, 'suspect')
