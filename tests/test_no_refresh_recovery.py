"""Один клиентский TLS-сеанс и один GET после неудачных кандидатов резерва."""
import http.client
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock

from flowguard.proxy import DPIBypassProxy, _set_socket_meta
from flowguard.route_health import RouteHealth
from flowguard.route_recovery import RecoveryRoutes, CDN_RECOVERY_CANDIDATES
from flowguard.tls_parser import collect_client_hello
from flowguard.tls_transport import relay_tls
from tls_fixture import CERTIFICATE, PRIVATE_KEY


class NoRefreshRecoveryTests(unittest.TestCase):
    def test_third_route_serves_complete_resource_in_original_client_connection(self):
        with tempfile.TemporaryDirectory(prefix='flowery-no-refresh-') as directory:
            root = Path(directory)
            (root / 'cert.pem').write_text(CERTIFICATE, encoding='ascii')
            (root / 'key.pem').write_text(PRIVATE_KEY, encoding='ascii')
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.minimum_version = server_context.maximum_version = ssl.TLSVersion.TLSv1_3
            server_context.load_cert_chain(root / 'cert.pem', root / 'key.pem')
            client_context = ssl.create_default_context(cadata=CERTIFICATE)
            self.exercise(server_context, client_context)

    def exercise(self, server_context, client_context):
        browser, client = socket.socketpair()
        upstream, server = socket.socketpair()
        for sock in (browser, client, upstream, server):
            sock.settimeout(3)
        body = b'one-request-without-refresh' * 8192
        requests, errors, attempts = [], [], []
        working_ip = '162.159.136.232'

        def probe(host, port, ip, strategy, timeout):
            # Отказы первых кандидатов заданы стендом; клиентский TLS ниже настоящий.
            attempts.append(ip)
            return ip == working_ip and strategy == 'direct'

        proxy = object.__new__(DPIBypassProxy)
        proxy.is_running = True
        proxy.buffer_size = 65536
        proxy.config = None
        proxy.route_health = RouteHealth()
        proxy.route_health.record('wifi', 'other.example', 443, working_ip, 'progress')
        proxy.route_recovery = RecoveryRoutes(probe=probe)
        proxy.strategy_engine = Mock(_current_network='wifi')
        proxy.strategy_engine.allowed_strategy.side_effect = lambda method: method
        proxy._fixed_strategy = Mock(return_value=None)
        # Для автономного стенда разрешён только локальный тестовый origin.
        proxy._recovery_enabled_for = lambda host, port: host == 'localhost' and port == 443
        proxy._try_direct_connect = Mock(return_value=upstream)
        _set_socket_meta(upstream, working_ip, .001)
        proxy._safe_execute_strategy = Mock(side_effect=lambda method, sock, data, **kw: sock.sendall(data) is None)

        def serve():
            try:
                with server_context.wrap_socket(server, server_side=True) as tls:
                    request = bytearray()
                    while b'\r\n\r\n' not in request:
                        chunk = tls.recv(4096)
                        if not chunk:
                            raise RuntimeError('Нет запроса клиента')
                        request.extend(chunk)
                    requests.append(bytes(request))
                    header = ('HTTP/1.1 200 OK\r\nContent-Length: %s\r\nConnection: close\r\n\r\n' % len(body)).encode('ascii')
                    tls.sendall(header + body)
            except Exception as error:
                errors.append(error)

        def tunnel():
            try:
                first = collect_client_hello(client, client.recv(65536), 2)
                target, strategy, host, response = proxy._continue_tls_selection(
                    client, 'localhost', 'localhost', 443, first, 'wifi', [],
                    'direct', time.monotonic() + 2)
                if target is None:
                    raise RuntimeError('Туннель закрыт до нахождения рабочего кандидата')
                client.sendall(response)
                relay_tls(client, target, lambda: proxy.is_running, 15, 65536,
                          Mock(), Mock(), initial_response=response)
            except Exception as error:
                errors.append(error)
            finally:
                client.close()

        origin = threading.Thread(target=serve, daemon=True)
        relay = threading.Thread(target=tunnel, daemon=True)
        origin.start()
        relay.start()
        try:
            with client_context.wrap_socket(browser, server_hostname='localhost') as tls:
                self.assertEqual(tls.version(), 'TLSv1.3')
                tls.sendall(b'GET /asset HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
                response = http.client.HTTPResponse(tls)
                response.begin()
                try:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), body)
                finally:
                    response.close()
            relay.join(3)
            origin.join(3)
            self.assertFalse(relay.is_alive())
            self.assertFalse(origin.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(len(requests), 1)
            self.assertTrue(requests[0].startswith(b'GET /asset '))
            self.assertTrue(set(CDN_RECOVERY_CANDIDATES).issubset(attempts))
            self.assertIn(working_ip, attempts)
            self.assertEqual(proxy._try_direct_connect.call_count, 1)
            self.assertEqual(proxy._try_direct_connect.call_args.args[:2], (working_ip, 443))
            proxy.strategy_engine.record_success.assert_not_called()
        finally:
            proxy.is_running = False
            proxy.route_recovery.close()
            for sock in (browser, client, upstream, server):
                sock.close()
            relay.join(3)
            origin.join(3)
