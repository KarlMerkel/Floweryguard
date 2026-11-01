"""Настоящий TLS 1.3: прокси не различает полный HTTP и обрыв между TLS-записями."""
import http.client
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import unittest
from unittest.mock import Mock

from flowguard.route_evidence import classify_transfer
from flowguard.tls_transport import relay_tls
from tls_fixture import CERTIFICATE, PRIVATE_KEY


class EncryptedTransferScenarios(unittest.TestCase):
    def test_full_and_truncated_http_are_indistinguishable_to_opaque_relay(self):
        with tempfile.TemporaryDirectory(prefix='flowery-tls-fixture-') as folder:
            cert, key = Path(folder) / 'cert.pem', Path(folder) / 'key.pem'
            cert.write_text(CERTIFICATE, encoding='ascii')
            key.write_text(PRIVATE_KEY, encoding='ascii')
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.minimum_version = server_context.maximum_version = ssl.TLSVersion.TLSv1_3
            server_context.load_cert_chain(cert, key)
            client_context = ssl.create_default_context(cadata=CERTIFICATE)
            for complete in (True, False):
                with self.subTest(complete=complete):
                    self.check_response(server_context, client_context, complete)

    def check_response(self, server_context, client_context, complete):
        app, client = socket.socketpair()
        upstream, server = socket.socketpair()
        for sock in (app, client, upstream, server):
            sock.settimeout(3)
        running = threading.Event()
        running.set()
        transferred, errors = [], []
        payload = b'control-body-' * 8192

        def serve():
            try:
                with server_context.wrap_socket(server, server_side=True) as tls:
                    request = bytearray()
                    while b'\r\n\r\n' not in request:
                        data = tls.recv(4096)
                        if not data:
                            raise RuntimeError('Нет запроса клиента')
                        request.extend(data)
                    expected = len(payload) if complete else len(payload) * 2
                    header = ('HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % expected).encode('ascii')
                    tls.sendall(header + payload)
            except Exception as error:
                errors.append(error)

        relay = threading.Thread(target=lambda: transferred.append(relay_tls(
            client, upstream, running.is_set, 15, 65536, Mock(), Mock())), daemon=True)
        origin = threading.Thread(target=serve, daemon=True)
        relay.start()
        origin.start()
        try:
            with client_context.wrap_socket(app, server_hostname='localhost') as tls:
                self.assertEqual(tls.version(), 'TLSv1.3')
                tls.sendall(b'GET /control HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
                response = http.client.HTTPResponse(tls)
                response.begin()
                try:
                    if complete:
                        self.assertEqual(response.read(), payload)
                    else:
                        with self.assertRaises(http.client.IncompleteRead) as caught:
                            response.read()
                        self.assertEqual(caught.exception.partial, payload)
                finally:
                    response.close()
                relay.join(3)
                self.assertFalse(relay.is_alive())
                progress, reason = transferred[0]
                self.assertFalse(progress.incomplete_record)
                self.assertEqual(classify_transfer(progress, reason), 'transport_closed')
            origin.join(3)
            self.assertFalse(origin.is_alive())
            self.assertEqual(errors, [])
        finally:
            running.clear()
            for sock in (app, client, upstream, server):
                sock.close()
            relay.join(3)
            origin.join(3)
