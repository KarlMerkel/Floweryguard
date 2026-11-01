"""Сценарии пересылки с известным результатом ресурса и неизвестным HTTPS внутри прокси."""
import socket
import threading
import unittest
from unittest.mock import Mock, patch

from flowguard.route_evidence import classify_transfer
from flowguard.route_health import TransferProgress
from flowguard.tls_transport import relay_tls


def record(size):
    return b'\x17\x03\x03' + size.to_bytes(2, 'big') + b'x' * size


class TransferEvidenceTests(unittest.TestCase):
    def snapshot(self, data):
        progress = TransferProgress()
        progress.sent(300, 0)
        progress.received(len(data), 1, data=data)
        return progress

    def test_same_wire_trace_cannot_distinguish_finished_body_from_truncated_body(self):
        # Контрольный клиент знает ожидаемый размер; сквозной прокси видит одни и те же байты.
        for data in (record(4000), record(16000) * 6):
            for expected in (len(data), len(data) * 2):
                with self.subTest(size=len(data), resource_complete=len(data) == expected):
                    self.assertEqual(classify_transfer(self.snapshot(data), 'idle_timeout'), 'idle_unknown')
                    self.assertEqual(classify_transfer(self.snapshot(data), 'server_eof'), 'transport_closed')

    def test_incomplete_record_after_large_transfer_is_transport_evidence(self):
        progress = self.snapshot(record(16000) * 6 + record(1000)[:-1])
        for reason in ('idle_timeout', 'server_eof', 'server_error'):
            self.assertEqual(classify_transfer(progress, reason), 'incomplete_record')

    def test_client_cancel_and_stop_are_not_upstream_failures(self):
        progress = self.snapshot(record(16000)[:-1])
        for reason in ('client_eof', 'client_reset'):
            self.assertEqual(classify_transfer(progress, reason), 'client_closed')
        self.assertEqual(classify_transfer(progress, 'stopped'), 'stopped')
        self.assertEqual(classify_transfer(progress, 'client_write_error'), 'client_delivery_error')

    def test_unknown_framing_does_not_manufacture_tls_truncation(self):
        progress = self.snapshot(b'not TLS')
        self.assertEqual(classify_transfer(progress, 'idle_timeout'), 'idle_unknown')
        self.assertEqual(classify_transfer(progress, 'server_eof'), 'transport_closed')

    def test_response_timeout_requires_outbound_bytes(self):
        progress = TransferProgress()
        self.assertEqual(classify_transfer(progress, 'idle_timeout'), 'idle_unknown')
        progress.sent(20, 1)
        self.assertEqual(classify_transfer(progress, 'idle_timeout'), 'response_timeout')

    def test_pending_client_buffer_is_not_a_failure_of_remote_route(self):
        now = [0.0]
        client, upstream = Mock(spec=socket.socket), Mock(spec=socket.socket)
        upstream.recv.return_value = record(16000)
        client.send.side_effect = BlockingIOError()
        calls = [0]

        def select(readers, writers, errors, timeout):
            calls[0] += 1
            if calls[0] == 1:
                return [upstream], [], []
            now[0] = 16.0
            return [], [client], []

        with patch('flowguard.tls_transport.time.monotonic', side_effect=lambda: now[0]), \
                patch('flowguard.tls_transport.select.select', side_effect=select):
            progress, reason = relay_tls(client, upstream, lambda: True, 15, 65536, Mock(), Mock())
        self.assertEqual(progress.server_bytes, 0)
        self.assertEqual(classify_transfer(progress, reason), 'client_delivery_error')

    def test_local_socket_transport_preserves_bytes_and_reports_truncation(self):
        for payload in (record(16000) * 6, record(16000) * 6 + record(8000)[:-7]):
            with self.subTest(partial=len(payload) % len(record(16000)) != 0):
                app, client = socket.socketpair()
                upstream, server = socket.socketpair()
                running = threading.Event()
                running.set()
                result = []
                for sock in (app, client, upstream, server):
                    sock.settimeout(2)
                worker = threading.Thread(target=lambda: result.append(relay_tls(
                    client, upstream, running.is_set, 15, 16384, Mock(), Mock())), daemon=True)
                worker.start()
                try:
                    app.sendall(b'client-request')
                    request = b''
                    while len(request) < len(b'client-request'):
                        chunk = server.recv(100)
                        self.assertTrue(chunk)
                        request += chunk
                    self.assertEqual(request, b'client-request')
                    server.sendall(payload)
                    server.shutdown(socket.SHUT_WR)
                    received = bytearray()
                    while True:
                        chunk = app.recv(65536)
                        if not chunk:
                            break
                        received.extend(chunk)
                    worker.join(2)
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(bytes(received), payload)
                    progress, reason = result[0]
                    expected = 'incomplete_record' if progress.incomplete_record else 'transport_closed'
                    self.assertEqual(classify_transfer(progress, reason), expected)
                finally:
                    running.clear()
                    for sock in (app, client, upstream, server):
                        sock.close()
                    worker.join(2)
