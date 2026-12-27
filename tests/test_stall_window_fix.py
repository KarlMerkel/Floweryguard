"""Регрессионные тесты сужения stall_window в TransferProgress."""
import unittest
from unittest.mock import Mock, patch

from flowguard.route_health import TransferProgress
from flowguard.tls_transport import relay_tls


def _tls_record(payload_size: int, content_type: int = 0x17) -> bytes:
    """Формирует одну завершённую TLS-запись заданного размера полезной нагрузки."""
    return bytes([content_type, 0x03, 0x03]) + payload_size.to_bytes(2, "big") + b"x" * payload_size


class StallWindowFixTests(unittest.TestCase):
    def test_small_responses_with_client_ack_or_keepalive_are_not_stalls(self):
        for payload_size in (1024, 2907, 5000, 10240):
            with self.subTest(payload_size=payload_size):
                client, upstream = Mock(), Mock()
                client.recv.side_effect = [b"GET /", b"h2-settings-ack"]
                rec = _tls_record(payload_size)
                upstream.recv.return_value = rec
                client.send.side_effect = lambda d: len(d)
                upstream.send.side_effect = lambda d: len(d)

                now = [0.0]
                events = iter([(0.0, client), (0.3, upstream), (0.6, client)])

                def ready(readers, writers, *_):
                    if writers:
                        return [], writers, []
                    ev = next(events, None)
                    if ev is None:
                        now[0] += 5.0
                        return [], [], []
                    now[0], src = ev
                    return [src], [], []

                with patch("flowguard.tls_transport.select.select", side_effect=ready), \
                     patch("flowguard.tls_transport.time.monotonic", side_effect=lambda: now[0]):
                    progress, reason = relay_tls(client, upstream, lambda: True, 15, 65536, Mock(), Mock())

                self.assertEqual(reason, "idle_timeout")
                self.assertGreaterEqual(now[0], 300.0)
                self.assertFalse(progress.stall_window)
                self.assertEqual(progress.finish(reason, now[0]), "unknown")

    def test_long_lived_long_poll_29kb_over_20s_is_not_stall(self):
        progress = TransferProgress()
        rec1 = _tls_record(14500)
        rec2 = _tls_record(14500)
        progress.sent(120, now=0.0)
        progress.received(len(rec1), now=0.5, data=rec1)
        progress.sent(60, now=1.0)
        progress.received(len(rec2), now=2.0, data=rec2)
        self.assertEqual(progress._response_turns, 2)
        self.assertGreaterEqual(progress.total_server_bytes, 29000)
        # Следующий keep-alive/long-poll спустя >= 20 с от первого запроса.
        progress.sent(24, now=20.0)
        self.assertFalse(progress.stall_window)
        self.assertEqual(progress.finish("idle_timeout", 35.0), "unknown")

    def test_long_poll_29kb_after_more_than_two_turns_is_not_stall(self):
        progress = TransferProgress()
        chunk = _tls_record(9700)
        for turn in range(3):
            progress.sent(100, now=float(turn))
            progress.received(len(chunk), now=float(turn) + 0.2, data=chunk)
        self.assertEqual(progress._response_turns, 3)
        self.assertTrue(12288 <= progress.total_server_bytes < 65536)
        progress.sent(32, now=4.0)
        self.assertFalse(progress.stall_window)
        self.assertEqual(progress.finish("idle_timeout", 19.0), "unknown")

    def test_early_16kb_post_response_wait_stays_in_stall_window(self):
        progress = TransferProgress()
        rec = _tls_record(16000)
        progress.sent(200, now=0.0)
        progress.received(len(rec), now=0.4, data=rec)
        # Ранний повторный кадр (< 20 с и <= 2 завершённых раундов) в 16 КБ зоне.
        progress.sent(16, now=1.0)
        self.assertEqual(progress._response_turns, 1)
        self.assertTrue(progress.stall_window)
        self.assertEqual(progress.finish("idle_timeout", 16.0), "suspect")

    def test_multiple_server_chunks_in_single_turn_count_once(self):
        progress = TransferProgress()
        rec = _tls_record(14000)
        half = len(rec) // 2
        progress.sent(200, now=0.0)
        progress.received(half, now=0.2, data=rec[:half])
        progress.received(len(rec) - half, now=0.3, data=rec[half:])
        self.assertEqual(progress._response_turns, 1)
        progress.sent(32, now=0.5)
        self.assertTrue(progress.stall_window)

    def test_incomplete_record_and_zero_server_bytes_always_trigger_stall_window(self):
        # Неполная TLS-запись даже после > 65 КБ, > 2 раундов и > 20 с.
        progress = TransferProgress()
        full = _tls_record(16000)
        for turn in range(5):
            progress.sent(100, now=float(turn) * 10.0)
            progress.received(len(full), now=float(turn) * 10.0 + 0.5, data=full)
        self.assertTrue(progress.proven)
        partial = _tls_record(16000)[:8000]
        progress.received(len(partial), now=60.0, data=partial)
        self.assertTrue(progress.incomplete_record)
        self.assertTrue(progress.stall_window)
        self.assertEqual(progress.finish("idle_timeout", 75.0), "suspect")

        # Ноль байт от сервера при отправленном запросе — всегда stall_window.
        silent = TransferProgress()
        silent.sent(300, now=0.0)
        self.assertTrue(silent.stall_window)
        self.assertEqual(silent.finish("idle_timeout", 15.0), "suspect")

    def test_boundary_server_bytes_ignores_initial_handshake_bytes(self):
        progress = TransferProgress()
        progress.observe_initial(_tls_record(1300, content_type=0x16))
        progress.sent(150, now=0.0)
        body = _tls_record(12300)
        progress.received(len(body), now=0.3, data=body)
        # server_bytes = 12305 >= 12288
        progress.sent(16, now=0.6)
        self.assertTrue(progress.stall_window)

        below = TransferProgress()
        below.observe_initial(_tls_record(1368, content_type=0x16))
        below.sent(150, now=0.0)
        small = _tls_record(11721)
        below.received(len(small), now=0.3, data=small)
        # server_bytes = 11726 < 12288 + мелкий HTTP/2 ACK 48 Б -> не ложный 15-с стоп
        below.sent(48, now=0.6)
        self.assertFalse(below.stall_window)
        self.assertEqual(below.finish("idle_timeout", 15.6), "unknown")

    def test_large_request_after_handshake_settings_triggers_stall_window(self):
        progress = TransferProgress()
        progress.observe_initial(_tls_record(1368, content_type=0x16))
        progress.sent(64, now=0.0)
        settings = _tls_record(4701)
        progress.received(len(settings), now=0.2, data=settings)
        # Крупный HTTP-запрос клиента (tx=3269) остался без ответа после TLS handshake/SETTINGS
        progress.sent(3205, now=0.4)
        self.assertTrue(progress.stall_window)
        self.assertEqual(progress.finish("idle_timeout", 15.4), "suspect")


if __name__ == "__main__":
    unittest.main()
