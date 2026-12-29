"""Кроссплатформенные тесты перевода проверок, калибровки и детектора на HTTP/HTTPS."""

import io
import socket
import ssl
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

from flowguard import detector, tester
from flowguard.calibration import probe_http_strategy
from flowguard.http_handler import is_acceptable_http_probe_status, parse_http_status_code
from flowguard.strategy_synthesizer import _probe_http_full


class _FakeBIOSSLObject:
    """Минимальная имитация ssl.SSLObject поверх ssl.MemoryBIO для offline-тестов."""

    def __init__(self, in_bio, out_bio, client_hello, read_steps, handshake_ok=True):
        self.in_bio = in_bio
        self.out_bio = out_bio
        self._client_hello = client_hello
        self._read_steps = list(read_steps)
        self._handshake_ok = handshake_ok
        self._hs_calls = 0
        self.written_requests = []

    def do_handshake(self):
        self._hs_calls += 1
        if self._hs_calls == 1:
            self.out_bio.write(self._client_hello)
            raise ssl.SSLWantReadError()
        if self._hs_calls == 2:
            # Имитирует ожидание ServerHello/ответа из сокета
            raise ssl.SSLWantReadError()
        if not self._handshake_ok:
            raise ssl.SSLError("handshake failed")
        return None

    def write(self, data: bytes):
        self.written_requests.append(bytes(data))
        self.out_bio.write(b"ENC:" + data)
        return len(data)

    def read(self, n: int):
        if not self._read_steps:
            raise ssl.SSLZeroReturnError()
        step = self._read_steps.pop(0)
        if isinstance(step, BaseException):
            raise step
        return step


class TestHTTPValidators(unittest.TestCase):
    def test_parse_http_status_code(self):
        self.assertEqual(parse_http_status_code(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"), 200)
        self.assertEqual(parse_http_status_code(b"HTTP/2 301 Moved Permanently\r\n"), 301)
        self.assertEqual(parse_http_status_code(b"HTTP/1.0 502 Bad Gateway\r\n"), 502)
        self.assertEqual(parse_http_status_code(b"\x16\x03\x03\x00\x50\x02\x00"), 0)
        self.assertEqual(parse_http_status_code(b"HTTP/1.1 999 Invalid"), 0)
        self.assertEqual(parse_http_status_code(b""), 0)

    def test_is_acceptable_http_probe_status(self):
        self.assertTrue(is_acceptable_http_probe_status("www.youtube.com", 200))
        self.assertTrue(is_acceptable_http_probe_status("example.com", 302))
        self.assertTrue(is_acceptable_http_probe_status("discord.com", 403))
        self.assertTrue(is_acceptable_http_probe_status("example.com", 405))
        self.assertFalse(is_acceptable_http_probe_status("www.youtube.com", 404))
        self.assertTrue(is_acceptable_http_probe_status("cdn.discordapp.com", 404))
        self.assertTrue(is_acceptable_http_probe_status("discord.com", 520))
        self.assertFalse(is_acceptable_http_probe_status("notdiscord.example", 520))
        self.assertFalse(is_acceptable_http_probe_status("example.com", 502))
        self.assertFalse(is_acceptable_http_probe_status("example.com", 0))


class TestProbeHTTPStrategy(unittest.TestCase):
    def _run_with_fake_bio(self, server_recv, read_steps, strategy="combo_tlsrec_tcpsplit", domain="example.com"):
        fake_ch = b"\x16\x03\x01\x00\x10" + b"A" * 16
        fake_ssl_holder = []

        fake_ctx = MagicMock()

        def _wrap_bio(in_bio, out_bio, server_hostname=None):
            obj = _FakeBIOSSLObject(in_bio, out_bio, fake_ch, read_steps)
            fake_ssl_holder.append((obj, server_hostname))
            return obj

        fake_ctx.wrap_bio.side_effect = _wrap_bio
        mock_sock = MagicMock()
        mock_sock.recv.side_effect = list(server_recv)
        mock_executor = MagicMock()

        with patch("flowguard.calibration.socket.socket", return_value=mock_sock), \
             patch("flowguard.calibration.STRATEGY_DISPATCH", {strategy: mock_executor}), \
             patch("flowguard.calibration.time.sleep"):
            result = probe_http_strategy(domain, strategy, ip="198.51.100.10", timeout=2.0, ssl_context=fake_ctx)
        return result, mock_executor, fake_ssl_holder[0], fake_ch

    def test_http_200_64kb_success(self):
        body = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n" + (b"x" * 65536)
        (ok, _lat, detail), mock_exec, (ssl_obj, sni), fake_ch = self._run_with_fake_bio(
            server_recv=[b"\x16\x03\x03\x00\x05hello"],
            read_steps=[body[:16384], body[16384:32768], body[32768:49152], body[49152:65536]],
            domain="example.org",
        )
        self.assertTrue(ok)
        self.assertEqual(detail, "HTTP 200 OK (64KB)")
        self.assertEqual(sni, "example.org")
        self.assertEqual(mock_exec.call_args.args[1], fake_ch)
        self.assertTrue(ssl_obj.written_requests[0].startswith(b"GET / HTTP/1.1\r\nHost: example.org\r\n"))

    def test_http_16kb_stall_detected(self):
        hdr = b"HTTP/1.1 200 OK\r\n\r\n"
        first_chunk = hdr + (b"y" * (16384 - len(hdr)))
        (ok, _lat, detail), _, _, _ = self._run_with_fake_bio(
            server_recv=[b"\x16\x03\x03\x00\x05hello"],
            read_steps=[first_chunk, socket.timeout("stalled")],
        )
        self.assertFalse(ok)
        self.assertEqual(detail, "HTTP 16KB stall (16384B)")

    def test_http_502_rejected(self):
        (ok, _lat, detail), _, _, _ = self._run_with_fake_bio(
            server_recv=[b"\x16\x03\x03\x00\x05hello"],
            read_steps=[b"HTTP/1.1 502 Bad Gateway\r\n\r\nfail"],
        )
        self.assertFalse(ok)
        self.assertIn("HTTP 502", detail)

    def test_plaintext_http_blockpage_rejected(self):
        (ok, _lat, detail), _, _, _ = self._run_with_fake_bio(
            server_recv=[b"HTTP/1.1 403 Forbidden\r\n\r\nBlocked"],
            read_steps=[],
        )
        self.assertFalse(ok)
        self.assertEqual(detail, "HTTP block page injection")

    def test_tls_alert_rejected(self):
        (ok, _lat, detail), _, _, _ = self._run_with_fake_bio(
            server_recv=[b"\x15\x03\x03\x00\x02\x02\x28"],
            read_steps=[],
        )
        self.assertFalse(ok)
        self.assertEqual(detail, "TLS Alert (0x28)")


class TestSynthesizerProbeHTTPFull(unittest.TestCase):
    def _run_probe(self, recv_items, host="example.com"):
        fake_tls = MagicMock()
        fake_tls.recv.side_effect = list(recv_items)
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls
        with patch("flowguard.strategy_synthesizer.socket.create_connection", return_value=MagicMock()), \
             patch("flowguard.strategy_synthesizer.ssl.create_default_context", return_value=fake_ctx):
            return _probe_http_full(host, "198.51.100.1", path="/", timeout=1.0, read_limit=65536)

    def test_http_200_and_error_cases(self):
        ok_res = self._run_probe([b"HTTP/1.1 200 OK\r\n\r\n" + b"a" * 100, b""])
        self.assertTrue(ok_res.ok)
        self.assertEqual(ok_res.http_status, 200)

        inv_res = self._run_probe([b"\x16\x03\x03garbage", b""])
        self.assertFalse(inv_res.ok)
        self.assertEqual(inv_res.error, "invalid_http")

        bad_res = self._run_probe([b"HTTP/1.1 502 Bad Gateway\r\n\r\n", b""])
        self.assertFalse(bad_res.ok)
        self.assertEqual(bad_res.http_status, 502)
        self.assertEqual(bad_res.error, "http_502")

        stall_res = self._run_probe([b"HTTP/1.1 200 OK\r\n\r\n" + b"z" * (16384 - 19), socket.timeout("t")])
        self.assertFalse(stall_res.ok)
        self.assertTrue(stall_res.stall_16k)
        self.assertEqual(stall_res.http_status, 200)


class TestDetectorHTTP(unittest.TestCase):
    def test_check_https_http_success_and_stall(self):
        fake_tls = MagicMock()
        fake_tls.__enter__.return_value = fake_tls
        fake_tls.recv.side_effect = [b"HTTP/1.1 200 OK\r\n\r\nhello", b""]
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls
        with patch("flowguard.detector.socket.create_connection", return_value=MagicMock()), \
             patch("flowguard.detector.ssl.create_default_context", return_value=fake_ctx):
            res = detector.check_https_http("example.com", ip="198.51.100.2", timeout=1.0)
        self.assertTrue(res["ok"])
        self.assertTrue(res["tcp_connected"])
        self.assertTrue(res["tls_ok"])
        self.assertEqual(res["http_status"], 200)
        self.assertFalse(res["stall_16k"])

        fake_tls.recv.side_effect = [b"HTTP/1.1 200 OK\r\n\r\n" + b"s" * (16384 - 19), socket.timeout("drop")]
        with patch("flowguard.detector.socket.create_connection", return_value=MagicMock()), \
             patch("flowguard.detector.ssl.create_default_context", return_value=fake_ctx):
            res_stall = detector.check_https_http("example.com", ip="198.51.100.2", timeout=1.0)
        self.assertFalse(res_stall["ok"])
        self.assertTrue(res_stall["stall_16k"])

    def _run_detector_case(self, wl_res, blocked_res, ttl_v4=65, sni_res=(False, True)):
        det = detector.NetworkDetector()
        det.ttl_mgr = MagicMock()
        det.ttl_mgr.get_current_ttl.return_value = (ttl_v4, 65)

        def _fake_http(host, ip=None, path="/", timeout=2.5, read_limit=32768):
            if host in detector.WHITELIST_SNI_CANDIDATES:
                return dict(wl_res)
            return dict(blocked_res)

        with patch("flowguard.detector.check_tethering_interception", return_value=(False, "ok")), \
             patch("flowguard.detector.check_dns_udp", return_value=True), \
             patch("flowguard.detector.check_dns_poisoning", return_value=(False, "ok")), \
             patch("flowguard.detector.socket.gethostbyname", return_value="198.51.100.5"), \
             patch("flowguard.detector.check_https_http", side_effect=_fake_http), \
             patch("flowguard.detector.check_sni_behavior", return_value=sni_res):
            return det.run_full_diagnosis()

    def test_detector_modes_clean_stall_and_strict_whitelist(self):
        ok_http = {"ok": True, "tcp_connected": True, "tls_ok": True, "http_status": 200, "bytes_received": 32768, "ttfb_ms": 50.0, "stall_16k": False, "error": ""}
        stall_http = {"ok": False, "tcp_connected": True, "tls_ok": True, "http_status": 200, "bytes_received": 16384, "ttfb_ms": 50.0, "stall_16k": True, "error": "stall_16k"}
        dead_tcp = {"ok": False, "tcp_connected": False, "tls_ok": False, "http_status": 0, "bytes_received": 0, "ttfb_ms": 0.0, "stall_16k": False, "error": "TimeoutError"}

        clean = self._run_detector_case(ok_http, ok_http)
        self.assertEqual(clean["detected_mode"], "CLEAN_INTERNET")
        self.assertEqual(clean["http_reachable_ratio"], f"{len(detector.BLOCKED_TARGETS)}/{len(detector.BLOCKED_TARGETS)}")

        stalled = self._run_detector_case(ok_http, stall_http, sni_res=(True, True))
        self.assertEqual(stalled["detected_mode"], "BLACKLIST_DPI")
        self.assertTrue(stalled["stall_16kb_detected"])

        strict = self._run_detector_case(ok_http, dead_tcp)
        self.assertEqual(strict["detected_mode"], "STRICT_WHITELIST")
        self.assertTrue(strict["whitelisted_accessible"])


class TestTesterHTTP(unittest.TestCase):
    def test_tester_bytes_and_http_error_body_handling(self):
        udp = MagicMock(spec=socket.socket)
        udp.recvfrom.return_value = (b"", ("127.0.0.1", 1))

        ok_resp = MagicMock()
        ok_resp.getcode.return_value = 200
        ok_resp.read.return_value = b"A" * 4096
        ok_cm = MagicMock()
        ok_cm.__enter__.return_value = ok_resp

        err_403_fp = io.BytesIO(b"forbidden")
        err_403 = urllib.error.HTTPError("https://discord.com", 403, "Forbidden", {}, err_403_fp)

        err_404 = urllib.error.HTTPError("https://www.youtube.com", 404, "Not Found", {}, io.BytesIO(b"nope"))

        err_timeout_fp = MagicMock()
        err_timeout_fp.read.side_effect = socket.timeout("body stalled")
        err_timeout = urllib.error.HTTPError("https://discord.com", 403, "Forbidden", {}, err_timeout_fp)

        opener = MagicMock()
        opener.open.side_effect = [ok_cm, err_403, err_404, err_timeout]
        targets = [
            {"name": "OK", "host": "example.com", "port": 443},
            {"name": "DC403", "host": "discord.com", "port": 443},
            {"name": "YT404", "host": "www.youtube.com", "port": 443},
            {"name": "DCStall", "host": "discord.com", "port": 443},
        ]
        with patch.object(tester, "TEST_TARGETS", targets), \
             patch("flowguard.tester.urllib.request.build_opener", return_value=opener), \
             patch("flowguard.tester.socket.socket", return_value=udp):
            results = tester.test_proxy_connection()

        self.assertTrue(results[0]["status"])
        self.assertEqual(results[0]["bytes_received"], 4096)

        self.assertTrue(results[1]["status"])
        self.assertEqual(results[1]["code"], 403)
        self.assertEqual(results[1]["bytes_received"], len(b"forbidden"))

        self.assertFalse(results[2]["status"])
        self.assertEqual(results[2]["code"], 404)

        self.assertFalse(results[3]["status"])
        self.assertIn("error", results[3])


if __name__ == "__main__":
    unittest.main()
