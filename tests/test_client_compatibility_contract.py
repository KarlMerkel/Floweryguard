"""Кроссплатформенный контракт совместимости Flowery с внешними клиентами (WinINet, Java/SOCKS, TLS, PacketEngine)."""

import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from flowguard.config import Config
from flowguard.packet_engine import PacketEngine, build_winws2_hostlist
from flowguard.proxy import DPIBypassProxy
from flowguard.proxy_server import AsyncProxyServer
from flowguard.system_proxy import MAX_WININET_PROXY_OVERRIDE_LEN, SystemProxyManager, build_proxy_override


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError(f"Ожидалось {n} байт, получено {len(out)}")
        out.extend(chunk)
    return bytes(out)


def _build_tls_client_hello(sni: str = "compat.example.test") -> bytes:
    """Собирает валидный минимальный TLS ClientHello с расширением SNI."""
    sni_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    body = (
        b"\x03\x03"                 # legacy_version TLS 1.2
        + (b"\x11" * 32)            # random
        + b"\x00"                   # session_id_len
        + b"\x00\x02\x13\x01"       # cipher_suites (TLS_AES_128_GCM_SHA256)
        + b"\x01\x00"               # compression_methods (null)
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _parse_wininet_proxy_server(value: str) -> dict:
    """Упрощённый аналог парсера urllib.request.getproxies_registry для формата WinINet."""
    if "=" not in value:
        return {"http": value, "https": value, "ftp": value, "socks": value}
    result = {}
    for raw_part in value.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        scheme, addr = part.split("=", 1)
        result[scheme.strip().lower()] = addr.strip()
    return result


class _EchoServer:
    def __init__(self, reply_once: bytes = b""):
        self.reply_once = reply_once
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(2.0)
            if self.reply_once:
                first = conn.recv(4096)
                if first:
                    conn.sendall(self.reply_once)
                return
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


class TestWinINetContract(unittest.TestCase):
    def test_proxy_server_has_only_http_and_https_schemes(self):
        for addr in ("127.0.0.1:8118", "127.0.0.1:9090"):
            mgr = SystemProxyManager(proxy_address=addr)
            value = mgr.registry_proxy_server()
            parsed = _parse_wininet_proxy_server(value)
            self.assertEqual(set(parsed.keys()), {"http", "https"})
            self.assertEqual(parsed["http"], addr)
            self.assertEqual(parsed["https"], addr)
            self.assertNotIn("socks", parsed)
            self.assertNotIn("ftp", parsed)

    def test_proxy_override_contract_all_combinations(self):
        required_local = (
            "127.0.0.1", "127.*", "localhost", "[::1]", "<local>",
            "10.*", "192.168.*",
            "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.20.*", "172.21.*",
            "172.22.*", "172.23.*", "172.24.*", "172.25.*", "172.26.*", "172.27.*",
            "172.28.*", "172.29.*", "172.30.*", "172.31.*",
        )
        for p_disc in (True, False):
            for p_yt in (True, False):
                with self.subTest(proxy_discord=p_disc, proxy_youtube=p_yt):
                    override = build_proxy_override(proxy_discord=p_disc, proxy_youtube=p_yt)
                    self.assertLessEqual(len(override), MAX_WININET_PROXY_OVERRIDE_LEN)
                    self.assertNotIn("\n", override)
                    self.assertNotIn("\r", override)
                    self.assertNotIn(" ", override)
                    parts = override.split(";")
                    self.assertTrue(all(parts))
                    self.assertEqual(len(parts), len(set(parts)))
                    # Голый "::1" без скобок ломает Windows cryptnet/Schannel (ERROR_INVALID_PARAMETER 87).
                    self.assertNotIn("::1", parts)
                    for item in required_local:
                        self.assertIn(item, parts)
                    self.assertLess(override.index("<local>"), 200)


class TestDPIBypassProxyClientContract(unittest.TestCase):
    def setUp(self):
        self.echo = _EchoServer()
        cfg = Config(config_path="__nonexistent_contract__.ini")
        cfg._overrides.update({
            ("proxy", "host"): "127.0.0.1",
            ("proxy", "port"): 0,
            ("proxy", "timeout"): 3,
            ("strategy", "auto_strategy"): False,
        })
        self.proxy = DPIBypassProxy(cfg)
        self.proxy._connect_target = self._local_connect_target
        self.proxy.start()
        self.port = self.proxy.server_sock.getsockname()[1]

    def tearDown(self):
        self.proxy.stop()
        self.echo.close()

    def _local_connect_target(self, host, port, exclude_ip=None, target_ip=None, timeout=None):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(("127.0.0.1", int(port)))
        return s

    def _dial(self) -> socket.socket:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=3.0)
        s.settimeout(3.0)
        return s

    def test_self_check_passes(self):
        ok, errors = self.proxy.run_local_self_check()
        self.assertTrue(ok, errors)
        self.assertEqual(errors, [])

    def test_socks5_byte_by_byte_fragmented_handshake(self):
        with self._dial() as s:
            for b in b"\x05\x01\x00":
                s.sendall(bytes([b]))
                time.sleep(0.005)
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", self.echo.port)
            for b in req:
                s.sendall(bytes([b]))
                time.sleep(0.005)
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x00")
            s.sendall(b"frag-ok")
            self.assertEqual(_recv_exact(s, 7), b"frag-ok")

    def test_socks5_coalesced_request_and_payload(self):
        with self._dial() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", self.echo.port)
            s.sendall(req + b"coalesced-payload")
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x00")
            self.assertEqual(_recv_exact(s, len(b"coalesced-payload")), b"coalesced-payload")

    def test_socks5_tls_client_hello_uses_fast_fallback(self):
        hello = _build_tls_client_hello("compat.example.test")
        server_hello = b"\x16\x03\x03\x00\x04TEST"

        def _fake_handshake(client_sock, target_sock, host, port, first_pkt):
            self.assertEqual(host, "compat.example.test")
            self.assertEqual(first_pkt, hello)
            return target_sock, "direct", "compat.example.test", server_hello

        with patch.object(self.proxy, "_handshake_with_fast_fallback", side_effect=_fake_handshake) as mock_hs, \
             self._dial() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            host_bytes = b"compat.example.test"
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", self.echo.port))
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x00")
            s.sendall(hello)
            self.assertEqual(_recv_exact(s, len(server_hello)), server_hello)
            mock_hs.assert_called_once()

    def test_socks5_and_socks4a_errors_return_protocol_codes(self):
        self.proxy._connect_target = lambda *a, **kw: None
        self.proxy._connect_with_recovery = lambda *a, **kw: None

        with self._dial() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 443))
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x05")

        with self._dial() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            s.sendall(b"\x05\x01\x00\x09\x00\x00\x00\x00\x01\xbb")
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x08")

        with self._dial() as s:
            s.sendall(struct.pack("!BBH", 0x04, 0x01, 443) + b"\x00\x00\x00\x01\x00bad.example\x00")
            self.assertEqual(_recv_exact(s, 8)[:2], b"\x00\x5b")

    def test_binary_prefixes_drop_fast_and_anomaly_log_throttled(self):
        with patch("flowguard.proxy.logger.warning") as mock_warn:
            for prefix in (b"\x00abc", b"\x16\x03\x01\x00\x05hi", b"\xff\xfe\xfd"):
                t0 = time.monotonic()
                with self._dial() as s:
                    s.sendall(prefix)
                    self.assertEqual(s.recv(64), b"")
                self.assertLess(time.monotonic() - t0, 1.0)
            self.assertEqual(mock_warn.call_count, 3)

            # Повтор того же префикса должен троттлиться (60 с)
            with self._dial() as s:
                s.sendall(b"\x16\x03\x01\x00\x05again")
                self.assertEqual(s.recv(64), b"")
            self.assertEqual(mock_warn.call_count, 3)


class TestAsyncProxyClientContract(unittest.TestCase):
    def setUp(self):
        self.echo = _EchoServer()
        self.proxy = AsyncProxyServer(host="127.0.0.1", port=0, dns_router=MagicMock())
        self.proxy._resolve_candidates = lambda host, port: ["127.0.0.1"]
        self.proxy.start()
        self.port = self.proxy.port

    def tearDown(self):
        self.proxy.stop()
        self.echo.close()

    def _dial(self) -> socket.socket:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=3.0)
        s.settimeout(3.0)
        return s

    def test_async_socks5_tls_and_error_codes(self):
        hello = _build_tls_client_hello("compat.example.test")
        server_hello = b"\x16\x03\x03\x00\x04OKOK"

        async def _fake_open_tls(host, port, pkt):
            import asyncio
            reader = asyncio.StreamReader()
            writer = MagicMock()
            writer.can_write_eof.return_value = False
            writer.close = MagicMock()

            async def _wait_closed():
                return None

            async def _drain():
                return None

            writer.wait_closed = _wait_closed
            writer.drain = _drain
            reader.feed_eof()
            return "127.0.0.1", "direct", reader, writer, server_hello

        with patch.object(self.proxy, "_open_tls_tunnel", side_effect=_fake_open_tls) as mock_tls, \
             self._dial() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            h = b"compat.example.test"
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack("!H", self.echo.port))
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x00")
            s.sendall(hello)
            self.assertEqual(_recv_exact(s, len(server_hello)), server_hello)
            mock_tls.assert_called_once()

        with self._dial() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x04\xd2")
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x07")

        self.proxy._resolve_candidates = lambda host, port: []
        with self._dial() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 443))
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x05")

        t0 = time.monotonic()
        with self._dial() as s:
            s.sendall(b"\x16\x03\x01\x00\x05drop")
            self.assertEqual(s.recv(64), b"")
        self.assertLess(time.monotonic() - t0, 1.0)


class TestPacketEngineHostlistContract(unittest.TestCase):
    def test_hostlist_utf8_no_bom_and_wired_into_winws2_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            wl = os.path.join(tmp, "whitelist.txt")
            hl = os.path.join(tmp, "winws2_hostlist.txt")
            with open(wl, "w", encoding="utf-8") as f:
                f.write("# comment\n\n*.example.com\nbad*mid.example.org\nexact.example.net\n")

            out = build_winws2_hostlist(wl, hl)
            self.assertEqual(out, hl)
            raw = open(hl, "rb").read()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            text = raw.decode("utf-8")
            lines = [line for line in text.splitlines()]
            self.assertEqual(lines, ["example.com", "exact.example.net"])
            self.assertNotIn("*", text)
            self.assertNotIn("?", text)

            engine = PacketEngine(mode="hybrid", tcp_desync=True, hostlist_file=hl)
            args = engine.build_winws2_args(hostlist_file=hl)
            self.assertIn(f"--hostlist={hl}", args)


if __name__ == "__main__":
    unittest.main()
