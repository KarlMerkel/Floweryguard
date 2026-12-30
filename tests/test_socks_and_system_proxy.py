"""Тесты формата ProxyServer (WinINet) и mixed HTTP + SOCKS5/SOCKS4a в ProxyServer и AsyncProxyServer."""

import socket
import struct
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from flowguard.config import Config
from flowguard.power_watchdog import PowerWatchdog
from flowguard.proxy import DPIBypassProxy
from flowguard.proxy_server import AsyncProxyServer
from flowguard.system_proxy import SystemProxyManager


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError(f"Ожидалось {n} байт, получено {len(out)}")
        out.extend(chunk)
    return bytes(out)


class _EchoServer:
    """Локальный TCP echo-сервер (поддерживает режим server-first с баннером)."""

    def __init__(self, banner: bytes = b""):
        self.banner = banner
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
            if self.banner:
                conn.sendall(self.banner)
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


class TestSystemProxyFormat(unittest.TestCase):
    def test_registry_proxy_server_formats_schemes(self):
        mgr = SystemProxyManager(proxy_address="127.0.0.1:8118")
        self.assertEqual(mgr.registry_proxy_server(), "http=127.0.0.1:8118;https=127.0.0.1:8118")

        qualified = SystemProxyManager(proxy_address="http=127.0.0.1:9000;https=127.0.0.1:9000")
        self.assertEqual(qualified.registry_proxy_server(), "http=127.0.0.1:9000;https=127.0.0.1:9000")

    def test_enable_writes_qualified_proxy_server(self):
        mgr = SystemProxyManager(proxy_address="127.0.0.1:8118")
        mgr.get_current_settings = MagicMock(return_value=(0, "", ""))
        fake_cm = MagicMock()
        fake_cm.__enter__.return_value = MagicMock()
        fake_cm.__exit__.return_value = False
        written = {}

        def _set_val(_k, name, _r, _t, value):
            written[name] = value

        fake_winreg = MagicMock(REG_SZ=1, REG_DWORD=4, KEY_QUERY_VALUE=1, KEY_SET_VALUE=2, KEY_READ=1, HKEY_CURRENT_USER=1)
        fake_winreg.OpenKey.return_value = fake_cm
        fake_winreg.SetValueEx.side_effect = _set_val

        with patch("flowguard.system_proxy.sys.platform", "win32"), \
             patch("flowguard.system_proxy.winreg", fake_winreg), \
             patch("flowguard.system_proxy.refresh_system_proxy_settings"):
            self.assertTrue(mgr.enable())

        self.assertEqual(written["ProxyEnable"], 1)
        self.assertEqual(written["ProxyServer"], "http=127.0.0.1:8118;https=127.0.0.1:8118")

    def test_ensure_active_upgrades_bare_proxy_server(self):
        mgr = SystemProxyManager(proxy_address="127.0.0.1:8118")
        mgr.get_current_settings = MagicMock(return_value=(1, "127.0.0.1:8118", "<local>"))
        mgr.enable = MagicMock(return_value=True)
        self.assertTrue(mgr.ensure_active())
        mgr.enable.assert_called_once()

        mgr.enable.reset_mock()
        mgr.get_current_settings = MagicMock(return_value=(1, "http=127.0.0.1:8118;https=127.0.0.1:8118", "<local>"))
        with patch("flowguard.system_proxy.refresh_system_proxy_settings") as mock_ref:
            self.assertTrue(mgr.ensure_active())
            mock_ref.assert_called_once()
        mgr.enable.assert_not_called()

    def test_disable_and_force_cleanup_match_both_formats(self):
        for srv in ("127.0.0.1:8118", "http=127.0.0.1:8118;https=127.0.0.1:8118"):
            with self.subTest(srv=srv):
                mgr = SystemProxyManager(proxy_address="127.0.0.1:8118")
                self.assertTrue(mgr._matches_proxy_address(srv))
                fake_cm = MagicMock()
                fake_cm.__enter__.return_value = MagicMock()
                fake_cm.__exit__.return_value = False
                fake_winreg = MagicMock(REG_SZ=1, REG_DWORD=4, KEY_QUERY_VALUE=1, KEY_SET_VALUE=2, KEY_READ=1, HKEY_CURRENT_USER=1)
                values = {"ProxyServer": (srv, fake_winreg.REG_SZ), "ProxyOverride": ("<local>", fake_winreg.REG_SZ)}
                fake_winreg.OpenKey.return_value = fake_cm
                fake_winreg.QueryValueEx.side_effect = lambda _k, n: values[n]
                with patch("flowguard.system_proxy.sys.platform", "win32"), \
                     patch("flowguard.system_proxy.winreg", fake_winreg), \
                     patch("flowguard.system_proxy.refresh_system_proxy_settings"):
                    self.assertTrue(mgr.force_cleanup())
                deleted = {c.args[1] for c in fake_winreg.DeleteValue.call_args_list}
                self.assertIn("ProxyServer", deleted)

    def test_power_watchdog_upgrades_bare_proxy_server(self):
        app = MagicMock()
        app._is_active = True
        app.config.proxy_host = "127.0.0.1"
        app.config.proxy_port = 8118
        app.config.auto_system_proxy = True
        app.config.discord_voice_udp = False
        mgr = SystemProxyManager(proxy_address="127.0.0.1:8118")
        mgr.get_current_settings = MagicMock(return_value=(1, "127.0.0.1:8118", ""))
        mgr.ensure_active = MagicMock(return_value=True)
        app.proxy_mgr = mgr

        wd = PowerWatchdog(app)
        wd.is_running = True
        wd._start_time = time.time() - 30.0
        wd._is_proxy_socket_alive = MagicMock(return_value=True)
        wd._detect_network_change = MagicMock(return_value=False)

        calls = [0]

        def _fake_wait(_timeout):
            calls[0] += 1
            if calls[0] >= 5:
                wd.is_running = False
                wd._stop_event.set()
            return False

        with patch.object(wd._stop_event, "wait", side_effect=_fake_wait):
            wd._watchdog_loop()

        mgr.ensure_active.assert_called_once()


class TestProxyServerMixedProtocols(unittest.TestCase):
    def setUp(self):
        self.echo = _EchoServer()
        self.banner_echo = _EchoServer(banner=b"SERVER-FIRST-HELLO\r\n")
        cfg = Config(config_path="__nonexistent_test__.ini")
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
        self.assertNotEqual(self.port, 8118)

    def tearDown(self):
        self.proxy.stop()
        self.echo.close()
        self.banner_echo.close()

    def _local_connect_target(self, host, port, exclude_ip=None, target_ip=None, timeout=None):
        target = "127.0.0.1"
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect((target, int(port)))
        return s

    def _dial_proxy(self) -> socket.socket:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=3.0)
        s.settimeout(3.0)
        return s

    def test_socks5_domain_and_ipv4_echo(self):
        for atyp, addr_bytes in (
            (0x03, bytes([len(b"echo.example.test")]) + b"echo.example.test"),
            (0x01, socket.inet_aton("127.0.0.1")),
        ):
            with self.subTest(atyp=atyp), self._dial_proxy() as s:
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
                s.sendall(bytes([0x05, 0x01, 0x00, atyp]) + addr_bytes + struct.pack("!H", self.echo.port))
                reply = _recv_exact(s, 10)
                self.assertEqual(reply[:2], b"\x05\x00")
                payload = b"ping-minecraft-payload"
                s.sendall(payload)
                self.assertEqual(_recv_exact(s, len(payload)), payload)

    def test_socks5_rejects_missing_no_auth_and_unsupported_cmd(self):
        with self._dial_proxy() as s:
            s.sendall(b"\x05\x01\x02")
            self.assertEqual(_recv_exact(s, 2), b"\x05\xff")

        with self._dial_proxy() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            s.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack("!H", 1234))
            reply = _recv_exact(s, 10)
            self.assertEqual(reply[:2], b"\x05\x07")

    def test_socks5_server_first_protocol_no_stall(self):
        t0 = time.monotonic()
        with self._dial_proxy() as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", self.banner_echo.port))
            self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x00")
            banner = _recv_exact(s, len(b"SERVER-FIRST-HELLO\r\n"))
            elapsed = time.monotonic() - t0
        self.assertEqual(banner, b"SERVER-FIRST-HELLO\r\n")
        self.assertLess(elapsed, 2.0)

    def test_socks4_and_socks4a_echo(self):
        with self._dial_proxy() as s:
            s.sendall(struct.pack("!BBH", 0x04, 0x01, self.echo.port) + socket.inet_aton("127.0.0.1") + b"user\x00")
            self.assertEqual(_recv_exact(s, 8)[:2], b"\x00\x5a")
            s.sendall(b"hello-socks4")
            self.assertEqual(_recv_exact(s, len(b"hello-socks4")), b"hello-socks4")

        with self._dial_proxy() as s:
            s.sendall(
                struct.pack("!BBH", 0x04, 0x01, self.echo.port)
                + b"\x00\x00\x00\x01"
                + b"\x00"
                + b"mc.example.test\x00"
            )
            self.assertEqual(_recv_exact(s, 8)[:2], b"\x00\x5a")
            s.sendall(b"hello-socks4a")
            self.assertEqual(_recv_exact(s, len(b"hello-socks4a")), b"hello-socks4a")

    def test_http_connect_and_binary_prefix_drop(self):
        with self._dial_proxy() as s:
            s.sendall(f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{self.echo.port}\r\n\r\n".encode())
            resp = s.recv(1024)
            self.assertIn(b"200 Connection Established", resp)
            s.sendall(b"http-connect-ok")
            self.assertEqual(_recv_exact(s, len(b"http-connect-ok")), b"http-connect-ok")

        t0 = time.monotonic()
        with self._dial_proxy() as s:
            s.sendall(b"\x16\x03\x01\x00\x05hello")
            data = s.recv(1024)
        self.assertEqual(data, b"")
        self.assertLess(time.monotonic() - t0, 1.0)


class TestAsyncProxyServerMixedProtocols(unittest.TestCase):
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

    def test_async_socks5_domain_ipv4_socks4a_and_http_connect(self):
        for atyp, addr in (
            (0x03, bytes([len(b"mc.example.test")]) + b"mc.example.test"),
            (0x01, socket.inet_aton("127.0.0.1")),
        ):
            with self.subTest(atyp=atyp), self._dial() as s:
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(_recv_exact(s, 2), b"\x05\x00")
                s.sendall(bytes([0x05, 0x01, 0x00, atyp]) + addr + struct.pack("!H", self.echo.port))
                self.assertEqual(_recv_exact(s, 10)[:2], b"\x05\x00")
                s.sendall(b"async-socks5")
                self.assertEqual(_recv_exact(s, len(b"async-socks5")), b"async-socks5")

        with self._dial() as s:
            s.sendall(
                struct.pack("!BBH", 0x04, 0x01, self.echo.port)
                + b"\x00\x00\x00\x01\x00mc.example.test\x00"
            )
            self.assertEqual(_recv_exact(s, 8)[:2], b"\x00\x5a")
            s.sendall(b"async-socks4a")
            self.assertEqual(_recv_exact(s, len(b"async-socks4a")), b"async-socks4a")

        with self._dial() as s:
            s.sendall(f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{self.echo.port}\r\n\r\n".encode())
            resp = s.recv(1024)
            self.assertIn(b"200 Connection Established", resp)
            s.sendall(b"async-http")
            self.assertEqual(_recv_exact(s, len(b"async-http")), b"async-http")


if __name__ == "__main__":
    unittest.main()
