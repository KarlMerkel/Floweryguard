"""Тесты локального Telegram WebSocket-прокси (аналог Flowseal/tg-ws-proxy)."""
import base64
import hashlib
import socket
import ssl
import struct
import threading
import unittest

from unittest.mock import patch

from flowguard.tg_ws_proxy import (
    SOCKS5_ATYP_IPV4,
    SOCKS5_CMD_CONNECT,
    SOCKS5_VERSION,
    TGWSProxyServer,
    WS_MAGIC_GUID,
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_PING,
    WS_OPCODE_PONG,
    build_tg_socks_link,
    encode_ws_frame,
    identify_telegram_dc,
    open_tg_proxy_dialog,
    parse_dc_ip_map,
    read_ws_frame,
)


def _server_ws_frame(payload: bytes, opcode: int = WS_OPCODE_BINARY) -> bytes:
    """Формирует немаскированный серверный WebSocket-фрейм для тестов."""
    first = 0x80 | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        return struct.pack("!BB", first, n) + payload
    if n < 65536:
        return struct.pack("!BBH", first, 126, n) + payload
    return struct.pack("!BBQ", first, 127, n) + payload


class _MockWSEchoServer:
    """Локальный mock WS-сервер поверх plain/wrap (через подмену ssl_context)."""

    def __init__(self):
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.sock.settimeout(0.3)
        self.port = self.sock.getsockname()[1]
        self.got_pong = threading.Event()
        self.received_host = ""
        self._t = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._t.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    req += chunk
                lines = req.decode("latin1").splitlines()
                headers = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                self.received_host = headers.get("host", "")
                key = headers.get("sec-websocket-key", "")
                accept = base64.b64encode(hashlib.sha1((key + WS_MAGIC_GUID).encode()).digest()).decode()
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                # Приклеиваем ранний фрейм и ping прямо к хвосту ответа 101
                conn.sendall(resp + _server_ws_frame(b"HELLO_EARLY") + _server_ws_frame(b"p", WS_OPCODE_PING))
                while not self._stop.is_set():
                    op, body, _ = read_ws_frame(conn)
                    if op == WS_OPCODE_PONG and body == b"p":
                        self.got_pong.set()
                    elif op == WS_OPCODE_BINARY:
                        conn.sendall(_server_ws_frame(b"WS:" + body))
                    elif op == WS_OPCODE_CLOSE:
                        break
            except (EOFError, OSError, ValueError):
                pass
            finally:
                conn.close()

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._t.join(timeout=1.0)


class _PassthroughSSLContext:
    """Тестовый контекст без TLS для проверки WebSocket-протокола на localhost."""

    def wrap_socket(self, sock, server_hostname=None):
        return sock


class _DummyDNS:
    def resolve(self, _host):
        return []

    def close(self):
        pass


class TestTGWSProxy(unittest.TestCase):
    def test_identify_telegram_dc_and_parse_map(self):
        self.assertEqual(identify_telegram_dc("149.154.167.50"), (2, False))
        self.assertEqual(identify_telegram_dc("149.154.167.220"), (4, False))
        self.assertEqual(identify_telegram_dc("149.154.167.222"), (4, True))
        self.assertEqual(identify_telegram_dc("kws4-1.web.telegram.org"), (4, True))
        self.assertEqual(identify_telegram_dc("kws2.web.telegram.org"), (2, False))
        self.assertEqual(identify_telegram_dc("91.108.56.130"), (5, False))
        self.assertIsNone(identify_telegram_dc("93.184.216.34"))
        self.assertIsNone(identify_telegram_dc("example.com"))

        parsed = parse_dc_ip_map("2:149.154.167.220, 4:149.154.167.220; bad:ip, 9:1.1.1.1")
        self.assertEqual(parsed, {2: ("149.154.167.220",), 4: ("149.154.167.220",)})
        self.assertEqual(build_tg_socks_link("127.0.0.1", 1443), "tg://socks?server=127.0.0.1&port=1443")

    def test_open_tg_proxy_dialog_uses_startfile_with_fallback(self):
        with patch("os.startfile", return_value=None, create=True) as mock_start:
            self.assertTrue(open_tg_proxy_dialog("127.0.0.1", 1443))
            mock_start.assert_called_once_with("tg://socks?server=127.0.0.1&port=1443")

        with patch("os.startfile", side_effect=OSError("no assoc"), create=True), \
             patch("webbrowser.open", return_value=True) as mock_web:
            self.assertTrue(open_tg_proxy_dialog("127.0.0.1", 1443))
            mock_web.assert_called_once_with("tg://socks?server=127.0.0.1&port=1443")

    def test_ws_frame_encode_decode_masking_and_large_payload(self):
        for size in (0, 5, 200, 70000):
            data = bytes((i * 37) % 256 for i in range(size))
            raw = encode_ws_frame(data, WS_OPCODE_BINARY, mask_key=b"\x12\x34\x56\x78")
            s1, s2 = socket.socketpair()
            try:
                t = threading.Thread(target=s1.sendall, args=(raw,), daemon=True)
                t.start()
                op, out, fin = read_ws_frame(s2)
                t.join(timeout=2.0)
                self.assertEqual((op, fin, out), (WS_OPCODE_BINARY, True, data))
            finally:
                s1.close()
                s2.close()

    def test_socks5_to_ws_roundtrip_early_bytes_and_ping_pong(self):
        ws_srv = _MockWSEchoServer()
        ws_srv.start()
        proxy = TGWSProxyServer(
            host="127.0.0.1",
            port=0,
            dc_ip_raw="2:127.0.0.1",
            fallback_tcp=False,
            connect_timeout=2.0,
            dns_router=_DummyDNS(),
            ssl_context=_PassthroughSSLContext(),  # type: ignore[arg-type]
            ws_port=ws_srv.port,
        )
        self.assertTrue(proxy.start())
        client = None
        try:
            client = socket.create_connection(("127.0.0.1", proxy.port), timeout=2.0)
            client.settimeout(2.0)
            client.sendall(bytes([SOCKS5_VERSION, 1, 0x00]))
            self.assertEqual(client.recv(2), bytes([SOCKS5_VERSION, 0x00]))
            # CONNECT к Telegram DC2 IP 149.154.167.50:443
            dc2_ip = socket.inet_pton(socket.AF_INET, "149.154.167.50")
            client.sendall(bytes([SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00, SOCKS5_ATYP_IPV4]) + dc2_ip + struct.pack("!H", 443))
            rep = client.recv(10)
            self.assertEqual(rep[1], 0x00)
            # Должен прийти хвост фрейма, приклеенный сразу после 101
            self.assertEqual(client.recv(64), b"HELLO_EARLY")
            # Проверка round-trip бинарного 64-байтного obfuscated2 заголовка
            obf_init = bytes(range(64))
            client.sendall(obf_init)
            self.assertEqual(client.recv(128), b"WS:" + obf_init)
            self.assertTrue(ws_srv.got_pong.wait(timeout=1.5))
            self.assertEqual(ws_srv.received_host, "kws2.web.telegram.org")
            self.assertEqual(proxy.ws_connections, 1)
        finally:
            if client is not None:
                client.close()
            proxy.stop()
            ws_srv.stop()

    def test_socks5_tcp_fallback_when_non_telegram_target(self):
        echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo.bind(("127.0.0.1", 0))
        echo.listen(1)
        echo_port = echo.getsockname()[1]

        def serve_echo():
            conn, _ = echo.accept()
            try:
                data = conn.recv(64)
                conn.sendall(b"TCP:" + data)
            finally:
                conn.close()

        t = threading.Thread(target=serve_echo, daemon=True)
        t.start()
        proxy = TGWSProxyServer(
            host="127.0.0.1",
            port=0,
            fallback_tcp=True,
            connect_timeout=2.0,
            dns_router=_DummyDNS(),
        )
        self.assertTrue(proxy.start())
        client = None
        try:
            client = socket.create_connection(("127.0.0.1", proxy.port), timeout=2.0)
            client.settimeout(2.0)
            client.sendall(bytes([SOCKS5_VERSION, 1, 0x00]))
            self.assertEqual(client.recv(2), bytes([SOCKS5_VERSION, 0x00]))
            lo = socket.inet_pton(socket.AF_INET, "127.0.0.1")
            client.sendall(bytes([SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00, SOCKS5_ATYP_IPV4]) + lo + struct.pack("!H", echo_port))
            rep = client.recv(10)
            self.assertEqual(rep[1], 0x00)
            client.sendall(b"hi")
            self.assertEqual(client.recv(64), b"TCP:hi")
            self.assertEqual(proxy.tcp_fallbacks, 1)
        finally:
            if client is not None:
                client.close()
            proxy.stop()
            echo.close()
            t.join(timeout=1.0)


if __name__ == "__main__":
    unittest.main()
