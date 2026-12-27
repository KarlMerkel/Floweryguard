"""Локальный Telegram WebSocket-прокси (аналог Flowseal/tg-ws-proxy на чистом stdlib).

Принимает локальные SOCKS5-соединения (tg://socks?server=127.0.0.1&port=1443) от
Telegram Desktop / мобильного клиента и туннелирует MTProto-поток (включая стартовый
64-байтный заголовок obfuscated2) внутрь зашифрованных бинарных WebSocket-фреймов
поверх TLS (wss://kws{dc}.web.telegram.org/apiws).

Особенности:
- Строго стандартная библиотека Python 3.8+ (без pip-зависимостей и без ослабления TLS).
- Поддержка явной настройки dc_ip в config.ini (формат "2:149.154.167.220,4:149.154.167.220").
- Порядок кандидатов по правилам AGENTS.md:
  1) явный dc_ip из config.ini,
  2) DNS через DNSRouter для kws{dc}.web.telegram.org / kws{dc}-1.web.telegram.org,
  3) резервные официальные адреса DC (при сбое/таймауте DNS-адреса),
  4) откат на прямое TCP-соединение (если fallback_tcp=true).
- Ограниченный по времени кэш недоступных кандидатов с экспоненциальным backoff (60 -> 120 -> 240 -> 480 с), чтобы не тормозить переподключения.
- Полная проверка TLS-сертификата и Sec-WebSocket-Accept, обработка Ping/Pong/Close и хвоста после 101.
"""

import base64
from dataclasses import dataclass
import hashlib
import ipaddress
import os
import select
import secrets
import socket
import ssl
import struct
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    from flowguard.dns_router import DNSRouter
    from flowguard.logger import get_logger
except ImportError:
    from Floweryguard.dns_router import DNSRouter
    from Floweryguard.logger import get_logger

logger = get_logger("TGWSProxy")

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_OPCODE_CONTINUATION = 0x0
WS_OPCODE_TEXT = 0x1
WS_OPCODE_BINARY = 0x2
WS_OPCODE_CLOSE = 0x8
WS_OPCODE_PING = 0x9
WS_OPCODE_PONG = 0xA

SOCKS5_VERSION = 0x05
SOCKS5_AUTH_NONE = 0x00
SOCKS5_AUTH_NO_ACCEPTABLE = 0xFF
SOCKS5_CMD_CONNECT = 0x01
SOCKS5_ATYP_IPV4 = 0x01
SOCKS5_ATYP_DOMAIN = 0x03
SOCKS5_ATYP_IPV6 = 0x04

# Сопоставление официальных подсетей Telegram DC с номерами DC (только протокольная маршрутизация).
_TELEGRAM_DC_NETWORKS: Tuple[Tuple[ipaddress._BaseNetwork, int, bool], ...] = (
    (ipaddress.ip_network("149.154.175.50/32"), 1, False),
    (ipaddress.ip_network("149.154.175.53/32"), 1, False),
    (ipaddress.ip_network("149.154.175.54/32"), 1, False),
    (ipaddress.ip_network("149.154.175.100/32"), 3, False),
    (ipaddress.ip_network("149.154.174.0/23"), 1, False),
    (ipaddress.ip_network("149.154.175.0/24"), 1, False),
    (ipaddress.ip_network("149.154.167.220/32"), 4, False),
    (ipaddress.ip_network("149.154.167.222/32"), 4, True),
    (ipaddress.ip_network("149.154.167.91/32"), 4, False),
    (ipaddress.ip_network("149.154.167.92/32"), 4, False),
    (ipaddress.ip_network("149.154.167.0/24"), 2, False),
    (ipaddress.ip_network("149.154.164.0/22"), 4, False),
    (ipaddress.ip_network("149.154.170.0/23"), 5, False),
    (ipaddress.ip_network("91.108.4.0/22"), 2, False),
    (ipaddress.ip_network("91.108.8.0/22"), 2, True),
    (ipaddress.ip_network("91.108.12.0/22"), 3, False),
    (ipaddress.ip_network("91.108.16.0/22"), 4, False),
    (ipaddress.ip_network("91.108.20.0/22"), 4, True),
    (ipaddress.ip_network("91.108.56.0/22"), 5, False),
    (ipaddress.ip_network("91.108.58.0/23"), 5, True),
    (ipaddress.ip_network("95.161.64.0/20"), 2, False),
    (ipaddress.ip_network("2001:b28:f23d::/48"), 1, False),
    (ipaddress.ip_network("2001:b28:f23f::/48"), 3, False),
    (ipaddress.ip_network("2001:67c:4e8::/48"), 2, False),
    (ipaddress.ip_network("2001:b28:f242::/48"), 4, False),
    (ipaddress.ip_network("2001:b28:f243::/48"), 5, False),
)

# Резервные кандидаты только на случай, если DNS-адрес недоступен (не вытесняют рабочий DNS/dc_ip).
DEFAULT_DC_FALLBACK_IPS: Dict[int, Tuple[str, ...]] = {
    2: ("149.154.167.220",),
    4: ("149.154.167.220",),
}


@dataclass(frozen=True)
class TGWSProbeResult:
    """Результат проверки одного WebSocket-эндпоинта Telegram."""

    dc: int
    host: str
    ip: str
    ok: bool
    latency_ms: int
    status: str = ""
    error: str = ""


def build_tg_socks_link(host: str = "127.0.0.1", port: int = 1443) -> str:
    """Возвращает ссылку быстрого подключения для Telegram Desktop / Mobile."""
    return f"tg://socks?server={host}&port={int(port)}"


def open_tg_proxy_dialog(host: str = "127.0.0.1", port: int = 1443) -> bool:
    """Открывает в Telegram окно подтверждения прокси-сервера (остаётся нажать «Подключить»)."""
    link = build_tg_socks_link(host, port)
    try:
        if hasattr(os, "startfile"):
            os.startfile(link)  # type: ignore[attr-defined]
            return True
    except OSError as exc:
        logger.debug("[TGWSProxy] os.startfile failed for %s: %s", link, exc)
    try:
        import webbrowser
        return bool(webbrowser.open(link))
    except Exception as exc:
        logger.warning("[TGWSProxy] Не удалось открыть ссылку %s: %s", link, exc)
        return False


def parse_dc_ip_map(raw: str) -> Dict[int, Tuple[str, ...]]:
    """Разбирает строку вида '2:149.154.167.220,4:149.154.167.220' в словарь {dc: (ip, ...)}."""
    parsed: Dict[int, List[str]] = {}
    if not raw:
        return {}
    for token in raw.replace(";", ",").split(","):
        item = token.strip()
        if not item or ":" not in item:
            continue
        dc_part, ip_part = item.split(":", 1)
        try:
            dc_num = int(dc_part.strip())
        except ValueError:
            continue
        if dc_num < 1 or dc_num > 5:
            continue
        ip_str = ip_part.strip()
        try:
            ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        bucket = parsed.setdefault(dc_num, [])
        if ip_str not in bucket:
            bucket.append(ip_str)
    return {k: tuple(v) for k, v in parsed.items()}


def identify_telegram_dc(addr: str) -> Optional[Tuple[int, bool]]:
    """Определяет (dc_id, is_media) для IP или домена kws*.web.telegram.org."""
    if not addr:
        return None
    clean = addr.strip().lower().strip(".")
    if clean.endswith(".web.telegram.org"):
        sub = clean.split(".", 1)[0]
        if sub.startswith("kws") and len(sub) >= 4:
            rest = sub[3:]
            if "-" in rest:
                dc_s, _ = rest.split("-", 1)
                is_media = True
            else:
                dc_s = rest
                is_media = False
            if dc_s.isdigit():
                dc_num = int(dc_s)
                if 1 <= dc_num <= 5:
                    return (dc_num, is_media)
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    for net, dc_num, is_media in _TELEGRAM_DC_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return (dc_num, is_media)
    return None


def _compute_ws_accept(sec_ws_key: str) -> str:
    return base64.b64encode(
        hashlib.sha1((sec_ws_key + WS_MAGIC_GUID).encode("ascii")).digest()
    ).decode("ascii")


def _mask_bytes(data: bytes, mask: bytes) -> bytes:
    """Быстрое XOR-маскирование полезной нагрузки RFC 6455 на чистом stdlib."""
    n = len(data)
    if n == 0:
        return b""
    m_full = (mask * ((n // 4) + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(m_full, "big")).to_bytes(n, "big")


def encode_ws_frame(payload: bytes, opcode: int = WS_OPCODE_BINARY, mask_key: Optional[bytes] = None) -> bytes:
    """Кодирует один клиентский (маскированный) RFC 6455 WebSocket-фрейм."""
    first = 0x80 | (opcode & 0x0F)
    length = len(payload)
    key = mask_key if (mask_key is not None and len(mask_key) == 4) else os.urandom(4)
    if length < 126:
        header = struct.pack("!BB", first, 0x80 | length)
    elif length < 65536:
        header = struct.pack("!BBH", first, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", first, 0x80 | 127, length)
    return header + key + _mask_bytes(payload, key)


def _recv_exact(sock_like: Any, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock_like.recv(size - len(buf))
        if not chunk:
            raise EOFError(f"Соединение закрыто до получения {size} Б")
        buf.extend(chunk)
    return bytes(buf)


class _BufferedSocket:
    """Обёртка над SSL-сокетом, сохраняющая байты, пришедшие сразу за HTTP 101."""

    def __init__(self, sock: socket.socket, initial: bytes = b""):
        self._sock = sock
        self._buf = bytearray(initial)

    @property
    def raw(self) -> socket.socket:
        return self._sock

    def has_buffered(self) -> bool:
        return bool(self._buf)

    def recv(self, size: int) -> bytes:
        if self._buf:
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out
        return self._sock.recv(size)

    def sendall(self, data: bytes) -> None:
        self._sock.sendall(data)

    def settimeout(self, timeout: Optional[float]) -> None:
        self._sock.settimeout(timeout)

    def close(self) -> None:
        self._sock.close()


def read_ws_frame(sock_like: Any) -> Tuple[int, bytes, bool]:
    """Читает один RFC 6455 WebSocket-фрейм; возвращает (opcode, payload, fin)."""
    head = _recv_exact(sock_like, 2)
    fin = bool(head[0] & 0x80)
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock_like, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock_like, 8))[0]
    if length > 16 * 1024 * 1024:
        raise ValueError(f"Слишком большой WS-фрейм: {length} Б")
    mask_key = _recv_exact(sock_like, 4) if masked else b""
    payload = _recv_exact(sock_like, length)
    if masked:
        payload = _mask_bytes(payload, mask_key)
    return opcode, payload, fin


def open_tg_ws_tunnel(
    host: str,
    connect_ip: str,
    port: int = 443,
    path: str = "/apiws",
    timeout: float = 4.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[_BufferedSocket, str]:
    """Открывает TLS+WebSocket соединение к kws*.web.telegram.org с полной проверкой."""
    ctx = ssl_context or ssl.create_default_context()
    raw = socket.create_connection((connect_ip, int(port)), timeout=timeout)
    try:
        raw.settimeout(timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ss = ctx.wrap_socket(raw, server_hostname=host)
        raw = None
        ss.settimeout(timeout)
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Protocol: binary\r\n"
            f"Origin: https://web.telegram.org\r\n"
            f"\r\n"
        ).encode("ascii")
        ss.sendall(req)

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            if len(buf) > 16384:
                raise ValueError("HTTP-ответ WS превысил 16 КБ")
            chunk = ss.recv(4096)
            if not chunk:
                raise EOFError("EOF во время WS handshake")
            buf.extend(chunk)
        head_bytes, _, leftover = bytes(buf).partition(b"\r\n\r\n")
        head_text = head_bytes.decode("latin1", errors="replace")
        lines = head_text.splitlines()
        status_line = lines[0] if lines else ""
        if " 101 " not in status_line and not status_line.startswith("HTTP/1.1 101"):
            raise RuntimeError(f"WS отклонён: {status_line or 'пустой ответ'}")
        expected_accept = _compute_ws_accept(ws_key).lower()
        accept_ok = False
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                if k.strip().lower() == "sec-websocket-accept" and v.strip().lower() == expected_accept:
                    accept_ok = True
                    break
        if not accept_ok:
            raise RuntimeError("Некорректный Sec-WebSocket-Accept в ответе WS")
        return _BufferedSocket(ss, leftover), status_line
    except Exception:
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass
        try:
            ss.close()  # type: ignore[possibly-undefined]
        except Exception:
            pass
        raise


def probe_tg_ws_endpoints(
    dcs: Sequence[int] = (2, 4),
    dc_ip_map: Optional[Dict[int, Tuple[str, ...]]] = None,
    timeout: float = 3.0,
) -> List[TGWSProbeResult]:
    """Проверяет доступность Telegram WebSocket-эндпоинтов для заданных DC."""
    overrides = dc_ip_map or {}
    router = DNSRouter(timeout=min(2.0, timeout), hedge_delay=0.25)
    results: List[TGWSProbeResult] = []
    try:
        for dc in dcs:
            host = f"kws{dc}.web.telegram.org"
            candidates: List[str] = []
            for ip in overrides.get(dc, ()):
                if ip not in candidates:
                    candidates.append(ip)
            try:
                for ip in router.resolve(host):
                    if ":" not in ip and ip not in candidates:
                        candidates.append(ip)
            except Exception:
                pass
            for ip in DEFAULT_DC_FALLBACK_IPS.get(dc, ()):
                if ip not in candidates:
                    candidates.append(ip)

            best: Optional[TGWSProbeResult] = None
            for ip in candidates:
                t0 = time.perf_counter()
                sock = None
                try:
                    sock, status = open_tg_ws_tunnel(host, ip, timeout=timeout)
                    ms = int((time.perf_counter() - t0) * 1000)
                    best = TGWSProbeResult(dc=dc, host=host, ip=ip, ok=True, latency_ms=ms, status=status)
                    break
                except Exception as exc:
                    ms = int((time.perf_counter() - t0) * 1000)
                    best = TGWSProbeResult(
                        dc=dc, host=host, ip=ip, ok=False, latency_ms=ms,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
            if best is not None:
                results.append(best)
    finally:
        router.close()
    return results


def _read_socks5_connect(client: socket.socket) -> Tuple[str, int]:
    greet = _recv_exact(client, 2)
    ver, nmethods = struct.unpack("!BB", greet)
    if ver != SOCKS5_VERSION:
        raise ValueError(f"Неверная версия SOCKS: {ver}")
    methods = _recv_exact(client, nmethods)
    if SOCKS5_AUTH_NONE not in methods:
        client.sendall(bytes([SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE]))
        raise ValueError("Клиент не предложил NO_AUTH")
    client.sendall(bytes([SOCKS5_VERSION, SOCKS5_AUTH_NONE]))

    head = _recv_exact(client, 4)
    ver, cmd, _rsv, atyp = struct.unpack("!BBBB", head)
    if ver != SOCKS5_VERSION or cmd != SOCKS5_CMD_CONNECT:
        client.sendall(bytes([SOCKS5_VERSION, 0x07, 0x00, SOCKS5_ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
        raise ValueError(f"Неподдерживаемая команда SOCKS5: cmd={cmd}")
    if atyp == SOCKS5_ATYP_IPV4:
        dst_host = socket.inet_ntop(socket.AF_INET, _recv_exact(client, 4))
    elif atyp == SOCKS5_ATYP_IPV6:
        dst_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
    elif atyp == SOCKS5_ATYP_DOMAIN:
        dlen = _recv_exact(client, 1)[0]
        dst_host = _recv_exact(client, dlen).decode("ascii", errors="replace")
    else:
        client.sendall(bytes([SOCKS5_VERSION, 0x08, 0x00, SOCKS5_ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
        raise ValueError(f"Неподдерживаемый ATYP SOCKS5: {atyp}")
    dst_port = struct.unpack("!H", _recv_exact(client, 2))[0]
    return dst_host, dst_port


def _send_socks5_reply(client: socket.socket, rep: int = 0x00) -> None:
    try:
        client.sendall(bytes([SOCKS5_VERSION, rep & 0xFF, 0x00, SOCKS5_ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
    except OSError:
        pass


class TGWSProxyServer:
    """Многопоточный локальный SOCKS5 -> WSS (Telegram WebSocket) прокси-сервер."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 1443,
        dc_ip_raw: str = "",
        fallback_tcp: bool = True,
        connect_timeout: float = 4.0,
        bad_ip_ttl: float = 60.0,
        dns_router: Optional[Any] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        ws_port: int = 443,
    ):
        self.host = host
        self.port = int(port)
        self.dc_ip_map = parse_dc_ip_map(dc_ip_raw)
        self.fallback_tcp = bool(fallback_tcp)
        self.connect_timeout = max(1.0, float(connect_timeout))
        self.bad_ip_ttl = max(5.0, float(bad_ip_ttl))
        self._external_dns = dns_router
        self._dns_router: Optional[Any] = dns_router
        self._ssl_context = ssl_context
        self._ws_port = int(ws_port)

        self._server_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._bad_candidates: Dict[Tuple[str, str], float] = {}
        self._bad_failures: Dict[Tuple[str, str], int] = {}
        self._good_candidates: Dict[Tuple[int, str], str] = {}
        self._probing_stale: Set[Tuple[str, str]] = set()

        self.active_connections = 0
        self.ws_connections = 0
        self.tcp_fallbacks = 0
        self.bytes_up = 0
        self.bytes_down = 0

    @property
    def is_running(self) -> bool:
        return self._server_sock is not None and not self._stop_event.is_set()

    @property
    def tg_link(self) -> str:
        return build_tg_socks_link(self.host, self.port)

    def start(self) -> bool:
        if self.is_running:
            return True
        self._stop_event.clear()
        if self._dns_router is None:
            self._dns_router = DNSRouter(timeout=2.0, hedge_delay=0.25)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((self.host, self.port))
            self.port = srv.getsockname()[1]
            srv.listen(128)
            srv.settimeout(0.5)
        except OSError as exc:
            srv.close()
            logger.warning("[TGWSProxy] Не удалось занять %s:%d: %s", self.host, self.port, exc)
            return False
        self._server_sock = srv
        self._accept_thread = threading.Thread(target=self._accept_loop, name="FloweryTGWSAccept", daemon=True)
        self._accept_thread.start()
        logger.info("[TGWSProxy] Запущен на %s:%d (%s)", self.host, self.port, self.tg_link)
        return True

    def stop(self) -> None:
        self._stop_event.set()
        srv = self._server_sock
        self._server_sock = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=1.5)
            self._accept_thread = None
        if self._external_dns is None and self._dns_router is not None:
            try:
                self._dns_router.close()
            except Exception:
                pass
            self._dns_router = None

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            srv = self._server_sock
            if srv is None:
                break
            try:
                client, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            t.start()

    def _candidate_ws_ips(self, host: str, dc: int) -> List[str]:
        now = time.monotonic()
        raw: List[str] = []
        for ip in self.dc_ip_map.get(dc, ()):
            if ip not in raw:
                raw.append(ip)
        if self._dns_router is not None:
            try:
                for ip in self._dns_router.resolve(host):
                    if ":" not in ip and ip not in raw:
                        raw.append(ip)
            except Exception:
                pass
        for ip in DEFAULT_DC_FALLBACK_IPS.get(dc, ()):
            if ip not in raw:
                raw.append(ip)

        with self._lock:
            good_ip = self._good_candidates.get((dc, host))
            if good_ip:
                if good_ip in raw:
                    raw.remove(good_ip)
                raw.insert(0, good_ip)

            fresh: List[str] = []
            stale: List[str] = []
            expired_probing: List[str] = []
            for ip in raw:
                key = (host, ip)
                exp = self._bad_candidates.get(key, 0.0)
                if exp > now:
                    stale.append(ip)
                elif exp > 0.0 and key in self._probing_stale:
                    # Backoff истёк, но другой поток уже активно перепроверяет этот (host, ip)
                    expired_probing.append(ip)
                else:
                    fresh.append(ip)

        if fresh:
            return fresh
        if self.fallback_tcp:
            return []
        if stale:
            return stale[:1]
        return expired_probing[:1]

    def _mark_good_candidate(self, dc: int, host: str, ip: str) -> None:
        key = (host, ip)
        with self._lock:
            self._bad_candidates.pop(key, None)
            self._bad_failures.pop(key, None)
            if self._good_candidates.get((dc, host)) != ip:
                self._good_candidates[(dc, host)] = ip

    def _mark_bad_candidate(self, host: str, ip: str) -> None:
        key = (host, ip)
        with self._lock:
            fails = self._bad_failures.get(key, 0) + 1
            self._bad_failures[key] = fails
            backoff = self.bad_ip_ttl * (2 ** min(fails - 1, 3))
            self._bad_candidates[key] = time.monotonic() + backoff

    def _open_ws_for_dc(self, dc: int, is_media: bool) -> Optional[_BufferedSocket]:
        hosts = [f"kws{dc}-1.web.telegram.org", f"kws{dc}.web.telegram.org"] if is_media else [f"kws{dc}.web.telegram.org"]
        for host in hosts:
            candidates = self._candidate_ws_ips(host, dc)
            for idx, ip in enumerate(candidates):
                if self._stop_event.is_set():
                    return None
                key = (host, ip)
                has_other_candidates = idx < len(candidates) - 1
                acquired_probe = False
                now = time.monotonic()
                with self._lock:
                    exp = self._bad_candidates.get(key, 0.0)
                    if 0.0 < exp <= now:
                        if key in self._probing_stale:
                            if has_other_candidates or self.fallback_tcp:
                                logger.debug(
                                    "[TGWSProxy] Пропуск %s (%s): перепроверка уже выполняется другим потоком",
                                    host, ip,
                                )
                                continue
                        else:
                            self._probing_stale.add(key)
                            acquired_probe = True
                try:
                    ws_sock, _ = open_tg_ws_tunnel(
                        host=host,
                        connect_ip=ip,
                        port=self._ws_port,
                        timeout=self.connect_timeout,
                        ssl_context=self._ssl_context,
                    )
                    self._mark_good_candidate(dc, host, ip)
                    logger.debug("[TGWSProxy] WS OK DC%d -> %s (%s)", dc, host, ip)
                    return ws_sock
                except Exception as exc:
                    self._mark_bad_candidate(host, ip)
                    logger.debug("[TGWSProxy] WS fail DC%d %s (%s): %s", dc, host, ip, exc)
                finally:
                    if acquired_probe:
                        with self._lock:
                            self._probing_stale.discard(key)
        return None

    def _handle_client(self, client: socket.socket) -> None:
        with self._lock:
            self.active_connections += 1
        upstream_ws: Optional[_BufferedSocket] = None
        upstream_tcp: Optional[socket.socket] = None
        try:
            client.settimeout(self.connect_timeout)
            try:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            dst_host, dst_port = _read_socks5_connect(client)
            dc_info = identify_telegram_dc(dst_host)

            if dc_info is not None:
                dc, is_media = dc_info
                upstream_ws = self._open_ws_for_dc(dc, is_media)

            if upstream_ws is not None:
                with self._lock:
                    self.ws_connections += 1
                _send_socks5_reply(client, 0x00)
                self._relay_ws(client, upstream_ws)
                return

            if not self.fallback_tcp:
                _send_socks5_reply(client, 0x05)
                return

            upstream_tcp = socket.create_connection((dst_host, dst_port), timeout=self.connect_timeout)
            with self._lock:
                self.tcp_fallbacks += 1
            _send_socks5_reply(client, 0x00)
            self._relay_tcp(client, upstream_tcp)
        except Exception as exc:
            logger.debug("[TGWSProxy] Ошибка клиента: %s", exc)
            _send_socks5_reply(client, 0x05)
        finally:
            for obj in (upstream_ws, upstream_tcp, client):
                if obj is not None:
                    try:
                        obj.close()
                    except OSError:
                        pass
            with self._lock:
                self.active_connections = max(0, self.active_connections - 1)

    def _relay_ws(self, client: socket.socket, ws: _BufferedSocket) -> None:
        stop = threading.Event()
        ws_send_lock = threading.Lock()
        client.settimeout(1.0)
        ws.settimeout(None)

        def client_to_ws() -> None:
            try:
                while not stop.is_set() and not self._stop_event.is_set():
                    try:
                        data = client.recv(65536)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    frame = encode_ws_frame(data, WS_OPCODE_BINARY)
                    with ws_send_lock:
                        ws.sendall(frame)
                    with self._lock:
                        self.bytes_up += len(data)
            except OSError:
                pass
            finally:
                stop.set()
                try:
                    with ws_send_lock:
                        ws.sendall(encode_ws_frame(b"", WS_OPCODE_CLOSE))
                except OSError:
                    pass

        def ws_to_client() -> None:
            try:
                ws.settimeout(1.0)
                while not stop.is_set() and not self._stop_event.is_set():
                    try:
                        opcode, payload, _fin = read_ws_frame(ws)
                    except socket.timeout:
                        continue
                    except (EOFError, OSError, ValueError):
                        break
                    if opcode in (WS_OPCODE_BINARY, WS_OPCODE_TEXT, WS_OPCODE_CONTINUATION):
                        if payload:
                            client.sendall(payload)
                            with self._lock:
                                self.bytes_down += len(payload)
                    elif opcode == WS_OPCODE_PING:
                        with ws_send_lock:
                            ws.sendall(encode_ws_frame(payload[:125], WS_OPCODE_PONG))
                    elif opcode == WS_OPCODE_CLOSE:
                        break
            except OSError:
                pass
            finally:
                stop.set()

        t_up = threading.Thread(target=client_to_ws, daemon=True)
        t_dn = threading.Thread(target=ws_to_client, daemon=True)
        t_up.start()
        t_dn.start()
        t_up.join()
        t_dn.join()

    def _relay_tcp(self, client: socket.socket, remote: socket.socket) -> None:
        client.setblocking(False)
        remote.setblocking(False)
        sockets = [client, remote]
        while not self._stop_event.is_set():
            readable, _, exceptional = select.select(sockets, [], sockets, 1.0)
            if exceptional:
                break
            for s in readable:
                other = remote if s is client else client
                try:
                    data = s.recv(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    return
                if not data:
                    return
                try:
                    other.setblocking(True)
                    other.sendall(data)
                    other.setblocking(False)
                except OSError:
                    return
                with self._lock:
                    if s is client:
                        self.bytes_up += len(data)
                    else:
                        self.bytes_down += len(data)


__all__ = [
    "DEFAULT_DC_FALLBACK_IPS",
    "TGWSProbeResult",
    "TGWSProxyServer",
    "build_tg_socks_link",
    "encode_ws_frame",
    "identify_telegram_dc",
    "open_tg_proxy_dialog",
    "open_tg_ws_tunnel",
    "parse_dc_ip_map",
    "probe_tg_ws_endpoints",
    "read_ws_frame",
]
