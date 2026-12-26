"""Транспортная диагностика Discord Voice уровня 1 (без аккаунта и без pip-зависимостей).

Проверяет все сетевые слои, доступные без входа в голосовой канал:
1. Discord Gateway WebSocket (wss://gateway.discord.gg/?v=10&encoding=json):
   HTTP 101 Switching Protocols + проверка Sec-WebSocket-Accept + приём JSON Opcode 10 Hello.
2. Голосовые TLS-шлюзы (discord.media на портах 443, 2053, 2083, 2087):
   полная проверка TLS-рукопожатия и сертификата.
3. Публичные STUN-серверы (RFC 5389, UDP Binding Request/Response):
   подтверждение двустороннего UDP с проверкой magic cookie, transaction_id и XOR-MAPPED-ADDRESS.
4. Артефакт Discord IP Discovery (74 Б, заголовок 0x0001 0x0046) и статус пакетного движка.

Честное ограничение: проверка не выполняет вход в голосовой канал, не тестирует
боевой SRTP/DAVE аудиопоток, демонстрацию экрана и микрофон.
"""

import base64
from dataclasses import asdict, dataclass
import hashlib
import json
import os
import secrets
import socket
import ssl
import struct
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from flowguard.config import get_app_base_dir
    from flowguard.dns_router import DNSRouter
    from flowguard.packet_engine import get_active_packet_engine, is_system_winws_running
except ImportError:
    from Floweryguard.config import get_app_base_dir
    from Floweryguard.dns_router import DNSRouter
    from Floweryguard.packet_engine import get_active_packet_engine, is_system_winws_running

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_SUCCESS = 0x0101
STUN_ATTR_MAPPED_ADDRESS = 0x0001
STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020

DEFAULT_STUN_SERVERS: Tuple[Tuple[str, int], ...] = (
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
)
DEFAULT_MEDIA_PORTS: Tuple[int, ...] = (443, 2053, 2083, 2087)


@dataclass(frozen=True)
class VoiceCheckResult:
    """Результат одной проверки транспортного уровня Discord Voice."""

    category: str
    target: str
    ok: bool
    latency_ms: int
    detail: str = ""
    error: str = ""


def _compute_ws_accept(sec_ws_key: str) -> str:
    digest = hashlib.sha1((sec_ws_key + WS_MAGIC_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError(f"Соединение закрыто до получения {size} байт (получено {len(buf)})")
        buf.extend(chunk)
    return bytes(buf)


def _read_http_headers(sock: socket.socket, max_bytes: int = 16384) -> Tuple[bytes, bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        if len(buf) >= max_bytes:
            raise ValueError("HTTP-заголовки превысили допустимый размер")
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("EOF при чтении HTTP-заголовков")
        buf.extend(chunk)
    head, _, rest = bytes(buf).partition(b"\r\n\r\n")
    return head, rest


class _BufferedSocket:
    """Тонкая обёртка над сокетом для возврата уже прочитанных лишних байт."""

    def __init__(self, sock: socket.socket, initial: bytes = b""):
        self._sock = sock
        self._buf = bytearray(initial)

    def recv(self, size: int) -> bytes:
        if self._buf:
            chunk = bytes(self._buf[:size])
            del self._buf[:size]
            return chunk
        return self._sock.recv(size)


def _read_ws_frame(sock_like: Any) -> Tuple[int, bytes]:
    """Читает один несжатый WebSocket-фрейм от сервера (RFC 6455)."""
    header = _recv_exact(sock_like, 2)
    opcode = header[0] & 0x0F
    masked = bool(header[1] & 0x80)
    length = header[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock_like, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock_like, 8))[0]
    if length > 1048576:
        raise ValueError(f"Слишком большой WS-фрейм: {length} байт")
    mask_key = _recv_exact(sock_like, 4) if masked else b""
    payload = _recv_exact(sock_like, length)
    if masked:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def _open_tcp_or_tunnel(
    host: str,
    port: int,
    proxy_host: str,
    proxy_port: int,
    use_proxy: bool,
    timeout: float,
) -> socket.socket:
    if use_proxy:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
        sock.settimeout(timeout)
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii")
        sock.sendall(req)
        head, _ = _read_http_headers(sock)
        first_line = head.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
        if " 200 " not in first_line and not first_line.endswith(" 200"):
            sock.close()
            raise OSError(f"Прокси отклонил CONNECT: {first_line}")
        return sock
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def probe_discord_gateway_ws(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8118,
    host: str = "gateway.discord.gg",
    port: int = 443,
    path: str = "/?v=10&encoding=json",
    use_proxy: bool = True,
    timeout: float = 6.0,
) -> VoiceCheckResult:
    """Проверяет реальный WebSocket-вход на Discord Gateway до получения Opcode 10 Hello."""
    target = f"wss://{host}:{port}{path}" if port != 443 else f"wss://{host}{path}"
    t0 = time.perf_counter()
    raw_sock: Optional[socket.socket] = None
    tls_sock: Optional[ssl.SSLSocket] = None
    try:
        raw_sock = _open_tcp_or_tunnel(host, port, proxy_host, proxy_port, use_proxy, timeout)
        ctx = ssl.create_default_context()
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        tls_sock.settimeout(timeout)
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        expected_accept = _compute_ws_accept(ws_key)
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "User-Agent: Flowery-VoiceProbe/1.0\r\n"
            "\r\n"
        ).encode("ascii")
        tls_sock.sendall(handshake)
        head, leftover = _read_http_headers(tls_sock)
        lines = head.decode("latin1", errors="ignore").split("\r\n")
        status_line = lines[0] if lines else ""
        if " 101 " not in status_line:
            raise OSError(f"Ожидался HTTP 101, получено: {status_line}")
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("sec-websocket-accept") != expected_accept:
            raise OSError("Некорректный заголовок Sec-WebSocket-Accept")

        bsock = _BufferedSocket(tls_sock, leftover)
        opcode, payload = _read_ws_frame(bsock)
        if opcode != 1:
            raise OSError(f"Ожидался текстовый WS-фрейм (op=1), получено opcode={opcode}")
        data = json.loads(payload.decode("utf-8"))
        if data.get("op") != 10:
            raise OSError(f"Ожидался Gateway Hello (op=10), получено op={data.get('op')}")
        hb = data.get("d", {}).get("heartbeat_interval")
        if not isinstance(hb, (int, float)) or hb <= 0:
            raise OSError("Gateway Hello не содержит heartbeat_interval")
        ms = int((time.perf_counter() - t0) * 1000)
        return VoiceCheckResult(
            category="gateway_ws",
            target=f"{host}:{port}",
            ok=True,
            latency_ms=ms,
            detail=f"HTTP 101 + Hello (op=10, heartbeat={int(hb)} мс)",
        )
    except Exception as exc:
        ms = int((time.perf_counter() - t0) * 1000)
        return VoiceCheckResult(
            category="gateway_ws",
            target=f"{host}:{port}",
            ok=False,
            latency_ms=ms,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def probe_discord_media_tls(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8118,
    host: str = "discord.media",
    ports: Sequence[int] = DEFAULT_MEDIA_PORTS,
    use_proxy: bool = True,
    timeout: float = 4.0,
) -> List[VoiceCheckResult]:
    """Проверяет TLS-рукопожатие и сертификат на голосовых TLS-портах."""
    results: List[VoiceCheckResult] = []
    ctx = ssl.create_default_context()
    for port in ports:
        t0 = time.perf_counter()
        raw_sock: Optional[socket.socket] = None
        tls_sock: Optional[ssl.SSLSocket] = None
        try:
            raw_sock = _open_tcp_or_tunnel(host, int(port), proxy_host, proxy_port, use_proxy, timeout)
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            tls_ver = tls_sock.version() or "TLS"
            ms = int((time.perf_counter() - t0) * 1000)
            results.append(VoiceCheckResult(
                category="media_tls",
                target=f"{host}:{port}",
                ok=True,
                latency_ms=ms,
                detail=f"{tls_ver} сертификат проверен",
            ))
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            results.append(VoiceCheckResult(
                category="media_tls",
                target=f"{host}:{port}",
                ok=False,
                latency_ms=ms,
                error=f"{type(exc).__name__}: {exc}",
            ))
        finally:
            for s in (tls_sock, raw_sock):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
    return results


def build_stun_binding_request(tx_id: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Формирует RFC 5389 STUN Binding Request."""
    tid = tx_id if tx_id is not None else secrets.token_bytes(12)
    if len(tid) != 12:
        raise ValueError("STUN transaction_id должен быть длиной ровно 12 байт")
    return struct.pack("!HHI12s", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE, tid), tid


def parse_stun_binding_response(data: bytes, expected_tx_id: bytes) -> Optional[str]:
    """Проверяет RFC 5389 STUN Binding Success и возвращает внешний IP:port."""
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie, tx_id = struct.unpack("!HHI12s", data[:20])
    if msg_type != STUN_BINDING_SUCCESS or cookie != STUN_MAGIC_COOKIE or tx_id != expected_tx_id:
        return None
    end = min(len(data), 20 + msg_len)
    offset = 20
    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset:offset + 4])
        val_start = offset + 4
        val_end = val_start + attr_len
        if val_end > end:
            break
        val = data[val_start:val_end]
        if attr_type in (STUN_ATTR_XOR_MAPPED_ADDRESS, STUN_ATTR_MAPPED_ADDRESS) and attr_len >= 8:
            family = val[1]
            port = struct.unpack("!H", val[2:4])[0]
            if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS:
                port ^= (STUN_MAGIC_COOKIE >> 16)
            if family == 0x01:
                raw_ip = val[4:8]
                if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS:
                    cookie_bytes = struct.pack("!I", STUN_MAGIC_COOKIE)
                    raw_ip = bytes(raw_ip[i] ^ cookie_bytes[i] for i in range(4))
                return f"{socket.inet_ntop(socket.AF_INET, raw_ip)}:{port}"
            if family == 0x02 and attr_len >= 20:
                raw_ip = val[4:20]
                if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS:
                    xor_key = struct.pack("!I12s", STUN_MAGIC_COOKIE, expected_tx_id)
                    raw_ip = bytes(raw_ip[i] ^ xor_key[i] for i in range(16))
                return f"[{socket.inet_ntop(socket.AF_INET6, raw_ip)}]:{port}"
        padded = (attr_len + 3) & ~3
        offset = val_start + padded
    return "ok"


def _resolve_host_ipv4(host: str, router: Optional[DNSRouter]) -> Optional[str]:
    if router is not None:
        try:
            ips = router.resolve(host, qtype=1, allow_ipv6=False)
            if ips:
                return ips[0]
        except Exception:
            pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
        if infos:
            return infos[0][4][0]
    except OSError:
        return None
    return None


def probe_stun_servers(
    servers: Sequence[Tuple[str, int]] = DEFAULT_STUN_SERVERS,
    timeout: float = 2.0,
    dns_router: Optional[DNSRouter] = None,
) -> List[VoiceCheckResult]:
    """Проверяет двусторонний UDP через публичные STUN-серверы (RFC 5389)."""
    results: List[VoiceCheckResult] = []
    owns_router = dns_router is None
    router = dns_router if dns_router is not None else DNSRouter(timeout=2.0, hedge_delay=0.25)
    try:
        for host, port in servers:
            t0 = time.perf_counter()
            ip = _resolve_host_ipv4(host, router)
            if not ip:
                results.append(VoiceCheckResult(
                    category="stun_udp",
                    target=f"{host}:{port}",
                    ok=False,
                    latency_ms=int((time.perf_counter() - t0) * 1000),
                    error="DNS не вернул IPv4-адрес",
                ))
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            try:
                packet, tx_id = build_stun_binding_request()
                sock.sendto(packet, (ip, int(port)))
                resp, _ = sock.recvfrom(2048)
                mapped = parse_stun_binding_response(resp, tx_id)
                ms = int((time.perf_counter() - t0) * 1000)
                if mapped is None:
                    results.append(VoiceCheckResult(
                        category="stun_udp",
                        target=f"{host}:{port}",
                        ok=False,
                        latency_ms=ms,
                        error="Невалидный STUN-ответ",
                    ))
                else:
                    results.append(VoiceCheckResult(
                        category="stun_udp",
                        target=f"{host}:{port}",
                        ok=True,
                        latency_ms=ms,
                        detail=f"Binding OK (mapped={mapped})",
                    ))
            except Exception as exc:
                ms = int((time.perf_counter() - t0) * 1000)
                results.append(VoiceCheckResult(
                    category="stun_udp",
                    target=f"{host}:{port}",
                    ok=False,
                    latency_ms=ms,
                    error=f"{type(exc).__name__}: {exc}",
                ))
            finally:
                sock.close()
    finally:
        if owns_router:
            router.close()
    return results


def probe_stun_ecmp_stability(
    servers: Sequence[Tuple[str, int]] = DEFAULT_STUN_SERVERS,
    samples: int = 4,
    timeout: float = 2.0,
    dns_router: Optional[Any] = None,
) -> VoiceCheckResult:
    """Проверяет разброс NAT-портов и RTT по свежим UDP-сокетам (детекция CGNAT/ECMP)."""
    t0 = time.perf_counter()
    count = max(2, int(samples))
    owns_router = dns_router is None
    router = dns_router or DNSRouter(timeout=min(2.0, timeout), hedge_delay=0.25)
    try:
        chosen_target: Optional[Tuple[str, int, str]] = None
        for host, port in servers:
            ips = router.resolve(host)
            ip = next((cand for cand in ips if ":" not in cand), "")
            if ip:
                chosen_target = (host, port, ip)
                break
        if chosen_target is None:
            return VoiceCheckResult(
                category="udp_ecmp",
                target="stun_pool",
                ok=False,
                latency_ms=int((time.perf_counter() - t0) * 1000),
                error="Не удалось разрешить ни один STUN-узел",
            )
        host, port, ip = chosen_target
        rtts: List[int] = []
        nat_ports: List[int] = []
        for _ in range(count):
            pkt, tx_id = build_stun_binding_request()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            try:
                st = time.perf_counter()
                sock.sendto(pkt, (ip, port))
                data, _ = sock.recvfrom(2048)
                mapped = parse_stun_binding_response(data, tx_id)
                if mapped:
                    rtts.append(int((time.perf_counter() - st) * 1000))
                    if ":" in mapped:
                        try:
                            nat_ports.append(int(mapped.rsplit(":", 1)[1]))
                        except ValueError:
                            pass
            except OSError:
                pass
            finally:
                sock.close()
        total_ms = int((time.perf_counter() - t0) * 1000)
        if not rtts:
            return VoiceCheckResult(
                category="udp_ecmp",
                target=f"{host}:{port}",
                ok=False,
                latency_ms=total_ms,
                error=f"0/{count} ответов со свежих UDP-сокетов",
            )
        spread = max(rtts) - min(rtts)
        port_buckets = sorted({p // 1000 for p in nat_ports})
        multi_pool = len(port_buckets) > 1
        unstable = len(rtts) < count or spread >= 20 or multi_pool
        note = ""
        if unstable:
            parts: List[str] = []
            if len(rtts) < count:
                parts.append(f"потери {count - len(rtts)}/{count}")
            if multi_pool:
                parts.append("пулы NAT-портов " + "/".join(f"{b}xxx" for b in port_buckets))
            if spread >= 20:
                parts.append(f"разброс RTT {spread} мс")
            note = (
                " [CGNAT/ECMP: " + ", ".join(parts)
                + "; фейки winws2 не меняют выбор 5-tuple на узле провайдера]"
            )
        return VoiceCheckResult(
            category="udp_ecmp",
            target=f"{host}:{port}",
            ok=len(rtts) == count,
            latency_ms=int(sum(rtts) / len(rtts)),
            detail=f"{len(rtts)}/{count} OK, RTT {min(rtts)}-{max(rtts)} мс{note}",
            error="" if len(rtts) == count else f"Таймауты на части свежих сокетов ({len(rtts)}/{count})",
        )
    finally:
        if owns_router:
            router.close()


def check_discord_discovery_blob(bin_dir: Optional[str] = None) -> VoiceCheckResult:
    """Проверяет целостность 74-байтного пакета Discord IP Discovery и активность winws/winws2."""
    t0 = time.perf_counter()
    resolved_dir = bin_dir or os.path.join(get_app_base_dir(), "zapret_bin")
    candidates = (
        os.path.join(resolved_dir, "ACTIVE_DISCORD_UDP.bin"),
        os.path.join(resolved_dir, "discord-ip-discovery-with-port.bin"),
    )
    chosen = next((p for p in candidates if os.path.isfile(p)), None)
    if chosen is None:
        return VoiceCheckResult(
            category="udp_artifact",
            target="ACTIVE_DISCORD_UDP.bin",
            ok=False,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            error=f"Файл IP Discovery не найден в {resolved_dir}",
        )
    try:
        with open(chosen, "rb") as f:
            raw = f.read()
    except OSError as exc:
        return VoiceCheckResult(
            category="udp_artifact",
            target=os.path.basename(chosen),
            ok=False,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            error=f"Ошибка чтения: {exc}",
        )
    if len(raw) != 74 or raw[:4] != b"\x00\x01\x00\x46":
        return VoiceCheckResult(
            category="udp_artifact",
            target=os.path.basename(chosen),
            ok=False,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            error=f"Ожидались 74 байта с заголовком 0x00010046, получено {len(raw)} Б ({raw[:4].hex()})",
        )
    engine = get_active_packet_engine()
    engine_active = bool(engine and engine.is_running()) or is_system_winws_running()
    status_note = "winws/winws2 активен" if engine_active else "winws/winws2 не запущен"
    return VoiceCheckResult(
        category="udp_artifact",
        target=os.path.basename(chosen),
        ok=True,
        latency_ms=int((time.perf_counter() - t0) * 1000),
        detail=f"74 Б, заголовок 0x00010046 OK ({status_note})",
    )


def run_voice_diagnostics(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8118,
    bin_dir: Optional[str] = None,
    use_proxy: bool = True,
    timeout: float = 6.0,
) -> Dict[str, Any]:
    """Запускает полный набор проверок Discord Voice уровня 1."""
    checks: List[VoiceCheckResult] = []
    checks.append(probe_discord_gateway_ws(
        proxy_host=proxy_host, proxy_port=proxy_port, use_proxy=use_proxy, timeout=timeout,
    ))
    checks.extend(probe_discord_media_tls(
        proxy_host=proxy_host, proxy_port=proxy_port, use_proxy=use_proxy, timeout=min(4.0, timeout),
    ))
    checks.extend(probe_stun_servers(timeout=min(2.5, timeout)))
    working_stun: List[Tuple[str, int]] = []
    for item in checks:
        if item.category == "stun_udp" and item.ok and ":" in item.target:
            h, p_str = item.target.rsplit(":", 1)
            try:
                working_stun.append((h, int(p_str)))
            except ValueError:
                pass
    checks.append(probe_stun_ecmp_stability(
        servers=tuple(working_stun) if working_stun else DEFAULT_STUN_SERVERS,
        timeout=min(2.0, timeout),
    ))
    checks.append(check_discord_discovery_blob(bin_dir=bin_dir))

    gw_ok = any(c.category == "gateway_ws" and c.ok for c in checks)
    stun_ok = any(c.category == "stun_udp" and c.ok for c in checks)
    media_ok = any(c.category == "media_tls" and c.ok for c in checks)
    artifact_ok = any(c.category == "udp_artifact" and c.ok for c in checks)
    ok_count = sum(1 for c in checks if c.ok)
    return {
        "checks": [asdict(c) for c in checks],
        "ok_count": ok_count,
        "total_count": len(checks),
        "transport_ready": bool(gw_ok and stun_ok and media_ok and artifact_ok),
        "note": (
            "Уровень 1 (транспорт без аккаунта): проверены Gateway WS Hello, "
            "TLS-порты discord.media, двусторонний STUN UDP и пакет IP Discovery. "
            "Вход в боевую комнату, SRTP/DAVE аудио, экран и микрофон не проверялись."
        ),
    }


def format_voice_report(report: Dict[str, Any]) -> str:
    """Форматирует отчёт диагностики Discord Voice для консоли."""
    lines = ["[*] Диагностика Discord Voice (уровень 1: транспорт)..."]
    for item in report.get("checks", []):
        mark = "\033[92m+\033[0m" if item.get("ok") else "\033[91m-\033[0m"
        info = item.get("detail") if item.get("ok") else item.get("error")
        lines.append(
            f"  [{mark}] {item.get('category', ''):<12} {item.get('target', ''):<28} "
            f"({item.get('latency_ms', 0):4d} мс) — {info}"
        )
    ready = report.get("transport_ready", False)
    status = "\033[92mТРАНСПОРТ ГОТОВ\033[0m" if ready else "\033[93mЕСТЬ СБОИ\033[0m"
    lines.append(f"[=] Итог: {report.get('ok_count', 0)}/{report.get('total_count', 0)} — {status}")
    note = report.get("note", "")
    if note:
        lines.append(f"    \033[90m{note}\033[0m")
    return "\n".join(lines)


__all__ = [
    "VoiceCheckResult",
    "DEFAULT_STUN_SERVERS",
    "DEFAULT_MEDIA_PORTS",
    "build_stun_binding_request",
    "parse_stun_binding_response",
    "probe_discord_gateway_ws",
    "probe_discord_media_tls",
    "probe_stun_servers",
    "probe_stun_ecmp_stability",
    "check_discord_discovery_blob",
    "run_voice_diagnostics",
    "format_voice_report",
]
