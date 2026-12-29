"""Обработчик HTTP/CONNECT-заголовков для Flowery v2.0.

Содержит чистые функции без побочных эффектов: разбор цели запроса, удаление
hop-by-hop заголовка Proxy-Connection, проверка идемпотентности, безопасная
обфускация заголовка Host и opt-in ответы NCSI.
"""

from typing import Optional, Tuple


def strip_proxy_connection_header(raw_req: bytes) -> bytes:
    """Удаляет hop-by-hop заголовок Proxy-Connection, сохраняя остальные заголовки и тело."""
    separator = b"\r\n\r\n" if b"\r\n\r\n" in raw_req else (b"\n\n" if b"\n\n" in raw_req else b"")
    if not separator:
        return raw_req
    head, sep, body = raw_req.partition(separator)
    eol = b"\r\n" if separator == b"\r\n\r\n" else b"\n"
    lines = head.split(eol)
    filtered = [lines[0]] + [
        line for line in lines[1:]
        if not line.lower().startswith(b"proxy-connection:")
    ]
    if len(filtered) == len(lines):
        return raw_req
    return eol.join(filtered) + sep + body


def is_replayable_http_request(raw_req: bytes) -> bool:
    """Повторять допустимо только идемпотентный GET/HEAD без тела."""
    method = raw_req.partition(b" ")[0].upper()
    if method not in (b"GET", b"HEAD"):
        return False
    separator = b"\r\n\r\n" if b"\r\n\r\n" in raw_req else (b"\n\n" if b"\n\n" in raw_req else b"")
    if not separator:
        return False
    head, _, body = raw_req.partition(separator)
    if body:
        return False
    for line in head.splitlines()[1:]:
        lower = line.lower()
        if lower.startswith(b"transfer-encoding:"):
            return False
        if lower.startswith(b"content-length:"):
            val = lower.split(b":", 1)[1].strip()
            if val and val != b"0":
                return False
    return True


def obfuscate_http_host(raw_req: bytes, enabled: bool = True) -> bytes:
    """Меняет регистр первого заголовка Host -> hoSt: без изменения тела запроса."""
    if not enabled:
        return raw_req
    try:
        separator = b"\r\n\r\n" if b"\r\n\r\n" in raw_req else b"\n\n"
        headers, boundary, body = raw_req.partition(separator)
        if b"\r\nHost: " in headers:
            headers = headers.replace(b"\r\nHost: ", b"\r\nhoSt: ", 1)
        elif b"\nHost: " in headers:
            headers = headers.replace(b"\nHost: ", b"\nhoSt: ", 1)
        return headers + boundary + body
    except Exception:
        return raw_req


def _split_host_port(host_port: str, default_port: int) -> Tuple[str, int]:
    """Разбирает host[:port] с поддержкой IPv6 в квадратных скобках."""
    if host_port.startswith("["):
        bracket_end = host_port.find("]")
        if bracket_end != -1:
            host = host_port[1:bracket_end]
            rest = host_port[bracket_end + 1:]
            if rest.startswith(":"):
                try:
                    return host, int(rest[1:])
                except ValueError:
                    return host, default_port
            return host, default_port
        return host_port, default_port
    if ":" in host_port:
        host, port_s = host_port.rsplit(":", 1)
        try:
            return host, int(port_s)
        except ValueError:
            return host, default_port
    return host_port, default_port


def parse_http_target(raw_req: bytes, target_url: str) -> Tuple[str, int, str]:
    """Извлекает (host, port, path) из абсолютного или относительного HTTP-запроса."""
    port = 80
    host = ""
    path = "/"

    if target_url.startswith("http://") or target_url.startswith("https://"):
        is_https = target_url.startswith("https://")
        default_port = 443 if is_https else 80
        url_no_scheme = target_url[8 if is_https else 7:]
        delim_idx = -1
        for d in ("/", "?", "#"):
            idx = url_no_scheme.find(d)
            if idx != -1 and (delim_idx == -1 or idx < delim_idx):
                delim_idx = idx
        if delim_idx != -1:
            host_port = url_no_scheme[:delim_idx]
            path = url_no_scheme[delim_idx:]
        else:
            host_port = url_no_scheme
            path = "/"
        host, port = _split_host_port(host_port, default_port)
    else:
        if target_url.startswith("/"):
            path = target_url
        for line in raw_req.split(b"\r\n"):
            if line.lower().startswith(b"host:"):
                h_val = line[5:].strip().decode("latin1", errors="ignore")
                host, port = _split_host_port(h_val, 80)
                break

    return host.strip().rstrip("."), port, path


def parse_connect_target(target: str) -> Tuple[str, int]:
    """Разбирает цель CONNECT (host:port или [ipv6]:port)."""
    host, port = _split_host_port((target or "").strip(), 443)
    return host.strip().rstrip("."), port


def is_ncsi_request(host: str, path: str) -> bool:
    """Точное сопоставление хостов проверки связности Windows NCSI."""
    h = (host or "").strip().lower().rstrip(".")
    p = (path or "").lower()
    if h == "www.msftconnecttest.com" and p.startswith("/connecttest.txt"):
        return True
    if h == "www.msftncsi.com" and p.startswith("/ncsi.txt"):
        return True
    return False


def build_ncsi_response(host: str, path: str) -> bytes:
    """Формирует корректный HTTP 200 ответ для Windows NCSI (только при ncsi_spoof=True)."""
    if "connecttest" in (host or "").lower() or "connecttest" in (path or "").lower():
        body = b"Microsoft Connect Test"
    else:
        body = b"Microsoft NCSI"
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
        b"Connection: close\r\n\r\n" + body
    )


def rewrite_request_target(raw_req: bytes, target_url: str, path: str) -> bytes:
    """Заменяет абсолютный URL на относительный путь в стартовой строке запроса."""
    if not (target_url.startswith("http://") or target_url.startswith("https://")):
        return raw_req
    target_b = target_url.encode("latin1", errors="ignore")
    path_b = path.encode("latin1", errors="ignore")
    return raw_req.replace(target_b, path_b, 1)


def find_host_split_offset(req: bytes) -> Optional[int]:
    """Находит середину значения заголовка Host для аккуратного TCP-сплита HTTP."""
    separator = b"\r\n\r\n" if b"\r\n\r\n" in req else (b"\n\n" if b"\n\n" in req else b"")
    head = req.partition(separator)[0] if separator else req
    low = head.lower()
    idx = low.find(b"\nhost:")
    if idx == -1 and low.startswith(b"host:"):
        start = 5
    elif idx != -1:
        start = idx + 6
    else:
        return None
    end = head.find(b"\r\n", start)
    if end == -1:
        end = head.find(b"\n", start)
    if end == -1:
        end = len(head)
    value_start = start
    while value_start < end and head[value_start:value_start + 1] in (b" ", b"\t"):
        value_start += 1
    if end - value_start < 2:
        return None
    return value_start + (end - value_start) // 2


def _host_matches_domains(host: str, domains: Tuple[str, ...]) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    return any(h == d or h.endswith("." + d) for d in domains)


def parse_http_status_code(raw: bytes) -> int:
    """Извлекает HTTP статус-код (100..599) из стартовой строки ответа; при ошибке возвращает 0."""
    if not raw or not raw.startswith(b"HTTP/"):
        return 0
    first_line = raw.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
    parts = first_line.split()
    if len(parts) < 2:
        return 0
    try:
        code = int(parts[1])
    except ValueError:
        return 0
    return code if 100 <= code <= 599 else 0


def is_acceptable_http_probe_status(host: str, status_code: int) -> bool:
    """Определяет, подтверждает ли HTTP-код реальный ответ целевого ресурса."""
    if status_code <= 0:
        return False
    if 200 <= status_code <= 399:
        return True
    if status_code in (401, 403, 405):
        return True
    h = (host or "").strip().lower().rstrip(".")
    if status_code == 404:
        return h not in ("www.youtube.com", "youtube.com")
    if status_code == 520:
        return _host_matches_domains(
            h,
            ("discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net"),
        )
    return False


__all__ = [
    "strip_proxy_connection_header",
    "is_replayable_http_request",
    "obfuscate_http_host",
    "parse_http_target",
    "parse_connect_target",
    "is_ncsi_request",
    "build_ncsi_response",
    "rewrite_request_target",
    "find_host_split_offset",
    "parse_http_status_code",
    "is_acceptable_http_probe_status",
]
