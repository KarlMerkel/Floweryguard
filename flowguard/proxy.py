"""Ядро Flowery (Glue) — Локальный HTTP/HTTPS CONNECT Прокси
с полной поддержкой Discord (включая войсы, WebSockets и CDN)
и техниками обхода DPI (Proxy-Level):
1. TCP Split (фрагментация ClientHello на мелкие TCP-сегменты)
2. TLS Record Layer Fragmentation (сплит одного ClientHello на несколько валидных TLS Record)
3. OOB Data (TCP Urgent Pointer на позиции SNI)
4. HTTP Host Header Obfuscation (модификация регистра Host для обычного HTTP)
"""

import socket
import select
import threading
import ipaddress
try:
    threading.stack_size(262144)  # 256 KB stack size to prevent RAM/virtual memory exhaustion on Windows
except Exception:
    pass
import time
import sys
import os
import struct
import queue
import weakref
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from .route_health import RouteHealth
from .route_evidence import RouteEvidence, RouteKey, Observation, classify_transfer
from .route_recovery import RecoveryRoutes, CDN_RECOVERY_CANDIDATES, recovery_tls_port_allowed
from .route_state import RouteState, SynCooldownTracker
from .dns_router import is_bogon_or_sinkhole_ip, filter_public_ips
from .tls_transport import relay_tls
from .tls_parser import collect_client_hello, is_replayable_client_hello
from typing import Optional, Tuple, List, Dict, Any, Set
try:
    from flowguard.config import Config, load_whitelist_domains, is_host_in_whitelist
    from flowguard.tls_parser import is_tls_client_hello, parse_sni, create_tls_record_fragments
    from flowguard.sni_spoofer import SNISpoofer
    from flowguard.strategy import get_strategy_engine, execute_strategy, StrategyExecutor, MAJOR_BLOCKED_PATTERNS
    from flowguard.logger import get_logger, trace_connection
    from flowguard.calibration import WarmUpHarvester
except ImportError:
    from Floweryguard.config import Config, load_whitelist_domains, is_host_in_whitelist
    from Floweryguard.tls_parser import is_tls_client_hello, parse_sni, create_tls_record_fragments
    from Floweryguard.sni_spoofer import SNISpoofer
    from Floweryguard.strategy import get_strategy_engine, execute_strategy, StrategyExecutor, MAJOR_BLOCKED_PATTERNS
    from Floweryguard.logger import get_logger, trace_connection
    try:
        from Floweryguard.calibration import WarmUpHarvester
    except ImportError:
        WarmUpHarvester = None

logger = get_logger("Proxy")


def is_discord_ip(ip_str: str) -> bool:
    """Проверяет, входит ли IP в автономную систему Discord или Cloudflare Discord диапазоны."""
    try:
        parts = [int(p) for p in ip_str.split(".")]
        if len(parts) != 4:
            return False
        # 66.22.192.0/18 (Discord Inc ASN)
        if parts[0] == 66 and parts[1] == 22 and 192 <= parts[2] <= 255:
            return True
        # 162.159.128.0/17 (Cloudflare Discord Edge)
        if parts[0] == 162 and parts[1] == 159 and 128 <= parts[2] <= 255:
            return True
    except Exception:
        pass
    return False


CLOUDFLARE_ANYCAST_PREFIXES: Tuple[str, ...] = (
    "162.159.",
    "104.16.", "104.17.", "104.18.", "104.19.", "104.20.",
    "104.21.", "104.22.", "104.23.", "104.24.", "104.25.",
    "104.26.", "104.27.",
    "172.64.", "172.65.", "172.66.", "172.67."
)


def is_cloudflare_anycast_ip(ip: Optional[str]) -> bool:
    """Проверяет, принадлежит ли IP к Anycast-диапазонам Cloudflare."""
    if not ip or not isinstance(ip, str):
        return False
    ip_clean = ip.strip()
    return any(ip_clean.startswith(prefix) for prefix in CLOUDFLARE_ANYCAST_PREFIXES)


try:
    from flowguard.voice_helper import is_winws_tcp_filtering_active
except ImportError:
    try:
        from Floweryguard.voice_helper import is_winws_tcp_filtering_active
    except ImportError:
        def is_winws_tcp_filtering_active() -> bool:
            return False


def _normalized_host(host: Optional[str]) -> str:
    """Убирает порт и завершающую точку, сохраняя IPv6-литералы."""
    h = str(host or '').lower().strip()
    if h.startswith('[') and ']' in h:
        return h[1:h.index(']')]
    if h.count(':') == 1:
        h = h.split(':', 1)[0]
    return h.rstrip('.')


def _matches_domain(host: Optional[str], domains) -> bool:
    h = _normalized_host(host)
    return any(h == domain or h.endswith('.' + domain) for domain in domains)


def is_discord_host(host: Optional[str]) -> bool:
    """Проверяет, относится ли хост к инфраструктуре Discord (включая войсы *.discord.media и шлюзы)."""
    return _matches_domain(host, (
        'discord.com', 'discord.media', 'discord.gg', 'discordapp.com', 'discordapp.net',
        'discord.net', 'discord.co', 'discordcdn.com', 'discord.dev', 'dis.gd',
        'discordactivities.com', 'discordstatus.com', 'dc-telemetry.net',
        'tenor.com', 'giphy.com', 'tenor.googleapis.com'
    )) or is_discord_ip(_normalized_host(host))


def is_discord_network_host(host: Optional[str]) -> bool:
    """Проверяет, относится ли хост к веб/CDN/медиа инфраструктуре Discord на Cloudflare Anycast."""
    return _matches_domain(host, (
        'discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.net',
        'discordcdn.com'
    ))


def is_discord_media_host(host: Optional[str]) -> bool:
    """Проверяет, относится ли хост к CDN или медиа Discord (аватарки, картинки, вложения, GIF Tenor/Giphy)."""
    return _matches_domain(host, (
        'discordapp.com', 'discordapp.net', 'discord.net', 'discordcdn.com',
        'tenor.com', 'giphy.com', 'tenor.googleapis.com'
    ))


def is_google_or_youtube_host(host: Optional[str]) -> bool:
    """Проверяет, относится ли хост к YouTube/Google Video, обрабатываемым zapret на уровне WinDivert."""
    return _matches_domain(host, (
        "youtube.com", "googlevideo.com", "ytimg.com", "youtu.be",
        "ggpht.com", "googleusercontent.com", "youtube-nocookie.com", "yt.be", "gvt1.com",
        "youtubei.googleapis.com", "youtubei.google.com"
    ))


def is_googlevideo_host(host: Optional[str]) -> bool:
    """Проверяет, относится ли хост к медиа-серверам Google Video (GGC)."""
    return _matches_domain(host, ('googlevideo.com',))


def is_gaming_host(host: Optional[str]) -> bool:
    """Проверяет, относится ли хост к игровым сервисам (Steam, сетевые игры, PlayStation, PlayFab, GameGuard)."""
    gaming_patterns = [
        "steampowered.com", "steamcommunity.com", "steamserver.net", "steamcontent.com",
        "steamstatic.com", "steam-chat.com", "valve.net", "valvesoftware.com",
        "playstation.com", "playstation.net", "sonyentertainmentnetwork.com",
        "playfabapi.com", "playfab.com", "playfab.net", "trafficmanager.net",
        "arrowheadgs.com", "helldivers2.dev", "nprotect.net", "nprotect.com",
        "inca.co.kr", "gameguard.des", "gameguard.co.kr", "battleye.com", "easyanticheat.net"
    ]
    return _matches_domain(host, gaming_patterns)


def is_telegram_host(host: Optional[str]) -> bool:
    """Проверяет, относится ли хост к инфраструктуре Telegram (MTProto DC, Web, API)."""
    h = _normalized_host(host)
    return _matches_domain(h, (
        'telegram.org', 'telegram.me', 'telegram.dog', 't.me', 'telegra.ph', 'tdesktop.com'
    )) or (is_plain_ip(h) and (h.startswith('149.154.') or h.startswith('91.108.')))



class ThreadSafeBoundedCache:
    """Потокобезопасный кэш с ограничением максимального размера (FIFO вытеснение) и поддержкой TTL."""

    def __init__(self, maxsize: int = 1024, default_ttl: Optional[float] = None):
        self._maxsize = maxsize
        self._default_ttl = default_ttl
        self._lock = threading.Lock()
        self._cache: Dict[str, Any] = {}
        self._timestamps: Dict[str, float] = {}
        self._ttls: Dict[str, float] = {}

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            if key in self._cache:
                item_ttl = self._ttls.get(key, self._default_ttl)
                if item_ttl is not None:
                    ts = self._timestamps.get(key, 0)
                    if time.time() - ts > item_ttl:
                        self._cache.pop(key, None)
                        self._timestamps.pop(key, None)
                        self._ttls.pop(key, None)
                        return default
                return self._cache[key]
            return default

    def set(self, key: str, value: Any, ttl: Optional[float] = None) -> None:
        with self._lock:
            if len(self._cache) >= self._maxsize and key not in self._cache:
                try:
                    first_key = next(iter(self._cache))
                    del self._cache[first_key]
                    self._timestamps.pop(first_key, None)
                    self._ttls.pop(first_key, None)
                except (StopIteration, KeyError):
                    pass
            self._cache[key] = value
            self._timestamps[key] = time.time()
            if ttl is not None:
                self._ttls[key] = ttl
            elif key in self._ttls:
                del self._ttls[key]

    def pop(self, key: str, default: Any = None) -> Any:
        with self._lock:
            self._timestamps.pop(key, None)
            self._ttls.pop(key, None)
            return self._cache.pop(key, default)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
            self._timestamps.clear()
            self._ttls.clear()

    def __contains__(self, key: str) -> bool:
        return self.get(key) is not None

    def __getitem__(self, key: str) -> Any:
        val = self.get(key)
        if val is None:
            raise KeyError(key)
        return val

    def __setitem__(self, key: str, value: Any) -> None:
        self.set(key, value)

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)


_FALLBACK_DNS_SERVERS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "9.9.9.9", "77.88.8.8"]
_DNS_CACHE = ThreadSafeBoundedCache(maxsize=1024, default_ttl=300)
_RESOLVED_IPS_CACHE = ThreadSafeBoundedCache(maxsize=1024, default_ttl=300)
_SUSPECT_DOH_REFRESH_CACHE = ThreadSafeBoundedCache(maxsize=512, default_ttl=30.0)
_WORKING_IP_CACHE = ThreadSafeBoundedCache(maxsize=1024, default_ttl=300.0)
_DEAD_IP_CACHE = ThreadSafeBoundedCache(maxsize=2048)

_SYS_DNS_MAX_WORKERS = 16
_SYS_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=_SYS_DNS_MAX_WORKERS, thread_name_prefix="SysDNS")
_SYS_DNS_SEM = threading.BoundedSemaphore(_SYS_DNS_MAX_WORKERS)


def _resolve_system_dns(host: str, port: int, timeout: float):
    """Ограниченный по времени и числу активных запросов системный DNS."""
    if timeout <= 0 or not _SYS_DNS_SEM.acquire(blocking=False):
        return []
    resolver = socket.getaddrinfo

    def _run():
        try:
            return resolver(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        finally:
            _SYS_DNS_SEM.release()

    try:
        future = _SYS_DNS_EXECUTOR.submit(_run)
    except Exception:
        _SYS_DNS_SEM.release()
        return []
    try:
        return future.result(timeout=timeout) or []
    except (FuturesTimeoutError, Exception):
        return []
_IP_DEAD_STRIKES: Dict[str, int] = {}
_IP_FAILURES: Dict[str, Set[str]] = {}
_IP_DEAD_STRIKES_LOCK = threading.Lock()
_IP_FAILURES_LOCK = threading.Lock()


# is_bogon_or_sinkhole_ip импортируется из flowguard.dns_router (единый источник правды).


def is_ip_dead(ip: str) -> bool:
    """Проверяет, помечен ли IP как нерабочий / сбрасывающий соединения (с TTL 10 минут)."""
    if is_bogon_or_sinkhole_ip(ip):
        return True
    dead_until = _DEAD_IP_CACHE.get(ip)
    if dead_until is not None:
        if time.time() < dead_until:
            return True
        else:
            _DEAD_IP_CACHE.pop(ip, None)
    return False


def mark_ip_dead(ip: Optional[str], duration: float = 600.0) -> None:
    """Помечает IP как нерабочий на заданное время (по умолчанию 10 минут)."""
    if ip and is_plain_ip(ip):
        _DEAD_IP_CACHE.set(ip, time.time() + duration)


def mark_ip_working(ip: Optional[str], host: Optional[str] = None) -> None:
    """Помечает IP как проверенный и рабочий, снимая флаг нерабочего."""
    if ip:
        _DEAD_IP_CACHE.pop(ip, None)
        with _IP_DEAD_STRIKES_LOCK:
            _IP_DEAD_STRIKES.pop(ip, None)
        with _IP_FAILURES_LOCK:
            _IP_FAILURES.pop(ip, None)
        if host:
            if is_discord_host(host) and (is_cloudflare_anycast_ip(ip) or is_discord_ip(ip)):
                _WORKING_IP_CACHE.set(host, ip, ttl=300.0)
                return
            _WORKING_IP_CACHE.set(host, ip)


def record_ip_strategy_failure(ip: str, strategy: str, domain: Optional[str] = None) -> bool:
    """Регистрирует сбой стратегии на IP для PathHealth. При 2 сбоях разных стратегий помечает IP мертвым."""
    if not ip:
        return False
    with _IP_FAILURES_LOCK:
        strats = _IP_FAILURES.setdefault(ip, set())
        strats.add(strategy)
        fail_count = len(strats)
    if fail_count >= 2:
        with _IP_DEAD_STRIKES_LOCK:
            strikes = _IP_DEAD_STRIKES.get(ip, 0) + 1
            _IP_DEAD_STRIKES[ip] = strikes
        duration = min(3600.0, 300.0 * (2 ** (strikes - 1)))
        mark_ip_dead(ip, duration=duration)
        with _IP_FAILURES_LOCK:
            _IP_FAILURES.pop(ip, None)
        return True
    return False


def resolve_fallback_dns(domain: str, config: Optional[Any] = None) -> Optional[str]:
    """Резервный резолвинг доменов через независимые DNS-серверы, если оператор блокирует DNS."""
    domain_clean = domain.lower().strip(".")
    manual_ip = _configured_host_ip(domain_clean, config)
    if manual_ip:
        if is_bogon_or_sinkhole_ip(manual_ip):
            return None
        if ':' in manual_ip and getattr(config, 'ipv6_mode', 'disabled') == 'disabled':
            return None
        return manual_ip
    if domain_clean == "dns.msftncsi.com" and getattr(config, 'ncsi_spoof', False):
        return "131.107.255.255"
    cached = _DNS_CACHE.get(domain_clean)
    if cached:
        return cached

    # Пробуем DoH Failover Manager
    mgr = get_dns_failover_manager(config)
    if mgr:
        try:
            res_ip = mgr.resolve_one(domain_clean)
            if res_ip:
                ipv6_mode = getattr(config, "ipv6_mode", "disabled") if config else "disabled"
                if ":" in res_ip and ipv6_mode == "disabled":
                    return None
                _DNS_CACHE.set(domain_clean, res_ip)
                return res_ip
        except Exception:
            pass

    # Пробуем разобрать IP, если уже передан IP
    try:
        socket.inet_aton(domain_clean)
        return domain_clean
    except Exception:
        pass

    # Для известных блокируемых доменов не раскрываем запрос через обычный DNS.
    protected_host = is_discord_host(domain_clean) or is_google_or_youtube_host(domain_clean)
    for pattern in MAJOR_BLOCKED_PATTERNS:
        if domain_clean == pattern or domain_clean.endswith("." + pattern) or pattern in domain_clean.split("."):
            protected_host = True
            break
    if protected_host:
        return None

    # Поддержка IDN / национальных доменов (RFC 3490)
    try:
        domain_ascii = domain_clean.encode("idna").decode("ascii")
    except Exception:
        domain_ascii = domain_clean

    tx_id = os.urandom(2)
    flags = b"\x01\x00"
    counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = b""
    for part in domain_ascii.split("."):
        if not part:
            continue
        qname += bytes([len(part)]) + part.encode("ascii", errors="ignore")
    qname += b"\x00"
    query = tx_id + flags + counts + qname + b"\x00\x01\x00\x01"

    for dns_ip in _FALLBACK_DNS_SERVERS:
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.8)
            s.sendto(query, (dns_ip, 53))
            data, _ = s.recvfrom(1024)

            if len(data) < 12 or data[:2] != tx_id:
                continue
            ancount = (data[6] << 8) | data[7]
            if ancount == 0:
                continue

            idx = 12
            while idx < len(data) and data[idx] != 0:
                if (data[idx] & 0xC0) == 0xC0:
                    idx += 2
                    break
                idx += 1 + data[idx]
            if idx < len(data) and data[idx] == 0:
                idx += 5

            for _ in range(ancount):
                if idx >= len(data):
                    break
                if (data[idx] & 0xC0) == 0xC0:
                    idx += 2
                else:
                    while idx < len(data) and data[idx] != 0:
                        idx += 1 + data[idx]
                    idx += 1
                if idx + 10 > len(data):
                    break
                atype = (data[idx] << 8) | data[idx + 1]
                rdlen = (data[idx + 8] << 8) | data[idx + 9]
                idx += 10
                if atype == 1 and rdlen == 4:
                    ip = socket.inet_ntoa(data[idx:idx + 4])
                    if not is_bogon_or_sinkhole_ip(ip):
                        _DNS_CACHE.set(domain_clean, ip)
                        return ip
                idx += rdlen
        except Exception:
            continue
        finally:
            if s:
                try:
                    s.close()
                except Exception:
                    pass
    return None


_HOST_RESOLVE_LOCKS: Dict[str, threading.Lock] = {}
_SINGLE_FLIGHT_LOCK = threading.Lock()

def _get_host_lock(host: str) -> threading.Lock:
    """Возвращает Single-Flight замок для предотвращения лавины одновременных DNS-запросов к одному хосту."""
    h = (host or "").lower().rstrip(".")
    with _SINGLE_FLIGHT_LOCK:
        if len(_HOST_RESOLVE_LOCKS) >= 2048:
            for k in list(_HOST_RESOLVE_LOCKS.keys()):
                if not _HOST_RESOLVE_LOCKS[k].locked():
                    _HOST_RESOLVE_LOCKS.pop(k, None)
        if h not in _HOST_RESOLVE_LOCKS:
            _HOST_RESOLVE_LOCKS[h] = threading.Lock()
        return _HOST_RESOLVE_LOCKS[h]

_FAILOVER_MANAGERS: Dict[str, Any] = {}
_FAILOVER_MANAGERS_LOCK = threading.Lock()

def get_dns_failover_manager(config=None, force_new: bool = False):
    try:
        try:
            from flowguard.doh_resolver import DNSFailoverManager, DNS_PRESETS, DoHProvider
        except ImportError:
            from Floweryguard.doh_resolver import DNSFailoverManager, DNS_PRESETS, DoHProvider
        server = None
        if config:
            if hasattr(config, "_overrides") and "server" in config._overrides:
                server = config._overrides["server"]
            elif hasattr(config, "_overrides") and "dns_server" in config._overrides:
                server = config._overrides["dns_server"]
            elif hasattr(config, "dns_server") and config.dns_server:
                server = config.dns_server
            elif hasattr(config, "server") and config.server:
                server = config.server
            elif hasattr(config, "get_str"):
                server = config.get_str("dns", "server")
            elif isinstance(config, dict):
                server = config.get("server") or config.get("dns_server")
            elif hasattr(config, "get"):
                server = config.get("server")
        if not server:
            server = "cloudflare"
        server_key = str(server).lower().strip()
        primary = DNS_PRESETS.get(server_key)
        if not primary:
            for k, v in DNS_PRESETS.items():
                if k.lower() == server_key or (v.name and v.name.lower() == server_key):
                    primary = v
                    break
        if not primary:
            from .doh_resolver import provider_from_config
            primary = provider_from_config(config) if config else DNS_PRESETS["cloudflare"]

        cache_key = (primary.doh_host, primary.doh_path, primary.server_ips, primary.port)
        with _FAILOVER_MANAGERS_LOCK:
            if force_new or cache_key not in _FAILOVER_MANAGERS:
                _FAILOVER_MANAGERS[cache_key] = DNSFailoverManager(primary_provider=primary)
            return _FAILOVER_MANAGERS[cache_key]
    except Exception:
        return None

GOOGLE_VIDEO_ANYCAST_IPS: List[str] = [
    "173.194.178.225", "173.194.180.92", "142.251.155.119"
]

YOUTUBE_WEB_ANYCAST_IPS: List[str] = [
    "142.251.150.4", "142.251.156.4", "209.85.233.136", "142.250.74.110",
    "142.250.185.174", "172.217.16.142", "64.233.161.190", "74.125.111.166",
    "209.85.233.119", "142.250.150.119", "64.233.163.119", "64.233.164.198", "64.233.162.198"
]

GOOGLE_EDGE_ANYCAST_IPS: List[str] = YOUTUBE_WEB_ANYCAST_IPS + GOOGLE_VIDEO_ANYCAST_IPS

DISCORD_CORE_ANYCAST_IPS: List[str] = [
    # Резервные кандидаты Gateway (.234); доступность зависит от текущего маршрута.
    "162.159.134.234", "162.159.136.234", "162.159.130.234", "162.159.133.234", "162.159.128.234",
    # Резервные кандидаты Web / API (.232, .233).
    "162.159.136.232", "162.159.137.232", "162.159.138.232",
    "162.159.128.233", "162.159.129.233", "162.159.130.233"
]

# Узел Cloudflare, на котором загрузка не обрывается после 16 КБ (Discord, X).
CLOUDFLARE_FALLBACK_EDGE_IP = "162.159.136.232"

DISCORD_CDN_ANYCAST_IPS: List[str] = [
    # Discord CDN Anycast (.232 - Head priority expected by tests and fast-path)
    "162.159.128.232", "162.159.129.232", "162.159.130.232", "162.159.136.232",
    # Discord CDN Anycast (.233 - Native Cloudflare edge nodes for cdn.discordapp.com)
    "162.159.130.233", "162.159.129.233", "162.159.133.233", "162.159.134.233", "162.159.135.233", "162.159.128.233",
    "162.159.137.232"
]

DISCORD_MEDIA_ANYCAST_IPS: List[str] = [
    # Discord Media Anycast (.232 - Native Cloudflare edge nodes for media.discordapp.net, images-ext)
    "162.159.128.232", "162.159.129.232", "162.159.130.232", "162.159.136.232", "162.159.137.232",
    # Discord Media Anycast (.233 - Secondary edge nodes)
    "162.159.130.233", "162.159.129.233", "162.159.133.233", "162.159.134.233", "162.159.128.233"
]

DISCORD_CLOUDFLARE_ANYCAST_IPS: List[str] = [
    "162.159.128.232", "162.159.129.232", "162.159.130.232", "162.159.136.232",
    "162.159.137.232", "162.159.138.232",
    "162.159.129.233", "162.159.130.233", "162.159.133.233", "162.159.133.232",
    "162.159.134.233", "162.159.134.232", "162.159.134.234",
    "162.159.135.233", "162.159.135.232",
    "162.159.136.234", "162.159.130.234", "162.159.133.234", "162.159.128.234",
    "162.159.128.233"
]

_RECENT_DISCORD_IPS = ThreadSafeBoundedCache(maxsize=256, default_ttl=30.0)

_SOCKET_META = ThreadSafeBoundedCache(maxsize=2048)

def _peer_ip_or_fallback(sock: socket.socket, fallback: str) -> str:
    """Возвращает реальный IP пира из сокета, если fallback содержит имя хоста вместо IP."""
    if fallback and is_plain_ip(fallback):
        return fallback
    try:
        peer = sock.getpeername()
        if peer and peer[0] and is_plain_ip(peer[0]):
            return str(peer[0])
    except OSError:
        pass
    return fallback


def _set_socket_meta(sock: socket.socket, target_ip: str, connect_rtt: float) -> None:
    """Сохраняет метаданные подключения (IP, RTT) для сокета в потокобезопасный ограниченный кэш."""
    try:
        _SOCKET_META.set(id(sock), {
            "socket_ref": weakref.ref(sock),
            "target_ip": target_ip,
            "connect_rtt": connect_rtt,
        })
    except Exception:
        pass

def _get_socket_meta(sock: Optional[socket.socket]) -> Dict[str, Any]:
    """Возвращает метаданные подключения для сокета."""
    if not sock:
        return {}
    meta = _SOCKET_META.get(id(sock), {})
    owner = meta.get("socket_ref")
    if owner is None or owner() is not sock:
        return {}
    return {"target_ip": meta["target_ip"], "connect_rtt": meta["connect_rtt"]}

def _clean_socket_meta(sock: Optional[socket.socket]) -> None:
    """Удаляет метаданные закрытого сокета."""
    if sock:
        _SOCKET_META.pop(id(sock), None)

def _safe_close_socket(sock: Optional[socket.socket]) -> None:
    """Безопасное и корректное закрытие TCP сокета (shutdown -> close)."""
    if sock:
        _clean_socket_meta(sock)
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


class ShadowProber:
    """Бесшумный фоновый зонд (Shadow Prober) с жестким rate limit и защитой от шторма сокетов.
    
    - Строго 1 фоновый демон-поток.
    - Очередь maxsize=16 (при переполнении новые задачи отбрасываются).
    - Rate limit: не более 1 зонда в 1.5 секунды.
    - Cooldown: не чаще 1 раза в 15 минут на домен.
    - Игнорирует хосты, у которых уже накоплена стабильная статистика (alpha >= 3).
    """

    def __init__(self, strategy_engine):
        self.strategy_engine = strategy_engine
        self.task_queue: queue.Queue = queue.Queue(maxsize=16)
        self._recently_probed: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._worker_loop, daemon=True, name="ShadowProber")
        self._thread.start()

    def maybe_enqueue(self, host: str, ip: Optional[str] = None) -> None:
        """Попытка поставить домен в очередь фонового зондирования с отсевом лишней нагрузки."""
        if not host:
            return
        
        # Не зондируем чистые IP или локальные адреса
        clean_h = host.strip("[]")
        if clean_h.replace(".", "").isdigit() or "localhost" in clean_h or ":" in clean_h:
            return

        # Игнорируем фоновые метрики и статику
        h_lower = host.lower()
        if any(bad in h_lower for bad in ("analytics", "telemetry", "metric", "stat", "tracker", "beacon")):
            return

        now = time.time()
        with self._lock:
            last = self._recently_probed.get(host, 0.0)
            if now - last < 900.0:  # 15 минут кулдаун
                return

            # Проверяем, есть ли уже стабильная статистика
            scores = self.strategy_engine.get_scores_for_key(host, ip)
            if scores:
                # Если уже есть стратегия с alpha >= 3, зонд не нужен
                if any(ab[0] >= 3.0 for ab in scores.values()):
                    return

            self._recently_probed[host] = now

        try:
            self.task_queue.put_nowait((host, ip))
        except queue.Full:
            pass  # Очередь полна — отбрасываем без блокировки

    def _worker_loop(self) -> None:
        while True:
            try:
                host, ip = self.task_queue.get()
                time.sleep(1.5)  # Rate limit: 1.5 секунды между зондами
                self._probe_host(host, ip)
                self.task_queue.task_done()
            except Exception:
                pass

    def _probe_host(self, host: str, ip: Optional[str]) -> None:
        """Тихо проверяет альтернативные стратегии на отдельном сокете."""
        test_strat = self.strategy_engine.allowed_strategy(
            self.strategy_engine.select_strategy(host, ip=ip))
        target_ip = ip or host
        s = None
        try:
            family = socket.AF_INET6 if ":" in str(target_ip) else socket.AF_INET
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect((target_ip, 443))
            
            # Минимальный ClientHello с SNI для тестового рукопожатия
            test_hello = self._build_dummy_client_hello(host)
            execute_strategy(test_strat, s, test_hello, delay=0.003)
            
            # Ждем первый байт ответа
            s.settimeout(1.0)
            resp = s.recv(16)
            if resp and resp[0] == 0x16:  # TLS Record (ServerHello / Handshake)
                logger.debug('[TLS-проба] %s через %s, техника %s: ответ %s байт; '
                             'полнота загрузки неизвестна, оценка не изменена',
                             host, target_ip, test_strat, len(resp))
            # При отсутствии ответа на синтетический ClientHello НЕ налагаем штраф,
            # так как современные CDN могут отсекать тестовые запросы без полных расширений TLS 1.3
        except Exception:
            pass
        finally:
            if s:
                try:
                    s.close()
                except Exception:
                    pass

    @staticmethod
    def _build_dummy_client_hello(hostname: str) -> bytes:
        """Генерирует минимальный валидный TLS 1.2 ClientHello с расширением SNI."""
        host_bytes = hostname.encode("utf-8")
        sni_ext = (
            b"\x00\x00"  # Extension: server_name
            + struct.pack("!H", len(host_bytes) + 5)
            + struct.pack("!H", len(host_bytes) + 3)
            + b"\x00"  # HostName type: 0
            + struct.pack("!H", len(host_bytes))
            + host_bytes
        )
        extensions = sni_ext
        extensions_len = len(extensions)

        cipher_suites = (
            b"\x13\x01\x13\x02\x13\x03\xc0\x2b\xc0\x2f\xc0\x0a\xc0\x09\xc0\x13\xc0\x14\x00\x9c\x00\x9d\x00\x2f\x00\x35"
        )
        ch_body = (
            b"\x03\x03"  # Client version: TLS 1.2
            + os.urandom(32)  # Random
            + b"\x00"  # Session ID length: 0
            + struct.pack("!H", len(cipher_suites))
            + cipher_suites
            + b"\x01\x00"  # Compression: null
            + struct.pack("!H", extensions_len)
            + extensions
        )
        handshake = b"\x01" + struct.pack("!I", len(ch_body))[1:] + ch_body
        record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
        return record


class DPIBypassProxy:
    """Локальный прокси сервер с поддержкой техник обхода блокировок."""

    def __init__(self, config: Config):
        self.config = config
        self.route_health = RouteHealth()
        self.route_evidence = RouteEvidence()
        self.route_recovery = RecoveryRoutes(evidence=self.route_evidence)
        self.route_state = RouteState(self.route_health, self.route_evidence, self.route_recovery)
        self.host = config.proxy_host
        self.port = config.proxy_port
        self.buffer_size = config.buffer_size
        self.timeout = config.timeout
        self.is_running = False
        self._stopping = False
        self.server_sock: Optional[socket.socket] = None
        self._lock = threading.Lock()
        self._whitelist_lock = threading.Lock()
        self._concurrency_sem = threading.BoundedSemaphore(1024)
        self.active_connections = 0
        self.sni_spoofer = SNISpoofer(
            whitelisted_sni=config.whitelist_whitelisted_sni,
            delay=config.fragment_delay
        )
        self.whitelist_domains, self.whitelist_path = load_whitelist_domains(config.whitelist_file)
        self._whitelist_mtime = os.path.getmtime(self.whitelist_path) if (self.whitelist_path and os.path.exists(self.whitelist_path)) else 0
        self._whitelist_last_check = time.time()
        self.strategy_engine = get_strategy_engine()
        self.strategy_engine.enabled = config.auto_strategy
        self.strategy_engine.configure_allowed(
            tcp_split=config.tcp_split,
            tls_record_frag=config.tls_record_frag,
        )
        # Синтетический ClientHello не проверяет загрузку. Не запускаем лишний
        # фоновый сетевой поток: диагностические пробы выполняет калибровка.
        self.shadow_prober = None
        self.warmup_harvester = WarmUpHarvester(
            self.strategy_engine,
            whitelist_domains=self.whitelist_domains
        ) if (config.auto_strategy and WarmUpHarvester is not None) else None
        try:
            try:
                from flowguard.doh_resolver import MultiDoHHarvester
            except ImportError:
                from Floweryguard.doh_resolver import MultiDoHHarvester
            self.doh_harvester = MultiDoHHarvester(config)
        except Exception:
            self.doh_harvester = None
        try:
            self.dns_failover = get_dns_failover_manager(config)
        except Exception:
            self.dns_failover = None
        self._logged_whitelisted: Set[str] = set()
        self._logged_whitelisted_lock = threading.Lock()
        self.bytes_tx = 0
        self.bytes_rx = 0
        self.auto_guardian = None
        self._protocol_anomaly_last_log: Dict[Tuple[str, int], float] = {}
        self._self_check_active = False
        self._last_winws_tcp_active: Optional[bool] = None
        self._winws_fallback_active = False

    def _log_protocol_anomaly(self, reason: str, first_byte: int = -1, raw_len: int = 0) -> None:
        """Логирует протокольные аномалии клиентов с троттлингом 60 с на (reason, first_byte)."""
        if (
            getattr(self, "_self_check_active", False)
            and reason == "unexpected_binary_prefix"
            and first_byte == 0x16
            and raw_len == 10
        ):
            logger.debug(
                "[Протокол] Пропущена тестовая бинарная проба SelfCheck (0x16, %d Б)",
                raw_len,
            )
            return
        key = (reason, first_byte)
        now = time.monotonic()
        with self._lock:
            last = self._protocol_anomaly_last_log.get(key)
            if last is not None and now - last < 60.0:
                return
            self._protocol_anomaly_last_log[key] = now
        byte_label = f"0x{first_byte:02x}" if 0 <= first_byte <= 255 else "none"
        port = self.port
        if self.server_sock is not None:
            try:
                port = self.server_sock.getsockname()[1]
            except OSError:
                pass
        logger.warning(
            "[Протокол] Неподдерживаемый/неполный запрос клиента "
            "(причина=%s, первый_байт=%s, байт=%d) — проверьте совместимость клиента с портом %s",
            reason, byte_label, raw_len, port,
        )

    def run_local_self_check(self, timeout: float = 1.5) -> Tuple[bool, List[str]]:
        """Локальная самопроверка mixed-порта HTTP/SOCKS5 без выхода в интернет."""
        errors: List[str] = []
        if self.server_sock is None:
            return False, ["Серверный сокет прокси не открыт"]
        try:
            port = self.server_sock.getsockname()[1]
        except OSError as exc:
            return False, [f"Не удалось определить порт прокси: {exc}"]

        def _recv_exact(sock: socket.socket, n: int) -> bytes:
            out = bytearray()
            while len(out) < n:
                chunk = sock.recv(n - len(out))
                if not chunk:
                    raise EOFError(f"ожидалось {n} Б, получено {len(out)} Б")
                out.extend(chunk)
            return bytes(out)

        # 1. SOCKS5 no-auth greeting
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(b"\x05\x01\x00")
                reply = _recv_exact(s, 2)
                if reply != b"\x05\x00":
                    errors.append(f"SOCKS5 greeting: ожидалось b'\\x05\\x00', получено {reply!r}")
        except Exception as exc:
            errors.append(f"SOCKS5 greeting: {exc}")

        # 2. Быстрое отсечение бинарного префикса (< 1.0 с)
        try:
            drop_timeout = min(timeout, 1.0)
            t0 = time.monotonic()
            self._self_check_active = True
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=drop_timeout) as s:
                    s.settimeout(drop_timeout)
                    s.sendall(b"\x16\x03\x01\x00\x05probe")
                    data = s.recv(64)
                    elapsed = time.monotonic() - t0
                    if data:
                        errors.append(f"binary prefix drop: ожидался EOF, получено {data!r}")
                    elif elapsed > drop_timeout:
                        errors.append(f"binary prefix drop: слишком долго ({elapsed:.2f} с)")
                time.sleep(0.05)
            finally:
                self._self_check_active = False
        except Exception as exc:
            errors.append(f"binary prefix drop: {exc}")

        # 3. SOCKS5 отказ на неподдерживаемую команду (CMD=0x03)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(b"\x05\x01\x00")
                if _recv_exact(s, 2) != b"\x05\x00":
                    errors.append("SOCKS5 CMD=0x03: ошибка greeting")
                else:
                    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x04\xd2")
                    reply = _recv_exact(s, 10)
                    if reply[:2] != b"\x05\x07":
                        errors.append(f"SOCKS5 CMD=0x03: ожидалось b'\\x05\\x07', получено {reply[:2]!r}")
        except Exception as exc:
            errors.append(f"SOCKS5 CMD=0x03: {exc}")

        return (len(errors) == 0, errors)

    def _notify_guardian(
        self,
        host: str,
        ip: str,
        port: int,
        kind: str,
        tx_bytes: int = 0,
        rx_bytes: int = 0,
    ) -> None:
        """Передаёт обезличенное наблюдение в AutoGuardian без влияния на клиентский поток."""
        guardian = getattr(self, "auto_guardian", None)
        if guardian is None or not ip:
            return
        try:
            guardian.on_observation(host, ip, port=port, kind=kind, tx_bytes=tx_bytes, rx_bytes=rx_bytes)
        except Exception as exc:
            logger.debug("[AutoGuardian] Ошибка обработки наблюдения: %s", exc)

    @staticmethod
    def _is_ncsi_request(host: str, path: str = "/") -> bool:
        return _matches_domain(host, ('msftncsi.com', 'msftconnecttest.com'))

    @staticmethod
    def _handle_ncsi_response(host: str, path: str = "/") -> bytes:
        h = (host or "").lower()
        if "connecttest" in h or "connecttest" in (path or "").lower():
            body = b"Microsoft Connect Test"
        else:
            body = b"Microsoft NCSI"
        return b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body

    def _check_reload_whitelist(self) -> None:
        """Проверяет изменение whitelist.txt и перезагружает на лету (hot-reload)."""
        now = time.time()
        last_check = getattr(self, "_whitelist_last_check", 0.0)
        if now - last_check < 2.0:
            return
        self._whitelist_last_check = now
        whitelist_path = getattr(self, "whitelist_path", None)
        if whitelist_path and os.path.exists(whitelist_path):
            try:
                mtime = os.path.getmtime(whitelist_path)
                if mtime != getattr(self, "_whitelist_mtime", 0.0):
                    new_domains, _ = load_whitelist_domains(whitelist_path)
                    wl_lock = getattr(self, "_whitelist_lock", None)
                    if wl_lock:
                        with wl_lock:
                            self.whitelist_domains = new_domains
                            self._whitelist_mtime = mtime
                    else:
                        self.whitelist_domains = new_domains
                        self._whitelist_mtime = mtime
                    print(f"\033[96m[*] Whitelist обновлён на лету ({len(new_domains)} доменов из {os.path.basename(whitelist_path)})\033[0m")
            except Exception:
                pass
                pass

    def start(self) -> None:
        """Запускает слушающий сокет прокси сервера."""
        if getattr(self, 'route_recovery', None) is None:
            self.route_recovery = RecoveryRoutes(evidence=getattr(self, 'route_evidence', None))
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.server_sock.bind((self.host, self.port))
        except OSError:
            self.server_sock.close()
            self.server_sock = None
            logger.error("Не удалось открыть %s:%s; проверьте, не занят ли порт другой программой", self.host, self.port)
            raise
        self.server_sock.listen(128)
        self._stopping = False
        self.is_running = True

        tcp_split_status = "\033[92mВКЛ\033[0m" if self.config.tcp_split else "\033[90mВЫКЛ\033[0m"
        tls_frag_status = "\033[92mВКЛ\033[0m" if self.config.tls_record_frag else "\033[90mВЫКЛ\033[0m"
        host_obf_status = "\033[92mВКЛ\033[0m" if self.config.http_host_obfuscation else "\033[90mВЫКЛ\033[0m"
        wl_mode = "Строго whitelist" if self.config.only_target_domains else "Глобальный + Whitelist"

        auto_strat_status = "\033[92mВКЛ (Thompson Sampling Nova-style)\033[0m" if self.config.auto_strategy else f"\033[90mВЫКЛ ({self.config.default_strategy})\033[0m"
        print(f"\033[92m[*] Прокси-сервер Flowery запущен на {self.host}:{self.port}\033[0m")
        print("\033[94m[*] Активные техники обхода DPI и белых списков:\033[0m")
        print(f"    - Auto-Strategy Engine: {auto_strat_status}")
        print(f"    - TCP Split: {tcp_split_status}")
        print(f"    - TLS Record Fragmentation: {tls_frag_status} (полная поддержка Discord & Voice)")
        print(f"    - HTTP Host Obfuscation: {host_obf_status}")
        with self._whitelist_lock:
            wl_count = len(self.whitelist_domains)
        print(f"    - Whitelist доменов: \033[92m{wl_count}\033[0m хостов ({self.config.whitelist_file}, режим: {wl_mode})")

        if self.warmup_harvester:
            self.warmup_harvester.start()

        threading.Thread(target=self._accept_loop, daemon=True, name="ProxyAcceptLoop").start()

    def _accept_loop(self) -> None:
        """Цикл приёма входящих соединений с троттлингом (ограничение шторма потоков)."""
        while self.is_running and self.server_sock:
            try:
                client_sock, client_addr = self.server_sock.accept()
                if not self._concurrency_sem.acquire(blocking=False):
                    # Защита от перегрузки дескрипторов
                    try:
                        client_sock.sendall(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                        client_sock.close()
                    except Exception:
                        pass
                    continue

                with self._lock:
                    self.active_connections += 1

                try:
                    t = threading.Thread(
                        target=self._handle_client,
                        args=(client_sock, client_addr),
                        daemon=True
                    )
                    t.start()
                except Exception:
                    with self._lock:
                        self.active_connections = max(0, self.active_connections - 1)
                    try:
                        self._concurrency_sem.release()
                    except Exception:
                        pass
                    _safe_close_socket(client_sock)
            except (socket.error, OSError):
                break

    def stop(self) -> None:
        """Останавливает сервер и сохраняет обученные веса стратегий."""
        self._stopping = True
        self.is_running = False
        recovery = getattr(self, 'route_recovery', None)
        if recovery is not None:
            recovery.close()
            self.route_recovery = None
        if self.warmup_harvester:
            try:
                self.warmup_harvester.stop()
            except Exception:
                pass
        if self.strategy_engine:
            try:
                self.strategy_engine.save_scores(force=True)
            except Exception:
                pass
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass
            self.server_sock = None
        print("\033[93m[*] Прокси-сервер остановлен.\033[0m")

    def revive_if_needed(self) -> bool:
        """Проверяет слушающий сокет и при необходимости перезапускает прокси."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.4)
            res = s.connect_ex((self.host, self.port))
            s.close()
            if res == 0:
                return False
        except Exception:
            pass

        logger.warning("[Proxy] Слушающий сокет %s:%s не отвечает, выполняется перезапуск...", self.host, self.port)
        try:
            self.stop()
        except Exception:
            pass
        self.start()
        return True

    @trace_connection
    def _handle_client(self, client_sock: socket.socket, client_addr: Tuple[str, int]) -> None:
        """Обрабатывает одно клиентское подключение."""
        target_sock: Optional[socket.socket] = None
        try:
            client_sock.settimeout(self.timeout)
            try:
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except Exception:
                pass

            # Читаем первый чанк, чтобы определить протокол (SOCKS5 / SOCKS4 / HTTP)
            first_chunk = client_sock.recv(4096)
            if not first_chunk:
                return

            first_byte = first_chunk[0]
            if first_byte == 0x05:
                target_sock = self._handle_socks5(client_sock, first_chunk)
                return
            if first_byte == 0x04:
                target_sock = self._handle_socks4(client_sock, first_chunk)
                return
            if not (65 <= first_byte <= 90 or 97 <= first_byte <= 122):
                self._log_protocol_anomaly("unexpected_binary_prefix", first_byte, len(first_chunk))
                return

            # Читаем HTTP/CONNECT заголовки целиком
            raw_req = first_chunk
            while b"\r\n\r\n" not in raw_req and b"\n\n" not in raw_req and len(raw_req) < 65536:
                try:
                    chunk = client_sock.recv(4096)
                except (socket.timeout, TimeoutError):
                    self._log_protocol_anomaly("http_header_timeout", first_byte, len(raw_req))
                    return
                if not chunk:
                    break
                raw_req += chunk

            if not raw_req:
                return

            req_text = raw_req.decode("latin1", errors="ignore")
            lines = req_text.split("\r\n")
            if not lines or not lines[0]:
                return

            first_line = lines[0]
            parts = first_line.split()
            if len(parts) < 2:
                return

            method, target = parts[0], parts[1]

            if method.upper() == "CONNECT":
                # HTTPS туннелирование
                if ":" in target:
                    target_host, target_port_str = target.rsplit(":", 1)
                    if target_host.startswith("[") and target_host.endswith("]"):
                        target_host = target_host[1:-1]
                    try:
                        target_port = int(target_port_str)
                    except ValueError:
                        target_port = 443
                else:
                    target_host = target
                    target_port = 443

                route_network = getattr(getattr(self, 'strategy_engine', None), '_current_network', 'default')
                logger.debug('[CONNECT] %s:%s: разрешение адреса и подключение', target_host, target_port)
                connect_started = time.monotonic()
                target_sock = self._connect_with_recovery(target_host, target_port, route_network)
                logger.debug('[CONNECT] %s:%s: tcp=%s за %.3f с', target_host, target_port,
                             'connected' if target_sock else 'failed', time.monotonic() - connect_started)
                if target_sock and getattr(self, "_stopping", False):
                    _safe_close_socket(target_sock)
                    target_sock = None
                    return
                if not target_sock:
                    try:
                        client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        client_sock.shutdown(socket.SHUT_WR)
                    except Exception:
                        pass
                    return

                # Сообщаем клиенту об успешном установлении туннеля
                client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

                # Читаем первый пакет рукопожатия от клиента (TLS ClientHello)
                # Заголовки CONNECT и начало туннеля могут прийти одним чтением.
                separator = b"\r\n\r\n" if b"\r\n\r\n" in raw_req else b"\n\n"
                first_packet = raw_req.partition(separator)[2]
                if not first_packet:
                    first_packet = client_sock.recv(self.buffer_size)
                if not first_packet:
                    return

                # Гарантируем считывание минимум 9 байт для надежного распознавания TLS ClientHello
                first_packet = collect_client_hello(client_sock, first_packet, float(self.timeout))

                target_sock, strat_used, effective_host, init_resp = self._handshake_with_fast_fallback(
                    client_sock, target_sock, target_host, target_port, first_packet
                )
                if not target_sock:
                    _safe_close_socket(client_sock)
                    return

                if init_resp:
                    client_sock.sendall(init_resp)

                # Переходим к двунаправленной пересылке трафика
                self._pipe_sockets(
                    client_sock,
                    target_sock,
                    host=effective_host,
                    strategy=strat_used,
                    got_initial_response=bool(init_resp),
                    tls_tunnel=is_tls_client_hello(first_packet), target_port=target_port,
                    route_network=route_network, initial_response=init_resp or b''
                )

            else:
                # Обычный HTTP запрос (не CONNECT)
                self._handle_http_request(client_sock, raw_req, target)
                return

        except Exception as exc:
            logger.debug('[Соединение] ошибка %s errno=%s', type(exc).__name__, getattr(exc, 'errno', None))
        finally:
            with self._lock:
                self.active_connections = max(0, self.active_connections - 1)
            try:
                self._concurrency_sem.release()
            except Exception:
                pass
            _safe_close_socket(client_sock)
            if target_sock:
                _safe_close_socket(target_sock)

    @staticmethod
    def _recv_exact_buffered(sock: socket.socket, buf: bytearray, n: int) -> bytes:
        """Считывает ровно n байт из буфера buf, дочитывая недостающее из сокета."""
        while len(buf) < n:
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("Неожиданное закрытие SOCKS-соединения")
            buf.extend(chunk)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    @staticmethod
    def _recv_until_null_buffered(sock: socket.socket, buf: bytearray, max_len: int = 512) -> bytes:
        """Считывает нуль-терминированную строку из buf/sock (для SOCKS4/4a)."""
        while True:
            idx = buf.find(b"\x00")
            if idx != -1:
                out = bytes(buf[:idx])
                del buf[:idx + 1]
                return out
            if len(buf) >= max_len:
                raise ValueError("SOCKS4 поле превышает допустимую длину")
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("Неожиданное закрытие SOCKS4-соединения")
            buf.extend(chunk)

    def _relay_socks_tunnel(
        self,
        client_sock: socket.socket,
        target_sock: socket.socket,
        target_host: str,
        target_port: int,
        route_network: str,
        leftover: bytes = b"",
    ) -> Optional[socket.socket]:
        """Определяет TLS/не-TLS и server-first трафик поверх открытого SOCKS-туннеля."""
        if leftover:
            first_packet = leftover
        else:
            rlist, _, _ = select.select([client_sock, target_sock], [], [], min(float(self.timeout), 5.0))
            if (target_sock in rlist and client_sock not in rlist) or not rlist:
                self._pipe_sockets(
                    client_sock,
                    target_sock,
                    host=target_host,
                    strategy="direct",
                    got_initial_response=False,
                    tls_tunnel=False,
                    target_port=target_port,
                    route_network=route_network,
                    initial_response=b"",
                )
                return target_sock
            first_packet = client_sock.recv(self.buffer_size)
            if not first_packet:
                return target_sock

        if first_packet[:1] == b"\x16":
            first_packet = collect_client_hello(client_sock, first_packet, float(self.timeout))
            if is_tls_client_hello(first_packet):
                target_sock, strat_used, effective_host, init_resp = self._handshake_with_fast_fallback(
                    client_sock, target_sock, target_host, target_port, first_packet
                )
                if not target_sock:
                    return None
                if init_resp:
                    client_sock.sendall(init_resp)
                self._pipe_sockets(
                    client_sock,
                    target_sock,
                    host=effective_host,
                    strategy=strat_used,
                    got_initial_response=bool(init_resp),
                    tls_tunnel=True,
                    target_port=target_port,
                    route_network=route_network,
                    initial_response=init_resp or b"",
                )
                return target_sock

        target_sock.sendall(first_packet)
        self._pipe_sockets(
            client_sock,
            target_sock,
            host=target_host,
            strategy="direct",
            got_initial_response=False,
            tls_tunnel=False,
            target_port=target_port,
            route_network=route_network,
            initial_response=b"",
        )
        return target_sock

    def _handle_socks5(self, client_sock: socket.socket, initial_chunk: bytes) -> Optional[socket.socket]:
        """Обрабатывает клиентское подключение по протоколу SOCKS5 (RFC 1928, TCP CONNECT)."""
        buf = bytearray(initial_chunk)
        ver, nmethods = self._recv_exact_buffered(client_sock, buf, 2)
        if ver != 0x05:
            return None
        methods = self._recv_exact_buffered(client_sock, buf, nmethods)
        if 0x00 not in methods:
            client_sock.sendall(b"\x05\xff")
            return None
        client_sock.sendall(b"\x05\x00")

        req_ver, cmd, _rsv, atyp = self._recv_exact_buffered(client_sock, buf, 4)
        if req_ver != 0x05:
            return None
        if cmd != 0x01:
            client_sock.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return None

        if atyp == 0x01:
            target_host = socket.inet_ntoa(self._recv_exact_buffered(client_sock, buf, 4))
        elif atyp == 0x03:
            dlen = self._recv_exact_buffered(client_sock, buf, 1)[0]
            if dlen == 0:
                client_sock.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return None
            raw_host = self._recv_exact_buffered(client_sock, buf, dlen)
            target_host = raw_host.decode("utf-8", errors="ignore").strip() or raw_host.decode("latin1", errors="ignore")
        elif atyp == 0x04:
            target_host = socket.inet_ntop(socket.AF_INET6, self._recv_exact_buffered(client_sock, buf, 16))
        else:
            client_sock.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return None

        target_port = struct.unpack("!H", self._recv_exact_buffered(client_sock, buf, 2))[0]
        route_network = getattr(getattr(self, "strategy_engine", None), "_current_network", "default")
        logger.debug("[SOCKS5] %s:%s: разрешение адреса и подключение", target_host, target_port)
        connect_started = time.monotonic()
        target_sock = self._connect_with_recovery(target_host, target_port, route_network)
        logger.debug("[SOCKS5] %s:%s: tcp=%s за %.3f с", target_host, target_port,
                     "connected" if target_sock else "failed", time.monotonic() - connect_started)
        if target_sock and getattr(self, "_stopping", False):
            return target_sock
        if not target_sock:
            try:
                client_sock.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            except Exception:
                pass
            return None

        client_sock.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        return self._relay_socks_tunnel(
            client_sock, target_sock, target_host, target_port, route_network, leftover=bytes(buf)
        )

    def _handle_socks4(self, client_sock: socket.socket, initial_chunk: bytes) -> Optional[socket.socket]:
        """Обрабатывает клиентское подключение по протоколу SOCKS4 / SOCKS4a (TCP CONNECT)."""
        buf = bytearray(initial_chunk)
        header = self._recv_exact_buffered(client_sock, buf, 8)
        ver, cmd, target_port = struct.unpack("!BBH", header[:4])
        ip_bytes = header[4:8]
        if ver != 0x04:
            return None
        _userid = self._recv_until_null_buffered(client_sock, buf)
        if cmd != 0x01:
            client_sock.sendall(b"\x00\x5b\x00\x00\x00\x00\x00\x00")
            return None

        if ip_bytes[:3] == b"\x00\x00\x00" and ip_bytes[3] != 0:
            raw_host = self._recv_until_null_buffered(client_sock, buf)
            target_host = raw_host.decode("utf-8", errors="ignore").strip() or raw_host.decode("latin1", errors="ignore")
        else:
            target_host = socket.inet_ntoa(ip_bytes)

        route_network = getattr(getattr(self, "strategy_engine", None), "_current_network", "default")
        logger.debug("[SOCKS4] %s:%s: разрешение адреса и подключение", target_host, target_port)
        connect_started = time.monotonic()
        target_sock = self._connect_with_recovery(target_host, target_port, route_network)
        logger.debug("[SOCKS4] %s:%s: tcp=%s за %.3f с", target_host, target_port,
                     "connected" if target_sock else "failed", time.monotonic() - connect_started)
        if target_sock and getattr(self, "_stopping", False):
            return target_sock
        if not target_sock:
            try:
                client_sock.sendall(b"\x00\x5b\x00\x00\x00\x00\x00\x00")
            except Exception:
                pass
            return None

        client_sock.sendall(b"\x00\x5a\x00\x00\x00\x00\x00\x00")
        return self._relay_socks_tunnel(
            client_sock, target_sock, target_host, target_port, route_network, leftover=bytes(buf)
        )

    @staticmethod
    def _strip_proxy_connection_header(raw_req: bytes) -> bytes:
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

    @staticmethod
    def _is_replayable_http_request(raw_req: bytes) -> bool:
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

    def _send_http_with_split(self, sock: socket.socket, req: bytes) -> None:
        """Разделяет HTTP-заголовки посередине значения Host без изменения содержимого."""
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        separator = b"\r\n\r\n" if b"\r\n\r\n" in req else (b"\n\n" if b"\n\n" in req else b"")
        head = req.partition(separator)[0] if separator else req
        lower_head = head.lower()
        split_pos = None
        for marker in (b"\r\nhost:", b"\nhost:"):
            idx = lower_head.find(marker)
            if idx != -1:
                val_start = idx + len(marker)
                while val_start < len(head) and head[val_start:val_start + 1] in (b" ", b"\t"):
                    val_start += 1
                val_end = head.find(b"\n", val_start)
                if val_end == -1:
                    val_end = len(head)
                if val_end > val_start and head[val_end - 1:val_end] == b"\r":
                    val_end -= 1
                if val_end - val_start >= 2:
                    split_pos = val_start + (val_end - val_start) // 2
                break
        if split_pos is None:
            split_pos = min(24, len(req) // 2)
        if 0 < split_pos < len(req):
            sock.sendall(req[:split_pos])
            delay = getattr(getattr(self, "config", None), "fragment_delay", 0.001)
            if delay > 0:
                time.sleep(delay)
            sock.sendall(req[split_pos:])
        else:
            sock.sendall(req)

    def _probe_http_response(self, sock: socket.socket, timeout: float) -> Tuple[str, Optional[bytes]]:
        """Ожидает первые байты ответа сервера на HTTP-запрос."""
        deadline = time.monotonic() + max(0.0, timeout)
        while not getattr(self, "_stopping", False):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "silent_drop", None
            try:
                readable, _, errors = select.select([sock], [], [sock], min(0.1, remaining))
            except (OSError, ValueError):
                return "rst", None
            if errors:
                return "rst", None
            if readable:
                try:
                    data = sock.recv(getattr(self, "buffer_size", 65536))
                except OSError:
                    return "rst", None
                if data:
                    return "success", data
                return "eof", None
        return "stopped", None

    def _handle_http_request(self, client_sock: socket.socket, raw_req: bytes, target: str) -> None:
        """Обрабатывает входящий незашифрованный HTTP-запрос (порт 80).
        
        По умолчанию пересылает запрос. Переход на HTTPS для GET/HEAD
        выполняется только при включённой настройке force_https.
        """
        target_sock = None
        try:
            target_host, target_port, path = self._parse_http_target(raw_req, target)
            if not target_host:
                try:
                    client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    client_sock.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                return

            effective_host = target_host
            lower_host = target_host.lower()
            lower_path = path.lower()

            self._check_reload_whitelist()
            wl_lock = getattr(self, "_whitelist_lock", None)
            if wl_lock:
                with wl_lock:
                    wl_domains = getattr(self, "whitelist_domains", set())
            else:
                wl_domains = getattr(self, "whitelist_domains", set())
            is_whitelisted = is_host_in_whitelist(target_host, wl_domains)
            is_tracker = any(t in lower_host for t in ("rutracker", "nnmclub", "rutor", "kinozal", "t-ru.org"))
            is_yt = is_google_or_youtube_host(lower_host)
            if self.config.ncsi_spoof and self._is_ncsi_request(target_host, path):
                resp = self._handle_ncsi_response(target_host, path)
                try:
                    client_sock.sendall(resp)
                    client_sock.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                return

            is_ocsp_or_crl = (
                "ocsp" in lower_host
                or "crl" in lower_host
                or lower_host.endswith(".crl")
                or lower_path.endswith(".crl")
                or "/ocsp" in lower_path
            )

            upgrade_requested = self.config.force_https and raw_req.partition(b' ')[0] in (b'GET', b'HEAD')
            if upgrade_requested and target_port == 80 and not is_ocsp_or_crl and (is_whitelisted or (not is_plain_ip(target_host) and not is_captive_portal_host(target_host))):
                if not path.startswith("/"):
                    path = "/" + path
                host_part = f"[{target_host}]" if (":" in target_host and not target_host.startswith("[")) else target_host
                redirect_target = f"https://{host_part}{path}"
                resp = (
                    f"HTTP/1.1 301 Moved Permanently\r\n"
                    f"Location: {redirect_target}\r\n"
                    f"Content-Length: 0\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("latin1")
                try:
                    client_sock.sendall(resp)
                    client_sock.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                return

            route_network = getattr(getattr(self, "strategy_engine", None), "_current_network", "default")
            req_method = raw_req.partition(b" ")[0].decode("ascii", errors="ignore").upper()
            logger.debug('[HTTP] %s:%s %s: разрешение адреса и подключение', target_host, target_port, req_method)
            connect_started = time.monotonic()
            target_sock = self._connect_target(target_host, target_port)
            logger.debug('[HTTP] %s:%s: tcp=%s за %.3f с', target_host, target_port,
                         'connected' if target_sock else 'failed', time.monotonic() - connect_started)
            if target_sock and getattr(self, "_stopping", False):
                _safe_close_socket(target_sock)
                target_sock = None
                return
            if not target_sock:
                try:
                    client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    client_sock.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                return

            # Преобразуем absolute-form URI в relative path согласно RFC 7230 раздел 5.3.1
            clean_req = raw_req
            if target.startswith("http://"):
                first_crlf = raw_req.find(b"\r\n")
                if first_crlf != -1:
                    first_line_b = raw_req[:first_crlf]
                    rest_b = raw_req[first_crlf:]
                    fl_parts = first_line_b.split(b" ", 2)
                    if len(fl_parts) >= 3:
                        new_fl = fl_parts[0] + b" " + path.encode("latin1", errors="ignore") + b" " + fl_parts[2]
                        clean_req = new_fl + rest_b

            clean_req = self._strip_proxy_connection_header(clean_req)

            # Запросы проверки отзыва сертификатов (OCSP/CRL) отправляем без обфускации Host
            # и без разделения пакета, чтобы не ломать Schannel/CryptoAPI.
            mod_req = clean_req if is_ocsp_or_crl else self._obfuscate_http_request(clean_req, host=target_host)
            strat_used = "http"
            init_resp = None

            cfg = getattr(self, "config", None)
            use_http_fallback = (
                self._is_replayable_http_request(clean_req)
                and bool(getattr(cfg, "http_host_obfuscation", False))
                and type(target_sock) is socket.socket
            )

            if not use_http_fallback:
                target_sock.sendall(mod_req)
            else:
                evidence = getattr(self, "route_evidence", None)
                can_split = (
                    bool(getattr(cfg, "tcp_split", False))
                    and not is_gaming_host(target_host)
                    and not is_ocsp_or_crl
                )
                # Сначала отправляем HTTP/1.1 без разрезания заголовка Host: часть CDN (в т.ч.
                # Cloudflare) стопорит крупные ответы (~30 КБ) на разрезанных HTTP-заголовках.
                # К http_split переходим только при реальном отказе первой попытки.
                strat_used = "http"
                budget_deadline = time.monotonic() + 5.0
                tried_ips: Set[str] = set()
                tried_pairs: Set[Tuple[Optional[str], str]] = set()
                attempt_sock = target_sock
                target_sock = None

                def record_http_fail(ip: Optional[str], strat: str, reason: str, started_at: float) -> None:
                    if ip:
                        self._record_route_failure(target_host, target_port, ip, route_network)
                    if evidence is not None and target_host and ip and strat:
                        now = time.monotonic()
                        out = "response_timeout" if reason == "silent_drop" else "server_error"
                        evidence.record(Observation(
                            RouteKey(route_network, target_host, target_port, ip, strat),
                            uuid.uuid4().hex, "client", out, min(started_at, now), now
                        ))
                    logger.info('[HTTP-повтор] %s:%s ip=%s техника=%s: %s',
                                target_host, target_port, ip, strat, reason)

                for attempt_idx in range(3):
                    if attempt_sock is None or getattr(self, "_stopping", False):
                        break
                    cur_ip = _get_socket_meta(attempt_sock).get("target_ip")
                    if not cur_ip:
                        try:
                            peer = attempt_sock.getpeername()
                            cur_ip = peer[0] if isinstance(peer, tuple) and peer else None
                        except OSError:
                            cur_ip = None
                    if cur_ip:
                        tried_ips.add(cur_ip)
                    tried_pairs.add((cur_ip, strat_used))
                    attempt_started = time.monotonic()
                    status = "send_error"
                    resp = None
                    try:
                        attempt_sock.settimeout(min(2.5, max(0.5, budget_deadline - time.monotonic())))
                        if strat_used == "http_split":
                            self._send_http_with_split(attempt_sock, mod_req)
                        else:
                            attempt_sock.sendall(mod_req)
                        wait_to = min(2.5, float(getattr(self, "timeout", 15)), max(0.2, budget_deadline - time.monotonic()))
                        status, resp = self._probe_http_response(attempt_sock, wait_to)
                    except OSError:
                        status = "rst"

                    if status == "success" and resp:
                        target_sock = attempt_sock
                        init_resp = resp
                        client_sock.sendall(init_resp)
                        break

                    _safe_close_socket(attempt_sock)
                    attempt_sock = None
                    if status == "stopped" or getattr(self, "_stopping", False):
                        return
                    record_http_fail(cur_ip, strat_used, status, attempt_started)

                    if attempt_idx >= 2:
                        break
                    rem = budget_deadline - time.monotonic()
                    if rem <= 0.2:
                        break

                    next_sock = self._connect_target(
                        target_host, target_port, exclude_ip=tried_ips, timeout=min(2.0, rem)
                    )
                    if next_sock is not None:
                        attempt_sock = next_sock
                        strat_used = "http_split" if can_split else "http"
                        continue

                    if can_split and cur_ip:
                        alt_strat = "http" if strat_used == "http_split" else "http_split"
                        if (cur_ip, alt_strat) not in tried_pairs:
                            next_sock = self._connect_target(
                                target_host, target_port, target_ip=cur_ip, timeout=min(1.5, rem)
                            )
                            if next_sock is not None:
                                attempt_sock = next_sock
                                strat_used = alt_strat
                                continue
                    break

                if attempt_sock is not None and target_sock is None:
                    _safe_close_socket(attempt_sock)

                if target_sock is None:
                    if not getattr(self, "_stopping", False):
                        try:
                            client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                            client_sock.shutdown(socket.SHUT_WR)
                        except Exception:
                            pass
                    return

            # Переходим к двунаправленной пересылке трафика
            self._pipe_sockets(
                client_sock,
                target_sock,
                host=effective_host,
                strategy=strat_used,
                got_initial_response=bool(init_resp),
                target_port=target_port,
                route_network=route_network,
                initial_client_request=True,
            )
        finally:
            if target_sock:
                _safe_close_socket(target_sock)

    def _try_direct_connect(self, ip: str, port: int, timeout: float = 2.0) -> Optional[socket.socket]:
        """Быстрое прямое подключение к известному рабочему IP без DNS-запроса."""
        s = None
        try:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            t0 = time.time()
            s.connect((ip, port))
            _set_socket_meta(s, ip, max(0.001, time.time() - t0))
            return s
        except Exception:
            if s:
                _safe_close_socket(s)
            return None

    def flush_stale_caches(self) -> None:
        """Сброс кэша рабочих, мертвых, разрешенных IP и новых подсистем маршрутизации."""
        _DEAD_IP_CACHE.clear()
        _WORKING_IP_CACHE.clear()
        _DNS_CACHE.clear()
        _RESOLVED_IPS_CACHE.clear()
        _SUSPECT_DOH_REFRESH_CACHE.clear()
        with _SINGLE_FLIGHT_LOCK:
            _HOST_RESOLVE_LOCKS.clear()
        health = getattr(self, 'route_health', None)
        if health is not None and hasattr(health, 'clear'):
            health.clear()
        evidence = getattr(self, 'route_evidence', None)
        if evidence is not None and hasattr(evidence, 'clear'):
            evidence.clear()
        recovery = getattr(self, 'route_recovery', None)
        if recovery is not None and hasattr(recovery, 'clear'):
            recovery.clear()
        state = getattr(self, 'route_state', None)
        if state is not None and hasattr(state, 'syn_cooldown'):
            state.syn_cooldown.clear()
        harvester = getattr(self, 'doh_harvester', None)
        if harvester is not None:
            h_cache = getattr(harvester, '_cache', None)
            if h_cache is not None and hasattr(h_cache, 'clear'):
                h_cache.clear()
        failover = getattr(self, 'dns_failover', None)
        if failover is not None:
            for attr in ('cache', '_cache'):
                f_cache = getattr(failover, attr, None)
                if f_cache is not None and hasattr(f_cache, 'clear'):
                    f_cache.clear()
            active_res = getattr(failover, '_active_resolver', None) or getattr(failover, 'primary', None)
            if active_res is not None:
                r_cache = getattr(active_res, 'cache', None)
                if r_cache is not None and hasattr(r_cache, 'clear'):
                    r_cache.clear()

    def _resolved_cache_key(self, host):
        """Адреса из DNS одной сети не переносятся в другую при смене профиля на лету."""
        network = getattr(getattr(self, 'strategy_engine', None), '_current_network', 'default')

        return network, host.lower().rstrip('.')

    def _cloudflare_alternatives(self, network, port, candidates):
        """Узлы Cloudflare из той же /16, что и адреса из DNS: узел другой подсети может не обслуживать домен."""
        prefixes = {ip.rsplit('.', 2)[0] for ip in candidates if ':' not in ip and is_cloudflare_anycast_ip(ip)}
        if not prefixes:
            return []
        pool = [CLOUDFLARE_FALLBACK_EDGE_IP] + self.route_health.proven_ips(network, port)
        return [ip for ip in dict.fromkeys(pool)
                if ip not in candidates and ':' not in ip and is_cloudflare_anycast_ip(ip)
                and ip.rsplit('.', 2)[0] in prefixes]

    def _record_route_failure(self, host, port, ip, network=None):
        if not getattr(self, "route_health", None):
            self.route_health = RouteHealth()
        if network is None:
            network = getattr(getattr(self, "strategy_engine", None), "_current_network", "default")
        self.route_health.record(network, host, port, ip, "suspect")
        recovery = getattr(self, 'route_recovery', None)
        if recovery is not None:
            recovery.reject(network, host, port, ip)

    def _recovery_enabled_for(self, host, port):
        if (getattr(self, 'route_recovery', None) is None or not self.is_running
                or not recovery_tls_port_allowed(host, port) or is_plain_ip(host)
                or _configured_host_ip(host, getattr(self, 'config', None))):
            return False
        if is_discord_network_host(host) or _matches_domain(host, ('discord.media',)):
            return True
        # Область CDN подтверждается свежим DNS этой сети, не именем сайта.
        # Это только допуск пробы: каждый резерв ещё должен пройти проверку TLS.
        entry = _RESOLVED_IPS_CACHE.get(self._resolved_cache_key(host))
        if not isinstance(entry, tuple) or len(entry) != 2:
            return False
        observed, addresses = entry
        if not 0 <= time.time() - observed < 300:
            return False
        for ip in addresses:
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if address.is_global and is_cloudflare_anycast_ip(ip):
                return True
        return False

    def _connect_with_recovery(self, host, port, network):
        """Пробует проверенный резерв до ответа 502, когда обычные TCP-маршруты отказали."""
        sock = self._connect_target(host, port)
        if sock is not None or not self._recovery_enabled_for(host, port):
            return sock
        preferred = self._fixed_strategy(host) or self.strategy_engine.select_strategy(
            host, is_discord=is_discord_host(host))
        recovered = self._discover_tls_route(host, port, preferred, 2.5, expected_network=network)
        if not recovered:
            return None
        ip, _ = recovered
        sock = self._try_direct_connect(ip, port, timeout=1.0)
        if not self.is_running or network != getattr(self.strategy_engine, '_current_network', 'default'):
            if sock is not None:
                _safe_close_socket(sock)
            return None
        if sock is None:
            self._record_route_failure(host, port, ip, network)
        else:
            logger.info('[Восстановление TCP] %s:%s: подключён проверенный резерв %s', host, port, ip)
        return sock

    def _discover_tls_route(self, host, port, preferred, budget, expected_network=None, cancelled=None):
        """После отказа Discord проверяет кандидатов CDN, не изменяя hosts или оценки."""
        recovery = getattr(self, 'route_recovery', None)
        if recovery is None or budget <= 0 or not self._recovery_enabled_for(host, port):
            return None
        network = getattr(self.strategy_engine, '_current_network', 'default')
        if expected_network is not None and network != expected_network:
            return None
        fixed = self._fixed_strategy(host)
        methods = [fixed] if fixed is not None else list(dict.fromkeys([
            preferred, 'direct', 'tcp_split_sni_mid', 'tls_record_frag',
            'combo_tlsrec_tcpsplit', 'tcp_split_sni_start', 'multi_split']))
        methods = [method for method in methods
                   if self.strategy_engine.allowed_strategy(method) == method
                   and hasattr(StrategyExecutor, method)]
        recent = [ip for ip in self.route_health.proven_ips(network, port)
                  if is_cloudflare_anycast_ip(ip) or ip in CDN_RECOVERY_CANDIDATES]
        proven_cdn = [ip for ip in recent if ip in CDN_RECOVERY_CANDIDATES]
        candidates = list(dict.fromkeys(proven_cdn + list(CDN_RECOVERY_CANDIDATES) + recent))[:8]
        evidence = getattr(self, 'route_evidence', None)
        pairs = [(ip, method) for method in methods for ip in candidates
                 if not is_bogon_or_sinkhole_ip(ip)
                 and method not in self.route_health.stalled_strategies(network, host, port, ip)
                 and (evidence is None or method not in evidence.suspect_strategies(network, host, port, ip))]
        if evidence is not None and pairs:
            routes = [RouteKey(network, host, port, ip, method) for ip, method in pairs]
            suggested = evidence.rank(routes)[0]
            summary = evidence.summary(suggested)
            logger.debug(
                '[Выбор по наблюдениям] %s:%s кандидатов=%s рекомендация=%s/%s '
                'основание=%s попыток=%s режим=наблюдение; действующий порядок не изменён',
                host, port, len(routes), suggested.ip, suggested.strategy,
                summary.preference, summary.attempts)
        def stopped():
            return (not self.is_running
                    or network != getattr(self.strategy_engine, '_current_network', 'default')
                    or (cancelled is not None and cancelled()))

        result = recovery.find(network, host, port, pairs, min(2.5, budget), cancelled=stopped)
        if not self.is_running or network != getattr(self.strategy_engine, '_current_network', 'default'):
            return None
        if result:
            logger.info('[Восстановление] %s:%s: TLS-сертификат резервного маршрута %s проверен; '
                        'техника %s, проверка передачи — на клиентском соединении', host, port, *result)
        return result

    def _connect_target(self, host: str, port: int, exclude_ip: Optional[Any] = None, target_ip: Optional[str] = None, timeout: Optional[float] = None) -> Optional[socket.socket]:
        """Устанавливает соединение с целевым сервером с авто-перебором IP, фильтрацией мертвых IP и Happy Eyeballs.
        
        Параметр exclude_ip позволяет ротировать IP при блокировках со стороны ТСПУ.
        """
        ipv6_enabled = getattr(getattr(self, "config", None), "ipv6_mode", "disabled") != "disabled"
        if ":" in host and not ipv6_enabled:
            return None
        if getattr(self, "_stopping", False):
            return None

        def available(ip):
            return (ipv6_enabled or ":" not in str(ip)) and not is_ip_dead(ip)

        t_connect_start = time.time()
        candidate_ips = []
        if target_ip and available(target_ip):
            candidate_ips.append(target_ip)
        excluded_set = set()
        if exclude_ip:
            if isinstance(exclude_ip, (set, list, tuple)):
                excluded_set.update(str(x) for x in exclude_ip)
            else:
                excluded_set.add(str(exclude_ip))

        conn_to = timeout if timeout is not None else min(5.0, float(self.timeout))
        connect_deadline = time.monotonic() + conn_to
        health = getattr(self, 'route_health', None)
        network = getattr(getattr(self, 'strategy_engine', None), '_current_network', 'default')

        def note_attempt(ip):
            if health:
                health.note_attempt(network, host, port, ip)

        manual_ip = _configured_host_ip(host, getattr(self, 'config', None))
        if manual_ip:
            if manual_ip in excluded_set or not available(manual_ip):
                return None
            return self._try_direct_connect(manual_ip, port, timeout=conn_to)

        # 1. Zero-Latency Fast-Path: проверяем кэш известных рабочих IP
        cached_ip = _WORKING_IP_CACHE.get(host)
        if cached_ip and not available(cached_ip):
            _WORKING_IP_CACHE.pop(host, None)
            cached_ip = None
        if cached_ip and health and health.status(network, host, port, cached_ip) != 'progress':
            cached_ip = None
        if cached_ip and cached_ip not in excluded_set and available(cached_ip):
            fast_sock = self._try_direct_connect(cached_ip, port, timeout=min(2.0, conn_to))
            if fast_sock:
                if is_discord_host(host):
                    _RECENT_DISCORD_IPS.set(cached_ip, time.time())
                return fast_sock
            self._record_route_failure(host, port, cached_ip, network)
            _WORKING_IP_CACHE.pop(host, None)

        resolve_key = self._resolved_cache_key(host)

        # 1.1 Zero-Latency RAM-кэш адресов: проверяем _RESOLVED_IPS_CACHE (минуя блокирующий getaddrinfo)
        cached_entry = _RESOLVED_IPS_CACHE.get(resolve_key)
        if cached_entry:
            if isinstance(cached_entry, tuple) and len(cached_entry) == 2:
                c_time, c_ips = cached_entry
                if time.time() - c_time < 300.0:
                    for ip in c_ips:
                        if ip not in candidate_ips and ip not in excluded_set and available(ip):
                            candidate_ips.append(ip)
            elif isinstance(cached_entry, str):
                if cached_entry not in candidate_ips and cached_entry not in excluded_set and available(cached_entry):
                    candidate_ips.append(cached_entry)

        # 2. DNS/DoH резолвинг с Single-Flight блокировкой для исключения лавины параллельных запросов
        if not candidate_ips and not is_plain_ip(host):
            with _get_host_lock(host):
                # Double-check кэш внутри блокировки
                cached_entry = _RESOLVED_IPS_CACHE.get(resolve_key)
                if cached_entry:
                    if isinstance(cached_entry, tuple) and len(cached_entry) == 2:
                        c_time, c_ips = cached_entry
                        if time.time() - c_time < 300.0:
                            for ip in c_ips:
                                if ip not in candidate_ips and ip not in excluded_set and available(ip):
                                    candidate_ips.append(ip)
                    elif isinstance(cached_entry, str):
                        if cached_entry not in candidate_ips and cached_entry not in excluded_set and available(cached_entry):
                            candidate_ips.append(cached_entry)

                # 2.1 Получаем IP-адреса хоста через getaddrinfo (Dual-Stack IPv4 + IPv6)
                if not candidate_ips:
                    try:
                        dns_wait = min(2.0, max(0.25, connect_deadline - time.monotonic()))
                        addr_infos = _resolve_system_dns(host, port, dns_wait)
                        v4_ips = []
                        v6_ips = []
                        for ai in addr_infos:
                            ip_addr = ai[4][0]
                            if ip_addr not in candidate_ips and ip_addr not in excluded_set and not is_bogon_or_sinkhole_ip(ip_addr):
                                if ai[0] == socket.AF_INET:
                                    if ip_addr not in v4_ips:
                                        v4_ips.append(ip_addr)
                                elif ai[0] == socket.AF_INET6 and ipv6_enabled:
                                    if ip_addr not in v6_ips:
                                        v6_ips.append(ip_addr)
                        # В РФ на мобильном интернете IPv4 основной, IPv6 дополнительный
                        for ip in v4_ips:
                            if ip not in candidate_ips and not is_bogon_or_sinkhole_ip(ip):
                                candidate_ips.append(ip)
                        for ip in v6_ips:
                            if ip not in candidate_ips and not is_bogon_or_sinkhole_ip(ip):
                                candidate_ips.append(ip)
                        candidate_ips = [ip for ip in candidate_ips if not is_bogon_or_sinkhole_ip(ip)]
                    except Exception:
                        pass

                # 2.2 Проверка whitelist
                self._check_reload_whitelist()
                wl_lock = getattr(self, "_whitelist_lock", None)
                if wl_lock:
                    with wl_lock:
                        wl = getattr(self, "whitelist_domains", set())
                else:
                    wl = getattr(self, "whitelist_domains", set())
                is_whitelisted = is_host_in_whitelist(host, wl) and not is_googlevideo_host(host)

                # 2.3 DoH / Failover DNS:
                # Если candidate_ips уже имеет валидные IP (из кэша или getaddrinfo),
                # НЕ выполняем синхронный DoH для предотвращения сетевой лавины (особенно для Discord CDN).
                # Исключение: для заблокированных доменов из whitelist (кроме Discord) или при отсутствии IP / кастомном DNS
                # запрашиваем также DoH. Валидные системные ответы сохраняются;
                # приоритет DoH задаёт явная настройка пользовательского DNS.
                need_doh = False
                has_custom_dns = getattr(getattr(self, "config", None), "enable_custom_dns", False)
                if not candidate_ips or has_custom_dns or host in _DNS_CACHE:
                    need_doh = True
                elif is_whitelisted and not is_discord_network_host(host):
                    need_doh = True

                if need_doh:
                    doh_resolved = []
                    if self.doh_harvester:
                        try:
                            harvested = self.doh_harvester.harvest(host)
                            for hip in (harvested or []):
                                if hip not in doh_resolved and hip not in excluded_set and available(hip) and not is_bogon_or_sinkhole_ip(hip):
                                    doh_resolved.append(hip)
                        except Exception:
                            pass
                    if not doh_resolved and self.dns_failover:
                        try:
                            failover_ips = self.dns_failover.resolve(host)
                            for fip in (failover_ips or []):
                                if fip not in doh_resolved and fip not in excluded_set and available(fip) and not is_bogon_or_sinkhole_ip(fip):
                                    doh_resolved.append(fip)
                            if failover_ips:
                                valid_fips = [ip for ip in failover_ips if not is_bogon_or_sinkhole_ip(ip)]
                                if valid_fips:
                                    _DNS_CACHE.set(host.lower().strip("."), valid_fips[0])
                        except Exception:
                            pass

                    if doh_resolved and host.lower().strip(".") not in _DNS_CACHE:
                        _DNS_CACHE.set(host.lower().strip("."), doh_resolved[0])

                    if doh_resolved:
                        if has_custom_dns:
                            # Пользователь явно выбрал DNS; его ответы имеют начальный приоритет.
                            candidate_ips = doh_resolved + [ip for ip in candidate_ips if ip not in doh_resolved]
                        else:
                            for hip in doh_resolved:
                                if hip not in candidate_ips:
                                    candidate_ips.append(hip)

                    if not candidate_ips:
                        fallback_ip = resolve_fallback_dns(host, self.config)
                        if fallback_ip:
                            flattened = []
                            if isinstance(fallback_ip, (list, tuple)):
                                for item in fallback_ip:
                                    if isinstance(item, (list, tuple)):
                                        flattened.extend(str(x) for x in item if isinstance(x, str))
                                    elif isinstance(item, str):
                                        flattened.append(item)
                            elif isinstance(fallback_ip, str):
                                flattened.append(fallback_ip)
                            for fip in flattened:
                                if fip not in candidate_ips and fip not in excluded_set and available(fip) and not is_bogon_or_sinkhole_ip(fip):
                                    candidate_ips.append(fip)

                if candidate_ips:
                    _RESOLVED_IPS_CACHE.set(resolve_key, (time.time(), list(candidate_ips)))

        if getattr(self, "_stopping", False):
            return None

        # 2.4 Добор альтернативных IP через DoH, когда все кэшированные адреса стали suspect
        doh_harvester = getattr(self, "doh_harvester", None)
        dns_failover = getattr(self, "dns_failover", None)
        all_cached_suspect = (
            bool(candidate_ips)
            and not target_ip
            and not is_plain_ip(host)
            and health is not None
            and (doh_harvester is not None or dns_failover is not None)
            and all(health.status(network, host, port, ip) == 'suspect' for ip in candidate_ips)
        )
        if all_cached_suspect and _SUSPECT_DOH_REFRESH_CACHE.get(resolve_key) is None:
            with _get_host_lock(host):
                if _SUSPECT_DOH_REFRESH_CACHE.get(resolve_key) is None:
                    _SUSPECT_DOH_REFRESH_CACHE.set(resolve_key, time.time())
                    extra_ips = []
                    if doh_harvester is not None:
                        try:
                            for hip in (doh_harvester.harvest(host) or []):
                                if (hip and hip not in candidate_ips and hip not in extra_ips
                                        and hip not in excluded_set and available(hip)
                                        and not is_bogon_or_sinkhole_ip(hip)):
                                    extra_ips.append(hip)
                        except Exception:
                            pass
                    if not extra_ips and dns_failover is not None:
                        try:
                            for fip in (dns_failover.resolve(host) or []):
                                if (fip and fip not in candidate_ips and fip not in extra_ips
                                        and fip not in excluded_set and available(fip)
                                        and not is_bogon_or_sinkhole_ip(fip)):
                                    extra_ips.append(fip)
                        except Exception:
                            pass
                    if extra_ips:
                        candidate_ips.extend(extra_ips)
                        _RESOLVED_IPS_CACHE.set(resolve_key, (time.time(), list(candidate_ips)))

        # 4. Фильтруем заведомо мёртвые / сбрасывающие IP и исключенные адреса
        raw_candidates = [ip for ip in candidate_ips if (ipv6_enabled or ":" not in ip) and not is_bogon_or_sinkhole_ip(ip)]
        candidate_ips = [ip for ip in candidate_ips if available(ip) and ip not in excluded_set and not is_bogon_or_sinkhole_ip(ip)]

        if is_googlevideo_host(host) and not is_plain_ip(host):
            # Шарды *.googlevideo.com не являются произвольным Anycast: подстановка чужих IP
            # приводит к HTTP 404 Bandaid Misdirected Traffic Server вместо чистого отказа.
            pass
        elif is_google_or_youtube_host(host) and not is_plain_ip(host):
            healthy_yt_anycast = [ip for ip in YOUTUBE_WEB_ANYCAST_IPS if ip not in excluded_set and available(ip)]
            for a_ip in healthy_yt_anycast:
                if a_ip not in candidate_ips:
                    candidate_ips.append(a_ip)

        h_disc = str(host).lower().strip() if host else ""
        if h_disc.startswith("[") and "]" in h_disc:
            h_disc = h_disc[1:h_disc.find("]")]
        elif ":" in h_disc:
            h_disc = h_disc.split(":")[0]
        h_disc = h_disc.rstrip(".")

        is_net_discord = is_discord_network_host(h_disc)
        is_core_discord = (
            h_disc in ("discord.com", "gateway.discord.gg")
            or h_disc.endswith(".discord.com")
            or h_disc.endswith(".discord.gg")
        ) and not h_disc.endswith(".discord.media")
        is_media_dc = is_discord_media_host(h_disc)
        is_discord_media_target = is_media_dc and (
            "discord" in h_disc or h_disc.endswith(".discordapp.com") or h_disc.endswith(".discordapp.net") or h_disc.endswith(".discordcdn.com")
        )

        # NXDOMAIN Trap: несуществующие поддомены не должны подменять DNS на Anycast IP Cloudflare.
        # Если DNS/DoH не вернул адресов для домена, разрешаем Anycast-пул только для известных базовых хостов Discord.
        KNOWN_DISCORD_ANYCAST_DOMAINS = (
            "discord.com", "www.discord.com", "gateway.discord.gg",
            "cdn.discordapp.com", "media.discordapp.net", "attachments.discord.net"
        )
        if (is_net_discord or is_discord_media_target) and not raw_candidates and not is_plain_ip(host):
            if not (h_disc in KNOWN_DISCORD_ANYCAST_DOMAINS or h_disc.startswith("images-ext-") or "attachments" in h_disc):
                return None

        target_discord_pool = []
        if (is_net_discord or is_discord_media_target) and not is_plain_ip(host):
            if "gateway" in h_disc or h_disc.endswith(".discord.gg") or h_disc == "discord.gg":
                target_discord_pool = [ip for ip in DISCORD_CORE_ANYCAST_IPS if ip.endswith(".234")]
            elif h_disc.endswith("cdn.discordapp.com") or h_disc == "cdn.discordapp.com":
                target_discord_pool = DISCORD_CDN_ANYCAST_IPS
            elif "media" in h_disc or "images-ext" in h_disc or "attachments" in h_disc or is_discord_media_target:
                target_discord_pool = DISCORD_MEDIA_ANYCAST_IPS
            elif is_core_discord or h_disc in ("discord.com", "www.discord.com"):
                target_discord_pool = [
                    "162.159.136.232", "162.159.137.232", "162.159.138.232",
                    "162.159.128.233", "162.159.129.233", "162.159.130.233"
                ]
            else:
                target_discord_pool = DISCORD_CLOUDFLARE_ANYCAST_IPS

            fallback_candidates = [
                ip for ip in target_discord_pool
                if ip not in excluded_set and available(ip)
            ]
            # Список узлов — резервная подсказка, а не доказательство работоспособности.
            # Сначала адреса DNS; выше их может поставить только наблюдение о передаче.
            candidate_ips += [ip for ip in fallback_candidates if ip not in candidate_ips]

        if not candidate_ips:
            if is_googlevideo_host(host) and not is_plain_ip(host):
                service_pool = []
            elif is_google_or_youtube_host(host) and not is_plain_ip(host):
                service_pool = list(YOUTUBE_WEB_ANYCAST_IPS)
            elif (is_net_discord or is_discord_media_target) and not is_plain_ip(host):
                service_pool = list(target_discord_pool)
            else:
                service_pool = []
            potential = [
                ip for ip in (list(dict.fromkeys(service_pool + raw_candidates)) if service_pool else raw_candidates)
                if ip not in excluded_set and not is_bogon_or_sinkhole_ip(ip)
            ]
            if potential:
                now = time.time()
                for ip in potential:
                    d_until = _DEAD_IP_CACHE.get(ip)
                    if d_until is not None and now >= d_until:
                        _DEAD_IP_CACHE.pop(ip, None)
                alive_now = [ip for ip in potential if available(ip)]
                if alive_now:
                    candidate_ips = alive_now
                elif service_pool:
                    # Для ключевых сервисов (Discord/YouTube Anycast): предотвращаем Deadlock / 502 Bad Gateway
                    # Оживляем наименее недавний сбой (с наименьшим dead_until / старейший бан)
                    potential.sort(key=lambda ip: _DEAD_IP_CACHE.get(ip) or 0)
                    best_ip = potential[0]
                    _DEAD_IP_CACHE.pop(best_ip, None)
                    candidate_ips = [best_ip]
                    if len(potential) > 1:
                        second_ip = potential[1]
                        _DEAD_IP_CACHE.pop(second_ip, None)
                        candidate_ips.append(second_ip)
                else:
                    return None
            elif not is_googlevideo_host(host) and host not in excluded_set and not is_bogon_or_sinkhole_ip(host):
                candidate_ips.append(host)
            else:
                return None

        # Cloudflare обслуживает домен и на других узлах своей сети, а ТСПУ обрывает передачу
        # лишь на части адресов: при зависании адресов из DNS пробуем узлы той же /16,
        # через которые в этой сети уже прошли данные.
        if health and not is_plain_ip(host):
            candidate_ips += [ip for ip in self._cloudflare_alternatives(network, port, candidate_ips)
                              if ip not in excluded_set and available(ip)]

        # Передача данных важнее доступности TCP и начального приоритета Anycast.
        recovery = getattr(self, 'route_recovery', None)
        hint = recovery.get(network, host, port) if recovery is not None else None
        if (not hint and not target_ip and health and recovery is not None
                and self._recovery_enabled_for(host, port)
                and any(health.status(network, host, port, ip) == 'suspect' for ip in candidate_ips)
                and not any(health.status(network, host, port, ip) == 'progress' for ip in candidate_ips)):
            # Следующий запрос не должен обгонять фоновый поиск после обрыва.
            # Ожидание входит в бюджет подключения; данные клиента не повторяются.
            remaining = max(0.0, connect_deadline - time.monotonic())
            preferred = self._fixed_strategy(host) or self.strategy_engine.select_strategy(
                host, is_discord=is_discord_host(host))
            self._discover_tls_route(host, port, preferred, min(2.5, remaining),
                                     expected_network=network)
            if not self.is_running or network != getattr(self.strategy_engine, '_current_network', 'default'):
                return None
            hint = recovery.get(network, host, port)
            conn_to = min(conn_to, max(0.0, connect_deadline - time.monotonic()))
            if conn_to <= 0:
                return None
        usable_hint = bool(hint and hint[0] not in excluded_set and available(hint[0]))
        if usable_hint:
            candidate_ips = [hint[0]] + [ip for ip in candidate_ips if ip != hint[0]]
        if health:
            candidate_ips = health.rank(network, host, port, candidate_ips)
            if usable_hint:
                # Новая проверенная техника может восстановить ранее подозрительный IP.
                # Проба не заменяет наблюдаемую передачу и не меняет её оценку.
                proven = [ip for ip in candidate_ips if health.status(network, host, port, ip) == 'progress']
                candidate_ips = list(dict.fromkeys(proven + [hint[0]] + candidate_ips))

        if getattr(self, "_stopping", False):
            return None

        remaining_after_dns = connect_deadline - time.monotonic()
        if remaining_after_dns <= 0:
            conn_to = min(conn_to, 1.0)
        else:
            conn_to = min(conn_to, max(0.5, remaining_after_dns))

        # 5. Если кандидат всего один - прямое подключение
        if len(candidate_ips) == 1:
            primary_ip = candidate_ips[0]
            note_attempt(primary_ip)
            s = None
            has_doh = not is_plain_ip(host) and bool(self.dns_failover or self.doh_harvester or getattr(getattr(self, "config", None), "enable_custom_dns", False))
            primary_to = min(1.5, conn_to) if has_doh else conn_to
            try:
                family = socket.AF_INET6 if ":" in primary_ip else socket.AF_INET
                s = socket.socket(family, socket.SOCK_STREAM)
                s.settimeout(primary_to)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                t_conn = time.time()
                s.connect((primary_ip, port))
                resolved_primary_ip = _peer_ip_or_fallback(s, primary_ip)
                _set_socket_meta(s, resolved_primary_ip, max(0.001, time.time() - t_conn))
                if is_discord_host(host):
                    _RECENT_DISCORD_IPS.set(resolved_primary_ip, time.time())
                return s
            except Exception:
                if s:
                    _safe_close_socket(s)
                self._record_route_failure(host, port, primary_ip, network)
                _WORKING_IP_CACHE.pop(host, None)

                # Немедленный DoH Failover на случай мертвого / отравленного IP (local hosts, DNS poisoning)
                doh_candidates = []
                if self.dns_failover:
                    try:
                        resolved = self.dns_failover.resolve(host)
                        for dip in (resolved or []):
                            if dip and dip != primary_ip and dip not in excluded_set and available(dip) and not is_bogon_or_sinkhole_ip(dip):
                                if dip not in doh_candidates:
                                    doh_candidates.append(dip)
                    except Exception:
                        pass
                if self.doh_harvester:
                    try:
                        harvested = self.doh_harvester.harvest(host)
                        for hip in (harvested or []):
                            if hip and hip != primary_ip and hip not in excluded_set and available(hip) and not is_bogon_or_sinkhole_ip(hip):
                                if hip not in doh_candidates:
                                    doh_candidates.append(hip)
                    except Exception:
                        pass

                if doh_candidates:
                    for dip in doh_candidates:
                        note_attempt(dip)
                        s_doh = None
                        try:
                            f_doh = socket.AF_INET6 if ":" in dip else socket.AF_INET
                            s_doh = socket.socket(f_doh, socket.SOCK_STREAM)
                            s_doh.settimeout(min(2.5, conn_to))
                            s_doh.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                            s_doh.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                            t_conn2 = time.time()
                            s_doh.connect((dip, port))
                            _set_socket_meta(s_doh, dip, max(0.001, time.time() - t_conn2))
                            if is_discord_host(host):
                                _RECENT_DISCORD_IPS.set(dip, time.time())
                            _DNS_CACHE.set(host.lower().strip("."), dip)
                            return s_doh
                        except Exception:
                            if s_doh:
                                _safe_close_socket(s_doh)
                            self._record_route_failure(host, port, dip, network)

                # Резервная попытка через fallback DNS перед отказом
                fallback_ip = resolve_fallback_dns(host, self.config)
                if fallback_ip:
                    if isinstance(fallback_ip, (list, tuple)):
                        fallback_ip = fallback_ip[0] if fallback_ip else None
                    if fallback_ip and fallback_ip != primary_ip and fallback_ip not in excluded_set and available(fallback_ip):
                        note_attempt(fallback_ip)
                        s2 = None
                        try:
                            family2 = socket.AF_INET6 if ":" in fallback_ip else socket.AF_INET
                            s2 = socket.socket(family2, socket.SOCK_STREAM)
                            s2.settimeout(conn_to)
                            s2.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                            s2.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                            t_conn = time.time()
                            s2.connect((fallback_ip, port))
                            _set_socket_meta(s2, fallback_ip, max(0.001, time.time() - t_conn))
                            if is_discord_host(host):
                                _RECENT_DISCORD_IPS.set(fallback_ip, time.time())
                            return s2
                        except Exception:
                            if s2:
                                _safe_close_socket(s2)
                            self._record_route_failure(host, port, fallback_ip, network)
                return None

        # 6. Happy Eyeballs (RFC 8305): каскадный опрос нескольких IP с задержкой 120 мс
        connecting = {}
        stagger_delay = 0.12
        end_time = time.time() + conn_to

        for i, target_ip in enumerate(candidate_ips):
            note_attempt(target_ip)
            s = None
            try:
                family = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
                s = socket.socket(family, socket.SOCK_STREAM)
                s.setblocking(False)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                t_conn = time.time()
                err = s.connect_ex((target_ip, port))
                if err == 0:
                    s.setblocking(True)
                    s.settimeout(self.timeout)
                    resolved_target_ip = _peer_ip_or_fallback(s, target_ip)
                    _set_socket_meta(s, resolved_target_ip, max(0.001, time.time() - t_conn))
                    if is_discord_host(host):
                        _RECENT_DISCORD_IPS.set(resolved_target_ip, time.time())
                    for other in connecting:
                        try:
                            other.close()
                        except Exception:
                            pass
                    return s
                elif err in (10035, 115, 11):  # WSAEWOULDBLOCK, EINPROGRESS, EAGAIN
                    connecting[s] = (target_ip, t_conn)
                else:
                    # Немедленный отказ (WSAECONNREFUSED 10061, WSAENETUNREACH и др.)
                    self._record_route_failure(host, port, target_ip, network)
                    try:
                        s.close()
                    except Exception:
                        pass
                    continue
            except Exception:
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
                continue

            wait_time = stagger_delay if i < len(candidate_ips) - 1 else max(0.1, end_time - time.time())
            try:
                _, writable, exceptional = select.select([], list(connecting.keys()), list(connecting.keys()), max(0.01, wait_time))
            except Exception:
                writable, exceptional = [], []

            for es in exceptional:
                info = connecting.pop(es, None)
                failed_ip = info[0] if isinstance(info, tuple) else info
                if failed_ip:
                    self._record_route_failure(host, port, failed_ip, network)
                try:
                    es.close()
                except Exception:
                    pass

            for ws in writable:
                try:
                    sock_err = ws.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                except Exception:
                    sock_err = 1
                if sock_err == 0:
                    ws.setblocking(True)
                    ws.settimeout(self.timeout)
                    try:
                        ws.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except Exception:
                        pass
                    info = connecting.get(ws)
                    if info and isinstance(info, tuple):
                        win_ip = info[0]
                        t_c = info[1]
                    else:
                        try:
                            win_ip = ws.getpeername()[0]
                        except Exception:
                            win_ip = target_ip
                        t_c = t_connect_start
                    _set_socket_meta(ws, win_ip, max(0.001, time.time() - t_c))
                    if is_discord_host(host):
                        _RECENT_DISCORD_IPS.set(win_ip, time.time())
                    for other in list(connecting.keys()):
                        if other is not ws:
                            try:
                                other.close()
                            except Exception:
                                pass
                    return ws
                else:
                    failed_info = connecting.pop(ws, None)
                    failed_ip = failed_info[0] if isinstance(failed_info, tuple) else failed_info
                    if failed_ip:
                        self._record_route_failure(host, port, failed_ip, network)
                        if _WORKING_IP_CACHE.get(host) == failed_ip:
                            _WORKING_IP_CACHE.pop(host, None)
                    try:
                        ws.close()
                    except Exception:
                        pass

        # Ожидание оставшихся соединений
        while connecting and time.time() < end_time:
            rem = max(0.01, end_time - time.time())
            try:
                _, writable, _ = select.select([], list(connecting.keys()), [], rem)
            except Exception:
                break
            for ws in writable:
                try:
                    sock_err = ws.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                except Exception:
                    sock_err = 1
                if sock_err == 0:
                    ws.setblocking(True)
                    ws.settimeout(self.timeout)
                    try:
                        ws.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except Exception:
                        pass
                    info = connecting.get(ws)
                    if info and isinstance(info, tuple):
                        win_ip = info[0]
                        t_c = info[1]
                    else:
                        try:
                            win_ip = ws.getpeername()[0]
                        except Exception:
                            win_ip = host
                        t_c = t_connect_start
                    _set_socket_meta(ws, win_ip, max(0.001, time.time() - t_c))
                    if is_discord_host(host):
                        _RECENT_DISCORD_IPS.set(win_ip, time.time())
                    for other in list(connecting.keys()):
                        if other is not ws:
                            try:
                                other.close()
                            except Exception:
                                pass
                    return ws
                else:
                    failed_info = connecting.pop(ws, None)
                    failed_ip = failed_info[0] if isinstance(failed_info, tuple) else failed_info
                    if failed_ip:
                        self._record_route_failure(host, port, failed_ip, network)
                        if _WORKING_IP_CACHE.get(host) == failed_ip:
                            _WORKING_IP_CACHE.pop(host, None)
                    try:
                        ws.close()
                    except Exception:
                        pass

        for s in connecting:
            try:
                s.close()
            except Exception:
                pass

        # Если все candidate_ips провалились, пробуем DoH Failover перед окончательным отказом
        doh_candidates = []
        if self.dns_failover:
            try:
                resolved = self.dns_failover.resolve(host)
                for dip in (resolved or []):
                    if dip and dip not in candidate_ips and dip not in excluded_set and available(dip) and not is_bogon_or_sinkhole_ip(dip):
                        if dip not in doh_candidates:
                            doh_candidates.append(dip)
            except Exception:
                pass
        if self.doh_harvester:
            try:
                harvested = self.doh_harvester.harvest(host)
                for hip in (harvested or []):
                    if hip and hip not in candidate_ips and hip not in excluded_set and available(hip) and not is_bogon_or_sinkhole_ip(hip):
                        if hip not in doh_candidates:
                            doh_candidates.append(hip)
            except Exception:
                pass

        for dip in doh_candidates:
            note_attempt(dip)
            s_doh = None
            try:
                family_doh = socket.AF_INET6 if ":" in dip else socket.AF_INET
                s_doh = socket.socket(family_doh, socket.SOCK_STREAM)
                s_doh.settimeout(min(2.5, conn_to))
                s_doh.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s_doh.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                t_conn2 = time.time()
                s_doh.connect((dip, port))
                _set_socket_meta(s_doh, dip, max(0.001, time.time() - t_conn2))
                if is_discord_host(host):
                    _RECENT_DISCORD_IPS.set(dip, time.time())
                _DNS_CACHE.set(host.lower().strip("."), dip)
                return s_doh
            except Exception:
                if s_doh:
                    _safe_close_socket(s_doh)
                self._record_route_failure(host, port, dip, network)

        return None

    def _safe_execute_strategy(self, strategy: str, sock: socket.socket, data: bytes, host: Optional[str] = None) -> bool:
        """Безопасное применение стратегии обхода DPI к сокету с перехватом возможных сетевых ошибок."""
        try:
            if strategy == "direct":
                sock.sendall(data)
                return True
            execute_strategy(strategy, sock, data, delay=self.config.fragment_delay)
            return True
        except (socket.error, OSError, ConnectionResetError) as e:
            logger.debug(f"Ошибка при выполнении стратегии {strategy}: {e}")
            return False

    def _probe_socket_response(self, sock: socket.socket, t_send: float, base_rtt: float, strat: str, probe_timeout: Optional[float] = None) -> Tuple[str, Optional[bytes], float]:
        """Опрашивает сокет на предмет ответа сервера или сброса ТСПУ.
        
        Возвращает кортеж: (статус, данные_ответа, задержка_мс).
        Статусы: 'success', 'rst_fast', 'rst_server', 'silent_drop', 'error'.
        """
        if probe_timeout is None:
            probe_timeout = min(1.8, max(0.60, base_rtt * 3.5))
        try:
            readable, _, exceptional = select.select([sock], [], [sock], probe_timeout)
        except Exception:
            readable, exceptional = [], [sock]

        delta = time.time() - t_send
        delta_ms = delta * 1000.0

        if exceptional:
            if delta < base_rtt * 0.4 or delta < 0.015:
                return "rst_fast", None, delta_ms
            return "rst_server", None, delta_ms

        if readable:
            try:
                resp = sock.recv(self.buffer_size)
            except (ConnectionResetError, socket.error):
                resp = b""

            if resp:
                if resp[0] == 0x15:
                    # TLS Alert (handshake failure / protocol error от сервера или инъекция ТСПУ)
                    return "rst_server", None, delta_ms
                if resp.startswith((b"HTTP/1.1 4", b"HTTP/1.0 4", b"HTTP/1.1 5", b"HTTP/1.0 5", b"HTTP/1.1 3", b"HTTP/1.0 3")):
                    # Инъекция plain text HTTP заглушки блокировки провайдером
                    return "rst_server", None, delta_ms
                return "success", resp, delta_ms
            else:
                if delta < base_rtt * 0.5 or delta < 0.020:
                    return "rst_fast", None, delta_ms
                return "rst_server", None, delta_ms

        return "silent_drop", None, delta_ms

    def _fixed_strategy(self, host):
        """Стратегия, которую не меняют ни обучение, ни Fast-Fallback; None — выбор адаптивный."""
        config = getattr(self, "config", None)
        if config is None:
            return None
        is_discord = is_discord_host(host)
        is_youtube = is_google_or_youtube_host(host.lower())
        if config.only_target_domains and not (is_discord or is_youtube):
            with self._whitelist_lock:
                if not is_host_in_whitelist(host, self.whitelist_domains):
                    return "direct"
        override = self.strategy_engine.get_user_override(host)
        if override:
            return self.strategy_engine.allowed_strategy(override)
        if not config.auto_strategy:
            return self.strategy_engine.allowed_strategy(config.default_strategy)
        return None

    def _strategy_after_stall(self, host, port, ip, selected, excluded=()):
        """После зависания пробует иную технику только для этой сети, сайта и IP."""
        health = getattr(self, 'route_health', None)
        if health is None or self._fixed_strategy(host) is not None:
            return selected
        if self.strategy_engine.get_user_override(host):
            return selected
        network = getattr(self.strategy_engine, '_current_network', 'default')
        stalled = health.stalled_strategies(network, host, port, ip)
        evidence = getattr(self, 'route_evidence', None)
        if evidence is not None:
            stalled |= evidence.suspect_strategies(network, host, port, ip)
        avoid = stalled | set(excluded)
        for candidate in health.progressing_strategies(network, host, port, ip):
            if candidate not in avoid and self.strategy_engine.allowed_strategy(candidate) == candidate:
                return candidate
        recovery = getattr(self, 'route_recovery', None)
        hint = recovery.get(network, host, port) if recovery is not None else None
        if (hint and hint[0] == ip and hint[1] not in avoid
                and self.strategy_engine.allowed_strategy(hint[1]) == hint[1]):
            return hint[1]
        if selected not in avoid:
            return selected
        with self._whitelist_lock:
            whitelisted = is_host_in_whitelist(host, self.whitelist_domains)
        alternative = self.strategy_engine.get_fallback_strategy(
            host, failed_strategy=selected, failed_strategies=avoid, ip=ip,
            is_youtube=is_google_or_youtube_host(host), is_discord=is_discord_host(host),
            is_whitelisted=whitelisted, is_tspu=False)
        alternative = self.strategy_engine.allowed_strategy(alternative)
        if alternative != selected:
            logger.info('[Передача] %s:%s: после зависания %s пробуем %s', host, port, selected, alternative)
        return alternative

    def _send_tls_client_hello_with_bypass(
        self,
        target_sock: socket.socket,
        data: bytes,
        target_host: str,
        ip: Optional[str] = None,
        target_port: int = 443
    ) -> Tuple[str, str]:
        """Отправляет TLS ClientHello с использованием комбинации техник DPI bypass.
        
        Возвращает (использованная_стратегия, эффективный_хост).
        """
        if not is_tls_client_hello(data):
            target_sock.sendall(data)
            return "direct", target_host

        sni_info = parse_sni(data)
        sni_name = sni_info[0] if sni_info else target_host

        lower_host = target_host.lower()
        lower_sni = sni_name.lower()

        self._check_reload_whitelist()
        with self._whitelist_lock:
            wl = self.whitelist_domains
            is_whitelisted = is_host_in_whitelist(sni_name, wl) or is_host_in_whitelist(target_host, wl)

        with self._logged_whitelisted_lock:
            if is_whitelisted and sni_name not in self._logged_whitelisted:
                if len(self._logged_whitelisted) > 256:
                    self._logged_whitelisted.clear()
                self._logged_whitelisted.add(sni_name)
                logger.info(f"[+] DPI Bypass активирован: {sni_name} (найден в {self.config.whitelist_file})")

        is_discord = is_discord_host(sni_name) or is_discord_host(target_host)
        is_youtube = is_google_or_youtube_host(lower_host) or is_google_or_youtube_host(lower_sni)

        fixed = self._fixed_strategy(sni_name)
        if fixed is not None:
            self._safe_execute_strategy(fixed, target_sock, data, host=sni_name)
            return fixed, sni_name

        # Тандем с zapret/zapret2: первая попытка без десинка Flowery для ВСЕХ доменов,
        # чтобы не ломать детектор tls_client_hello в winws2 двойным десинком.
        # Если zapret сайт не пробил, Fast-Fallback переходит к user-space обходу Flowery.
        try:
            winws_tcp = bool(is_winws_tcp_filtering_active(strict=True))
        except Exception:
            winws_tcp = False
        prev_winws = getattr(self, "_last_winws_tcp_active", None)
        if prev_winws is True and not winws_tcp:
            self._winws_fallback_active = True
            vh_active = None
            try:
                vh_active = get_active_voice_helper()
            except Exception:
                vh_active = None
            if bool(getattr(vh_active, "_reloading", False)):
                logger.info(
                    "[Режим] Плановый перезапуск winws2 TCP — временное переключение на user-space стратегии (combo_tlsrec_tcpsplit)"
                )
            else:
                logger.warning(
                    "[Режим] Пакетный движок winws2 TCP стал недоступен — "
                    "переключение на user-space стратегии (combo_tlsrec_tcpsplit)"
                )
        elif prev_winws is False and winws_tcp:
            self._winws_fallback_active = False
            logger.info("[Режим] Пакетный движок winws2 TCP снова активен")
        self._last_winws_tcp_active = winws_tcp
        if winws_tcp:
            target_sock.sendall(data)
            return "direct", sni_name

        # Движок адаптивных стратегий (Thompson Sampling в стиле Nova)
        # Для игр и Telegram начинаем без фрагментации, пока нет наблюдений.
        # После сбоя они участвуют в том же адаптивном выборе, что и остальные TLS-хосты.
        if ((is_gaming_host(sni_name) or is_telegram_host(sni_name))
                and not self.strategy_engine.get_scores_for_key(sni_name, ip)):
            strategy = "direct"
        else:
            strategy = self.strategy_engine.select_strategy(
                sni_name,
                is_youtube=is_youtube,
                is_discord=is_discord,
                ip=ip,
                is_whitelisted=is_whitelisted
            )
            if (
                getattr(self, "_winws_fallback_active", False)
                and strategy == "direct"
                and (is_whitelisted or is_youtube or is_discord)
                and not (is_gaming_host(sni_name) or is_telegram_host(sni_name))
            ):
                strategy = self.strategy_engine.allowed_strategy("combo_tlsrec_tcpsplit")
        strategy = self._strategy_after_stall(sni_name, target_port, ip, strategy)
        self._safe_execute_strategy(strategy, target_sock, data, host=sni_name)
        return strategy, sni_name

    @staticmethod
    def _tls_probe_timeout(rtt, budget):
        return max(0.0, min(budget, max(1.2, min(3.0, rtt * 4.0 + 0.5))))

    def _continue_tls_selection(self, client, target_host, host, port, data,
                                network, candidates, preferred, deadline):
        """Продолжает подбор до первого ответа, не повторяя данные приложения."""
        failure = (None, preferred, host, None)
        if not is_replayable_client_hello(data):
            return failure

        def active():
            if (time.monotonic() >= deadline or not self.is_running
                    or network != getattr(self.strategy_engine, '_current_network', 'default')):
                return False
            try:
                ready, _, errors = select.select([client], [], [client], 0)
                # EOF, отмена или новые байты (возможный 0-RTT): больше не повторяем.
                return not ready and not errors
            except (OSError, ValueError):
                return False

        tried = set()
        direct_tries: Dict[str, int] = {}
        fixed = self._fixed_strategy(host)
        try:
            winws_tcp_active = bool(is_winws_tcp_filtering_active(strict=True))
        except Exception:
            winws_tcp_active = False
        # При активном winws2 даём до 3 попыток direct на IP, чтобы flowery_circular (fails=2)
        # успел переключить слот наживую без двойного user-space десинка.
        max_winws_direct_tries = 3 if (winws_tcp_active and fixed is None) else 1
        ipv6 = getattr(getattr(self, 'config', None), 'ipv6_mode', 'disabled') != 'disabled'
        candidates = list(dict.fromkeys(ip for ip in candidates if ip and (ipv6 or ':' not in ip)))
        next_recovery = 0.0
        for attempt in range(16):
            if not active():
                break
            chosen = None
            if time.monotonic() >= next_recovery:
                recovered = self._discover_tls_route(
                    host, port, preferred, deadline - time.monotonic(),
                    expected_network=network, cancelled=lambda: not active())
                next_recovery = time.monotonic() + 1.0
                if not active():
                    break
                if recovered and recovered not in tried:
                    chosen = recovered
            for ip in (() if chosen else self.route_health.rank(network, host, port, candidates)):
                if winws_tcp_active and fixed is None and direct_tries.get(ip, 0) < max_winws_direct_tries:
                    chosen = ip, "direct"
                    break
                if fixed is not None:
                    excluded = {method for address, method in tried if address == ip}
                    selected = self._strategy_after_stall(host, port, ip, fixed, excluded)
                    selected = self.strategy_engine.allowed_strategy(selected)
                else:
                    selected = self.strategy_engine.select_strategy(
                        host, ip=ip, is_discord=is_discord_host(host),
                        is_youtube=is_google_or_youtube_host(host))
                    excluded = {method for address, method in tried if address == ip}
                    selected = self._strategy_after_stall(host, port, ip, selected, excluded)
                    selected = self.strategy_engine.allowed_strategy(selected)
                    if selected in excluded:
                        selected = self.strategy_engine.allowed_strategy(
                            self.strategy_engine.get_fallback_strategy(
                                host, failed_strategy=selected, failed_strategies=excluded,
                                ip=ip, is_discord=is_discord_host(host),
                                is_youtube=is_google_or_youtube_host(host)))
                if (ip, selected) not in tried:
                    chosen = ip, selected
                    break
            if chosen is None:
                break
            ip, strategy = chosen
            if not (winws_tcp_active and fixed is None and strategy == "direct"):
                tried.add(chosen)
            self.route_health.note_attempt(network, host, port, ip)
            sock = self._try_direct_connect(ip, port, timeout=min(0.5, deadline - time.monotonic()))
            if sock is None:
                self._record_route_failure(host, port, ip, network)
                continue
            keep = False
            reason = 'send_error'
            started = time.monotonic()
            try:
                if not active():
                    break
                sock.settimeout(min(0.5, deadline - time.monotonic()))
                if self._safe_execute_strategy(strategy, sock, data, host=host):
                    rtt = _get_socket_meta(sock).get('connect_rtt', 0.05)
                    until = min(deadline, time.monotonic() + self._tls_probe_timeout(rtt, deadline - time.monotonic()))
                    reason = 'silent_drop'
                    while active() and time.monotonic() < until:
                        ready, _, errors = select.select([sock, client], [], [sock, client],
                                                        min(0.1, max(0, until - time.monotonic())))
                        if client in ready or client in errors or not active():
                            return failure
                        if sock in errors:
                            reason = 'socket_error'
                            break
                        if sock in ready:
                            response = sock.recv(self.buffer_size)
                            if response and response[0] != 0x15 and not response.startswith(b'HTTP/'):
                                keep = True
                                return sock, strategy, host, response
                            reason = 'server_closed_or_alert'
                            break
                if active():
                    self._record_route_failure(host, port, ip, network)
                    self.route_health.record_strategy(network, host, port, ip, strategy, 'suspect')
                    if winws_tcp_active and fixed is None and strategy == "direct" and reason == "silent_drop":
                        self._notify_guardian(host, ip, port, "silent_drop")
                    evidence = getattr(self, 'route_evidence', None)
                    if evidence is not None and host and ip and strategy:
                        now = time.monotonic()
                        outcome = 'response_timeout' if reason == 'silent_drop' else 'server_error'
                        evidence.record(Observation(
                            RouteKey(network, host, port, ip, strategy),
                            uuid.uuid4().hex, 'client', outcome, min(started, now), now
                        ))
            except OSError:
                if active():
                    self._record_route_failure(host, port, ip, network)
                    self.route_health.record_strategy(network, host, port, ip, strategy, 'suspect')
                    if winws_tcp_active and fixed is None and strategy == "direct" and reason == "silent_drop":
                        self._notify_guardian(host, ip, port, "silent_drop")
                    evidence = getattr(self, 'route_evidence', None)
                    if evidence is not None and host and ip and strategy:
                        now = time.monotonic()
                        evidence.record(Observation(
                            RouteKey(network, host, port, ip, strategy),
                            uuid.uuid4().hex, 'client', 'server_error', min(started, now), now
                        ))
            finally:
                if winws_tcp_active and fixed is None and strategy == "direct" and not keep:
                    if reason == "silent_drop":
                        direct_tries[ip] = direct_tries.get(ip, 0) + 1
                        if direct_tries[ip] >= max_winws_direct_tries:
                            tried.add((ip, "direct"))
                    else:
                        direct_tries[ip] = max_winws_direct_tries
                        tried.add((ip, "direct"))
                logger.debug('[TLS-ожидание] %s:%s ip=%s техника=%s попытка=%s '
                             'прошло=%.3fс результат=%s', host, port, ip, strategy,
                             attempt + 1, time.monotonic() - started, 'ответ' if keep else reason)
                if not keep:
                    _safe_close_socket(sock)
        return failure

    def _handshake_with_fast_fallback(
        self,
        client_sock: socket.socket,
        target_sock: socket.socket,
        target_host: str,
        target_port: int,
        first_packet: bytes
    ) -> Tuple[Optional[socket.socket], str, str, Optional[bytes]]:
        """Отправляет TLS ClientHello, проверяет ответ на инъекции ТСПУ (RST / Silent Drop)
        и при необходимости выполняет бесшовный Fast-Fallback на альтернативный IP/порт и стратегию обхода.
        
        Возвращает (живой_target_sock, использованная_стратегия, effective_host, первый_ответ_сервера).
        """
        if not is_tls_client_hello(first_packet):
            # Не TLS трафик - отправляем как есть
            try:
                target_sock.sendall(first_packet)
                return target_sock, "direct", target_host, None
            except Exception:
                return None, "direct", target_host, None

        current_sock = target_sock
        MAX_FALLBACK_BUDGET = 8.0
        start_time = time.monotonic()
        network = getattr(getattr(self, 'strategy_engine', None), '_current_network', 'default')

        def remaining_budget() -> float:
            return max(0.0, MAX_FALLBACK_BUDGET - (time.monotonic() - start_time))

        meta = _get_socket_meta(current_sock)
        current_ip = meta.get("target_ip")
        base_rtt = meta.get("connect_rtt", 0.050)

        # 1. Первая попытка отправки ClientHello (strat1)
        strat1, effective_host = self._send_tls_client_hello_with_bypass(
            current_sock, first_packet, target_host, ip=current_ip, target_port=target_port
        )
        fixed_strategy = self._fixed_strategy(effective_host)
        route_health = getattr(self, "route_health", None)
        initial_ip_status = (
            route_health.status(network, effective_host, target_port, current_ip)
            if route_health is not None and current_ip else "unknown"
        )

        def finish_selection(preferred):
            entry = _RESOLVED_IPS_CACHE.get((network, target_host.lower().rstrip('.')))
            candidates = []
            if isinstance(entry, tuple) and len(entry) == 2 and time.time() - entry[0] < 300:
                candidates = list(entry[1])
            elif isinstance(entry, str):
                candidates = [entry]
            if current_ip:
                candidates.append(current_ip)
            manual = _configured_host_ip(target_host, getattr(self, 'config', None))
            if manual:
                candidates = [manual]
            deadline = start_time + 15.0
            logger.info('[TLS-ожидание] %s:%s: продолжаем подбор в исходном туннеле, '
                        'осталось %.1f с', effective_host, target_port,
                        max(0, deadline - time.monotonic()))
            return self._continue_tls_selection(client_sock, target_host, effective_host,
                                                target_port, first_packet, network,
                                                candidates, preferred, deadline)

        def failed(ip, strategy, reason, started_at=None):
            # Таймаут/RST не устанавливает причину отказа. Учитываем его только
            # для исходной сети, хоста, порта и адреса, без штрафа всему CDN.
            self._record_route_failure(effective_host, target_port, ip, network)
            self.route_health.record_strategy(network, effective_host, target_port,
                                              ip, strategy, 'suspect')
            evidence = getattr(self, 'route_evidence', None)
            if evidence is not None and effective_host and ip and strategy:
                now = time.monotonic()
                base_started = start_time if started_at is None else started_at
                outcome = 'response_timeout' if reason == 'silent_drop' else 'server_error'
                evidence.record(Observation(
                    RouteKey(network, effective_host, target_port, ip, strategy),
                    uuid.uuid4().hex, 'client', outcome, min(base_started, now), now
                ))
            logger.info('[TLS-повтор] %s:%s ip=%s техника=%s: %s; '
                        'сохранён локальный отказ, причина не установлена',
                        effective_host, target_port, ip, strategy, reason)

        def probe(sock, ip, strategy, rtt, attempt):
            # TCP connect не измеряет обработку ClientHello сервером. Оставляем
            # запас для задержанного ответа и повторной передачи пакета.
            wait = self._tls_probe_timeout(rtt, remaining_budget())
            if wait <= 0:
                return 'budget_exhausted', None, 0.0
            attempt_started = time.monotonic()
            status, response, elapsed = self._probe_socket_response(
                sock, time.time(), rtt, strategy, probe_timeout=wait)
            logger.debug('[TLS-попытка] %s:%s ip=%s техника=%s попытка=%s '
                         'tcp_rtt=%.1fмс ожидание=%.0fмс прошло=%.0fмс результат=%s rx=%s',
                         effective_host, target_port, ip, strategy, attempt, rtt * 1000,
                         wait * 1000, elapsed, status, len(response or b''))
            if status != 'success':
                failed(ip, strategy, status, started_at=attempt_started)
            return status, response, elapsed

        status1, resp1, delta_ms1 = probe(current_sock, current_ip, strat1, base_rtt, 1)
        is_tspu = False

        if status1 == "success":
            return current_sock, strat1, effective_host, resp1

        # 2. Неуспешная первая попытка: Запускаем Transparent Fast-Fallback
        _safe_close_socket(current_sock)
        _WORKING_IP_CACHE.pop(effective_host, None)
        if not is_replayable_client_hello(first_packet):
            return None, strat1, effective_host, None
        if remaining_budget() <= 0:
            return finish_selection(strat1)

        # Проверяем резерв вне пользовательского TLS-сеанса, затем повторяем
        # только исходный ClientHello. Данные приложения ещё не отправлялись.
        recovered = self._discover_tls_route(effective_host, target_port, strat1, remaining_budget())
        if recovered and remaining_budget() > 0:
            recovery_ip, recovery_strategy = recovered
            recovery_sock = self._try_direct_connect(
                recovery_ip, target_port, timeout=min(1.0, remaining_budget()))
            if recovery_sock:
                try:
                    self._safe_execute_strategy(recovery_strategy, recovery_sock, first_packet, host=effective_host)
                    recovery_rtt = _get_socket_meta(recovery_sock).get('connect_rtt', 0.05)
                    status, response, _ = probe(recovery_sock, recovery_ip, recovery_strategy, recovery_rtt, 'резерв')
                    if status == 'success':
                        return recovery_sock, recovery_strategy, effective_host, response
                except OSError:
                    failed(recovery_ip, recovery_strategy, 'send_error')
                _safe_close_socket(recovery_sock)
            else:
                failed(recovery_ip, recovery_strategy, 'connect_error')

        is_yt = is_google_or_youtube_host(effective_host.lower())
        is_dc = is_discord_host(effective_host)
        with self._whitelist_lock:
            is_wl = is_host_in_whitelist(effective_host, self.whitelist_domains)
        is_whitelisted = is_wl

        # Fast-Path: при мертвом узле GGC IP (silent_drop на YouTube) или для Discord Media
        # пропускаем Attempt 2, сразу ротируя IP на Попытке 3.
        skip_attempt2_fast_path = (is_yt and status1 == "silent_drop") or is_discord_media_host(effective_host)

        if skip_attempt2_fast_path and current_ip and is_dc:
            _RECENT_DISCORD_IPS.set(current_ip, time.time())

        try:
            winws_tcp_active = bool(is_winws_tcp_filtering_active(strict=True))
        except Exception:
            winws_tcp_active = False

        if winws_tcp_active and fixed_strategy is None and status1 == "silent_drop":
            # При silent_drop и активном winws/winws2 не накладываем двойной user-space десинк в Попытке 2:
            # повтор идёт в режиме direct, позволяя circular в winws2 сменить стратегию (напр. на pure multidisorder).
            strat2 = "direct"
        else:
            strat2 = self.strategy_engine.get_fallback_strategy(
                effective_host,
                failed_strategy=strat1,
                is_youtube=is_yt,
                is_discord=is_dc,
                ip=current_ip,
                is_tspu=is_tspu,
                is_whitelisted=is_wl
            )
            if fixed_strategy is not None:
                strat2 = fixed_strategy

            strat2 = self._strategy_after_stall(effective_host, target_port, current_ip, strat2, (strat1,))

        # Попытка 2: тот же IP, альтернативная стратегия (если не пропущена через Fast-Path)
        strat2_executed = False
        if not skip_attempt2_fast_path and current_ip:
            timeout2 = min(2.5, remaining_budget())
            sock2 = self._connect_target(target_host, target_port, target_ip=current_ip, timeout=timeout2)
            if sock2:
                meta2 = _get_socket_meta(sock2)
                base_rtt2 = meta2.get("connect_rtt", base_rtt)
                if self._safe_execute_strategy(strat2, sock2, first_packet, host=effective_host):
                    strat2_executed = True
                    status2, resp2, delta_ms2 = probe(sock2, meta2.get('target_ip', current_ip), strat2, base_rtt2, 2)
                    if status2 == "success":
                        return sock2, strat2, effective_host, resp2
                else:
                    failed(meta2.get('target_ip', current_ip), strat2, 'send_error')
                _safe_close_socket(sock2)

        # Попытка 3: ДРУГОЙ живой IP
        if remaining_budget() <= 0:
            return finish_selection(strat1)
        connect_to3 = min(2.5, remaining_budget() * 0.7)
        exclude_set = {current_ip} if current_ip else set()
        new_sock = self._connect_target(target_host, target_port, exclude_ip=exclude_set, timeout=connect_to3)
        if not new_sock:
            new_sock = self._connect_target(target_host, target_port, timeout=connect_to3)

        if not new_sock:
            target_err_ip = current_ip
            if target_err_ip:
                self._record_route_failure(effective_host, target_port, target_err_ip, network)
            return finish_selection(strat1)

        meta_new = _get_socket_meta(new_sock)
        new_ip = meta_new.get("target_ip", current_ip)
        base_rtt_new = meta_new.get("connect_rtt", base_rtt)

        failed_so_far = {strat1}
        if strat2_executed:
            failed_so_far.add(strat2)

        if new_ip and current_ip:
            is_rotated_ip = (new_ip != current_ip)
        else:
            is_rotated_ip = bool(new_sock and new_sock is not current_sock and (is_yt or is_dc))

        try:
            winws_tcp_active = bool(is_winws_tcp_filtering_active(strict=True))
        except Exception:
            winws_tcp_active = False
        if winws_tcp_active and fixed_strategy is None and status1 == "silent_drop" and current_ip:
            # Уведомляем AutoGuardian о silent_drop независимо от ротации IP:
            # иначе многоадресные CDN (Cloudflare, Google и др.) никогда не накапливают сбои.
            self._notify_guardian(effective_host, current_ip, target_port, "silent_drop")
        if winws_tcp_active and fixed_strategy is None and status1 == "silent_drop" and not is_rotated_ip:
            if current_ip:
                self._record_route_failure(effective_host, target_port, current_ip, network)
            if initial_ip_status == "suspect":
                logger.info(
                    f"[+] Fast-Fallback: {effective_host} -> пропуск повторного 'direct' "
                    f"на проблемном IP {current_ip} (уже suspect в route_health)"
                )
                _safe_close_socket(new_sock)
                return finish_selection(strat1)
        if winws_tcp_active and fixed_strategy is None and status1 == "silent_drop":
            # При silent_drop и активном winws/winws2 не накладываем двойной user-space десинк:
            # повтор идёт в режиме direct, позволяя circular в winws2 сменить стратегию (напр. на pure multidisorder).
            strat3 = "direct"
        elif is_rotated_ip:
            # Сбой техники на старом адресе не исключает её на новом.
            failed_so_far = set()
            strat3 = self.strategy_engine.select_strategy(
                effective_host, ip=new_ip, is_youtube=is_yt,
                is_discord=is_dc, is_whitelisted=is_wl)
        else:
            strat3 = self.strategy_engine.get_fallback_strategy(
                effective_host,
                failed_strategy=strat1,
                failed_strategies=failed_so_far,
                ip=new_ip,
                is_tspu=is_tspu,
                is_whitelisted=is_wl
            )
        logger.info(
            f"[+] Fast-Fallback: {effective_host} -> стратегия '{strat3}' "
            f"(IP: {current_ip} -> {new_ip})"
        )

        strat3 = self.strategy_engine.allowed_strategy(fixed_strategy if fixed_strategy is not None else strat3)
        if not (winws_tcp_active and fixed_strategy is None and status1 == "silent_drop"):
            strat3 = self._strategy_after_stall(effective_host, target_port, new_ip, strat3, failed_so_far)
        if not self._safe_execute_strategy(strat3, new_sock, first_packet, host=effective_host):
            failed(new_ip, strat3, 'send_error')
            _safe_close_socket(new_sock)
            return finish_selection(strat3)

        status3, resp3, _ = probe(new_sock, new_ip, strat3, base_rtt_new, 3)
        if status3 == "success":
            return new_sock, strat3, effective_host, resp3
        if status3 == "silent_drop" and winws_tcp_active and fixed_strategy is None and new_ip:
            self._notify_guardian(effective_host, new_ip, target_port, "silent_drop")
            if not is_rotated_ip:
                self._record_route_failure(effective_host, target_port, new_ip, network)
        _safe_close_socket(new_sock)
        return finish_selection(strat3)
    def _obfuscate_http_request(self, raw_req: bytes, host: Optional[str] = None) -> bytes:
        """Техника 4: HTTP Host Obfuscation & Whitelist Spoofing."""
        if host and is_gaming_host(host):
            return raw_req

        if self.config.whitelist_spoof_sni:
            return self.sni_spoofer.obfuscate_http_request(raw_req)

        if not self.config.http_host_obfuscation:
            return raw_req

        try:
            separator = b"\r\n\r\n" if b"\r\n\r\n" in raw_req else b"\n\n"
            headers, boundary, body = raw_req.partition(separator)
            headers = headers.replace(b"\r\nHost: ", b"\r\nhoSt: ").replace(b"\nHost: ", b"\nhoSt: ")
            return headers + boundary + body
        except Exception:
            pass
        return raw_req

    def _parse_http_target(self, raw_req: bytes, target_url: str) -> Tuple[str, int, str]:
        """Извлекает хост, порт и путь из HTTP-запроса."""
        port = 80
        host = ""
        path = "/"

        if target_url.startswith("http://") or target_url.startswith("https://"):
            scheme_len = 8 if target_url.startswith("https://") else 7
            default_port = 443 if target_url.startswith("https://") else 80
            url_no_scheme = target_url[scheme_len:]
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
            if host_port.startswith("["):
                bracket_end = host_port.find("]")
                if bracket_end != -1:
                    h = host_port[1:bracket_end]
                    rest = host_port[bracket_end + 1:]
                    if rest.startswith(":"):
                        try:
                            port = int(rest[1:])
                        except ValueError:
                            port = default_port
                    else:
                        port = default_port
                    host = h
                else:
                    host = host_port
                    port = default_port
            elif ":" in host_port:
                h, p = host_port.rsplit(":", 1)
                host = h
                try:
                    port = int(p)
                except ValueError:
                    port = default_port
            else:
                host = host_port
                port = default_port
        else:
            if target_url.startswith("/"):
                path = target_url
            for line in raw_req.split(b"\r\n"):
                if line.lower().startswith(b"host:"):
                    h_val = line[5:].strip().decode("latin1", errors="ignore")
                    if h_val.startswith("["):
                        bracket_end = h_val.find("]")
                        if bracket_end != -1:
                            h = h_val[1:bracket_end]
                            rest = h_val[bracket_end + 1:]
                            if rest.startswith(":"):
                                try:
                                    port = int(rest[1:])
                                except ValueError:
                                    port = 80
                            else:
                                port = 80
                            host = h
                        else:
                            host = h_val
                            port = 80
                    elif ":" in h_val:
                        h, p = h_val.rsplit(":", 1)
                        host = h
                        try:
                            port = int(p)
                        except ValueError:
                            port = 80
                    else:
                        host = h_val
                        port = 80
                    break

        return host.strip().rstrip("."), port, path

    def _pipe_tls(self, client_sock, target_sock, host, strategy, port, long_lived, network, initial_response=b''):
        """Учитывает прогресс TLS отдельно от HTTP-статуса, который прокси не видит."""
        target_ip = _get_socket_meta(target_sock).get('target_ip')
        if not target_ip:
            try:
                target_ip = target_sock.getpeername()[0]
            except OSError:
                target_ip = None
        suspect_recorded = False
        started = time.monotonic()
        evidence = getattr(self, 'route_evidence', None)
        evidence_route = RouteKey(network, host, port, target_ip, strategy) if (
            evidence is not None and host and target_ip and strategy) else None
        attempt_id = uuid.uuid4().hex
        delivered = {'tx': 0, 'rx': 0}

        def observe(outcome):
            if evidence_route is not None:
                evidence.record(Observation(
                    evidence_route, attempt_id, 'client', outcome, started, time.monotonic(),
                    sent_bytes=delivered['tx'], received_bytes=delivered['rx']))

        logger.debug('[TLS-маршрут] %s:%s через %s, техника %s, сеть %s: начало передачи',
                     host, port, target_ip, strategy, network)

        def account(direction, count):
            delivered[direction] += count
            if direction == 'rx':
                self.bytes_rx += count
            else:
                self.bytes_tx += count

        def record_progress():
            observe('transfer_progress')

            def publish():
                self.route_health.record(network, host, port, target_ip, 'progress')
                self.route_health.record_strategy(network, host, port, target_ip, strategy, 'progress')
                # Старое соединение не должно обучать новую сеть после смены профиля.
                if network == getattr(self.strategy_engine, '_current_network', 'default'):
                    mark_ip_working(target_ip, host)

            if evidence_route is not None:
                evidence.publish_progress(evidence_route, publish)
            else:
                publish()

        def record_suspect(progress, reason):
            nonlocal suspect_recorded
            upstream_failed = (reason == 'server_error' or
                               reason == 'server_eof' and progress.incomplete_record)
            # Ошибка сокета — отказ транспорта даже на границе целой TLS-записи.
            # Это не доказательство неполного HTTP или блокировки провайдером.
            if suspect_recorded or (long_lived and not upstream_failed):
                return
            suspect_recorded = True
            self._record_route_failure(host, port, target_ip, network)
            self.route_health.record_strategy(network, host, port, target_ip, strategy, 'suspect')
            logger.info(
                '[Маршрут] %s:%s через %s: ошибка передачи или ожидание TLS после %s байт (%s, техника %s); '
                'приоритет адреса временно снижен для новых соединений',
                host, port, target_ip, progress.server_bytes, reason, strategy)
            recovery = getattr(self, 'route_recovery', None)
            if (recovery is not None and self._recovery_enabled_for(host, port)
                    and network == getattr(self.strategy_engine, '_current_network', 'default')):
                def recover_next_connection():
                    # Не повторяем запрос: результат получит только новое подключение.
                    if self.route_recovery is recovery:
                        self._discover_tls_route(host, port, strategy, 2.5, expected_network=network)
                if recovery.schedule(recover_next_connection, key=(network, host, port)):
                    logger.info('[Восстановление передачи] %s:%s: поиск резерва для следующего подключения', host, port)

        try:
            progress, reason = relay_tls(
                client_sock, target_sock, lambda: self.is_running, float(self.timeout),
                self.buffer_size, account, record_progress, long_lived=long_lived,
                on_suspect=record_suspect, initial_response=initial_response)
            outcome = progress.finish(reason, time.monotonic())
            observed_outcome = classify_transfer(progress, reason)
            observe(observed_outcome)
            if observed_outcome in ('server_error', 'upstream_write_error'):
                outcome = 'suspect'
            if evidence_route is not None:
                summary = evidence.summary(evidence_route)
                logger.debug(
                    '[Наблюдение] попытка=%s %s:%s IP=%s техника=%s источник=client '
                    'результат=%s рекомендация=%s полнота_HTTP=неизвестна режим=контроль_ошибок',
                    attempt_id, host, port, target_ip, strategy, observed_outcome, summary.preference)
            logger.debug(
                '[TLS-маршрут] %s:%s через %s, техника %s: tx=%s rx=%s, %.2f с, %s, оценка %s; '
                'начальный_ответ=%s частичная_TLS_запись=%s; полнота_HTTP=неизвестна',
                host, port, target_ip, strategy, progress.client_bytes, progress.server_bytes,
                time.monotonic() - started, reason, outcome, len(initial_response), progress.incomplete_record)
            if outcome == 'suspect':
                record_suspect(progress, reason)
                self._notify_guardian(
                    host, target_ip, port, "post_handshake_stall",
                    tx_bytes=progress.client_bytes, rx_bytes=progress.server_bytes,
                )
            elif (outcome == 'progress' and not suspect_recorded and
                  reason in ('server_eof', 'client_eof') and host and strategy and strategy != 'http' and
                  (evidence_route is None or evidence.summary(evidence_route).preference not in ('suspect', 'mixed')) and
                  network == getattr(self.strategy_engine, '_current_network', 'default')):
                self.strategy_engine.record_success(host, strategy, ip=target_ip)
                self._notify_guardian(
                    host, target_ip, port, "progress",
                    tx_bytes=progress.client_bytes, rx_bytes=progress.server_bytes,
                )
        finally:
            _safe_close_socket(client_sock)
            _safe_close_socket(target_sock)

    def _pipe_sockets(
        self,
        client_sock: socket.socket,
        target_sock: socket.socket,
        host: str = "",
        strategy: str = "",
        got_initial_response: bool = False,
        tls_tunnel: bool = False,
        target_port: int = 443,
        route_network: Optional[str] = None,
        initial_response: bytes = b'',
        initial_client_request: bool = False,
    ) -> None:
        """Двунаправленная надёжная пересылка трафика между клиентом и целевым сервером."""
        h_clean = (host or "").split(":")[0].lower()
        effective_host = h_clean
        is_ws = (
            "gateway" in h_clean
            or "discord.gg" in h_clean
            or "remote-auth" in h_clean
            or h_clean.endswith(".discord.media")
            or "wss://" in (host or "").lower()
            or is_discord_ip(h_clean)
        )
        is_dc = is_discord_host(host) or is_discord_host(h_clean)
        is_core_dc = (
            h_clean in ("discord.com", "gateway.discord.gg")
            or h_clean.endswith(".discord.com")
            or h_clean.endswith(".discord.gg")
        ) and not h_clean.endswith(".discord.media")
        is_discord = is_dc or is_core_dc
        is_discord_media = is_discord and (
            is_discord_media_host(host) or is_discord_media_host(h_clean)
        )
        is_tg = is_telegram_host(host) or is_telegram_host(h_clean)
        is_long_lived = is_ws or is_tg

        network = route_network if route_network is not None else getattr(getattr(self, 'strategy_engine', None), '_current_network', 'default')
        if tls_tunnel:
            self._pipe_tls(client_sock, target_sock, host, strategy, target_port, is_long_lived, network,
                           initial_response=initial_response)
            return

        pipe_timeout = 3600.0 if is_long_lived else 60.0
        try:
            client_sock.settimeout(pipe_timeout)
            target_sock.settimeout(pipe_timeout)
        except Exception:
            pass

        sockets = [client_sock, target_sock]
        pipe_started = time.monotonic()
        client_sent_app_data = bool(initial_client_request)
        client_bytes_piped = 0
        server_replied_app_data = bool(got_initial_response)
        server_replied_in_pipe = False
        pending_client_request = False
        client_closed_normally = False
        is_client_stalled_abort = False
        has_socket_error = False
        is_error_response = False
        is_bundle_flow = False
        total_server_bytes = 1 if got_initial_response else 0
        last_server_byte_time = time.time()
        success_recorded = False
        http_failure_recorded = False
        is_http_route = strategy in ("http", "http_split") or (target_port == 80 and not tls_tunnel)
        non_tls_strategies = ("direct", "http", "http_split")
        evidence = getattr(self, 'route_evidence', None)
        meta_target = _get_socket_meta(target_sock)
        target_ip = meta_target.get("target_ip")
        if not target_ip:
            try:
                target_ip = target_sock.getpeername()[0]
            except Exception:
                pass

        try:
            while self.is_running:
                # WebSockets (Gateway/RTC) и MTProto (Telegram) требуют непрерывного долгоживущего туннеля (3600с).
                # Для HTTP/2 и активных туннелей используем 300с (соответствует таймауту пула Chromium).
                if is_long_lived:
                    select_timeout = 3600.0
                elif client_sock not in sockets:
                    # Клиент закрыл сокет на запись (half-close): ожидаем ответ сервера не более 1.0с во избежание зомби-потоков
                    select_timeout = min(1.0, float(self.timeout))
                elif not server_replied_in_pipe:
                    if is_discord_media:
                        select_timeout = max(15.0, float(self.timeout))
                    elif is_dc:
                        select_timeout = max(15.0, float(self.timeout))
                    else:
                        select_timeout = float(self.timeout)
                else:
                    select_timeout = 300.0

                try:
                    readable, _, _ = select.select(sockets, [], [], select_timeout)
                except (socket.error, ValueError):
                    break

                if not readable:
                    if client_sent_app_data and not server_replied_in_pipe:
                        # Клиент ожидал ответ от сервера, но наступил таймаут (TSPU дроп / блокировка)
                        client_closed_normally = False
                        has_socket_error = True
                        is_client_stalled_abort = True
                        if is_http_route and target_ip and host and not http_failure_recorded:
                            http_failure_recorded = True
                            self._record_route_failure(host, target_port, target_ip, network)
                            if evidence is not None and strategy:
                                now_ev = time.monotonic()
                                evidence.record(Observation(
                                    RouteKey(network, host, target_port, target_ip, strategy),
                                    uuid.uuid4().hex, "client", "response_timeout",
                                    min(pipe_started, now_ev), now_ev,
                                    sent_bytes=client_bytes_piped, received_bytes=total_server_bytes,
                                ))
                        if is_discord:
                            _WORKING_IP_CACHE.pop(host, None)
                            _WORKING_IP_CACHE.pop(effective_host, None)
                            if is_discord_media:
                                if host and strategy and strategy not in non_tls_strategies:
                                    self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                                if target_ip:
                                    _RECENT_DISCORD_IPS.set(target_ip, time.time())
                            else:
                                if host and strategy and strategy not in non_tls_strategies:
                                    self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                                if target_ip:
                                    self._record_route_failure(host, target_port, target_ip)
                                    _RECENT_DISCORD_IPS.set(target_ip, time.time())
                        elif host and strategy and strategy not in non_tls_strategies:
                            self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                        break
                    elif not is_long_lived and not client_sent_app_data:
                        # Клиент держал пустое соединение в пуле (pre-connect) и не отправлял запрос
                        # Это нормальный keep-alive таймаут, закрываем сокет без ошибки
                        client_closed_normally = True
                        break
                    elif total_server_bytes > 0 or server_replied_app_data:
                        # Сервер уже ответил ранее; таймаут неактивности в keep-alive пуле является штатным завершением.
                        # В HTTP/2 (Chromium/Discord) клиент шлет служебные фреймы (WINDOW_UPDATE/PING),
                        # поэтому наличие pending_client_request при уже полученном ответе не является ошибкой или зависанием.
                        client_closed_normally = True
                        is_upload_flow = total_server_bytes > 0 and (client_bytes_piped > total_server_bytes or client_bytes_piped > 1024) and not is_error_response
                        is_discord_ready = (total_server_bytes > 0 or is_upload_flow or is_discord_media) if is_discord else True
                        if not success_recorded and not is_error_response and is_discord_ready:
                            success_recorded = True
                            if is_discord:
                                mark_ip_working(target_ip, host)
                            if host and strategy and strategy not in ("direct", "http"):
                                self.strategy_engine.record_success(host, strategy, ip=target_ip)
                        break
                    elif pending_client_request and not server_replied_app_data and total_server_bytes == 0:
                        # Клиент отправил последующий запрос в keep-alive соединении, но сервер не ответил
                        client_closed_normally = False
                        has_socket_error = True
                        is_client_stalled_abort = True
                        if is_discord:
                            _WORKING_IP_CACHE.pop(host, None)
                            _WORKING_IP_CACHE.pop(effective_host, None)
                            if host and strategy and strategy not in ("direct", "http"):
                                self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                            if target_ip:
                                self._record_route_failure(host, target_port, target_ip)
                                _RECENT_DISCORD_IPS.set(target_ip, time.time())
                        elif host and strategy and strategy not in ("direct", "http"):
                            self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                        break
                    elif is_long_lived:
                        # Таймаут неактивности долгоживущего туннеля (3600с)
                        break
                    break

                client_disconnected = False
                for s in readable:
                    other = target_sock if s is client_sock else client_sock
                    is_client_error = False
                    try:
                        if s is client_sock:
                            try:
                                data = s.recv(self.buffer_size)
                            except (socket.error, OSError, TimeoutError) as ce:
                                is_client_error = True
                                raise ce
                        else:
                            data = s.recv(self.buffer_size)
                        if not data:
                            if s is client_sock:
                                try:
                                    other.shutdown(socket.SHUT_WR)
                                except Exception:
                                    pass

                                now = time.time()
                                is_upload_flow = total_server_bytes > 0 and (client_bytes_piped > total_server_bytes or client_bytes_piped > 1024) and not is_error_response
                                if is_upload_flow:
                                    # Успешный upload: клиент передал запрос/тело, сервер ответил (200 OK / etc), сокет штатно закрыт
                                    client_closed_normally = True
                                    if not success_recorded:
                                        success_recorded = True
                                        mark_ip_working(target_ip, host)
                                        if host and strategy and strategy not in ("direct", "http"):
                                            self.strategy_engine.record_success(host, strategy, ip=target_ip)
                                    client_disconnected = True
                                    break
                                elif is_discord and not is_discord_media and (total_server_bytes > 0 or client_sent_app_data) and total_server_bytes < 32768:
                                    # Проверяем, является ли это зависанием TSPU при загрузке web-бандла discord.com или WebSocket Gateway
                                    is_gateway_flow = (is_ws or "gateway" in host.lower() or host.lower().endswith(".discord.gg") or host.lower() == "discord.gg")
                                    is_stalled = (
                                        (client_sent_app_data and not server_replied_app_data and total_server_bytes == 0)
                                        or (is_gateway_flow and total_server_bytes > 0 and (now - last_server_byte_time >= 3.0))
                                        or (is_bundle_flow and total_server_bytes > 0 and (now - last_server_byte_time >= 3.0))
                                    )
                                    if is_stalled:
                                        client_closed_normally = False
                                        has_socket_error = True
                                        is_client_stalled_abort = True
                                        _WORKING_IP_CACHE.pop(host, None)
                                        _WORKING_IP_CACHE.pop(effective_host, None)
                                        if host and strategy and strategy not in ("direct", "http"):
                                            self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                                        if target_ip:
                                            self._record_route_failure(host, target_port, target_ip)
                                            _RECENT_DISCORD_IPS.set(target_ip, now)
                                    else:
                                        client_closed_normally = True
                                        if not success_recorded and not is_error_response and not is_upload_flow and (total_server_bytes > 0 or server_replied_app_data):
                                            success_recorded = True
                                            if is_discord:
                                                mark_ip_working(target_ip, host)
                                            if host and strategy and strategy not in ("direct", "http"):
                                                self.strategy_engine.record_success(host, strategy, ip=target_ip)
                                    client_disconnected = True
                                    break
                                elif is_discord_media:
                                    if success_recorded or (server_replied_in_pipe and total_server_bytes > 0):
                                        client_closed_normally = True
                                        if not success_recorded and not is_error_response:
                                            success_recorded = True
                                            mark_ip_working(target_ip, host)
                                            if host and strategy and strategy not in ("direct", "http"):
                                                self.strategy_engine.record_success(host, strategy, ip=target_ip)
                                    elif (pending_client_request or client_sent_app_data) and not server_replied_in_pipe:
                                        # Клиент закрыл соединение до ответа сервера (отмена запроса аватарки/медиа при скролле)
                                        client_closed_normally = True
                                        if target_ip:
                                            _RECENT_DISCORD_IPS.set(target_ip, now)
                                    elif got_initial_response and not client_sent_app_data:
                                        client_closed_normally = True
                                        if not success_recorded and not is_error_response:
                                            success_recorded = True
                                            mark_ip_working(target_ip, host)
                                            if host and strategy and strategy not in ("direct", "http"):
                                                self.strategy_engine.record_success(host, strategy, ip=target_ip)
                                    else:
                                        client_closed_normally = True
                                    client_disconnected = True
                                    break
                                elif total_server_bytes > 0:
                                    # Клиент штатно закрыл сокет после получения ответа (например, скачал аватар, изображение, HTML или бандл)
                                    client_closed_normally = True
                                    if not success_recorded and not is_error_response:
                                        success_recorded = True
                                        if is_discord:
                                            mark_ip_working(target_ip, host)
                                        if host and strategy and strategy not in ("direct", "http"):
                                            self.strategy_engine.record_success(host, strategy, ip=target_ip)
                                    if is_discord:
                                        client_disconnected = True
                                        break
                                elif is_discord and client_sent_app_data and not server_replied_app_data and total_server_bytes == 0:
                                    # Клиент закрыл соединение до ответа сервера (отмена запроса / скролл / смена каналов) - не баним Anycast IP
                                    client_closed_normally = True
                                    client_disconnected = True
                                    break
                                else:
                                    client_closed_normally = True

                                if s in sockets:
                                    sockets.remove(s)
                                if not sockets:
                                    return
                                continue
                            else:
                                # Сервер закрыл соединение (EOF) - сессия завершена, не держим клиентский сокет
                                is_upload_flow = total_server_bytes > 0 and (client_bytes_piped > total_server_bytes or client_bytes_piped > 1024) and not is_error_response
                                is_discord_ready = (total_server_bytes > 0 or is_upload_flow or is_discord_media) if is_discord else True
                                if not success_recorded and total_server_bytes > 0 and not is_error_response:
                                    success_recorded = True
                                    if is_discord:
                                        mark_ip_working(target_ip, host)
                                    if host and strategy and strategy not in ("direct", "http"):
                                        self.strategy_engine.record_success(host, strategy, ip=target_ip)
                                try:
                                    client_sock.shutdown(socket.SHUT_WR)
                                except Exception:
                                    pass
                                return

                        if s is client_sock:
                            if data:
                                if b"bundle" in data or (b"/assets/" in data and b".js" in data) or b"GET /app" in data:
                                    is_bundle_flow = True
                                client_sent_app_data = True
                                pending_client_request = True
                                self.bytes_tx += len(data)
                                client_bytes_piped += len(data)
                        elif s is target_sock:
                            total_server_bytes += len(data)
                            if data:
                                server_replied_in_pipe = True
                                last_server_byte_time = time.time()
                                self.bytes_rx += len(data)
                                if data.startswith((b"HTTP/1.1 4", b"HTTP/1.0 4", b"HTTP/1.1 5", b"HTTP/1.0 5")) or data.startswith(b"\x15"):
                                    is_error_response = True

                                if not server_replied_app_data:
                                    server_replied_app_data = True
                                    if not is_error_response:
                                        if not is_discord or is_discord_media:
                                            mark_ip_working(target_ip, host)
                                pending_client_request = False

                            # Фиксируем успех: получение ответа от сервера доказывает успешный обход DPI (не на 4xx/5xx/Alert).
                            is_upload_flow = total_server_bytes > 0 and (client_bytes_piped > total_server_bytes or client_bytes_piped > 1024) and not is_error_response
                            is_discord_ready = (total_server_bytes >= 32768 or is_upload_flow or is_discord_media) if is_discord else True
                            if not success_recorded and total_server_bytes > 0 and not is_error_response and is_discord_ready:
                                success_recorded = True
                                if is_discord and not is_error_response:
                                    mark_ip_working(target_ip, host)
                                if host and strategy and strategy not in ("direct", "http"):
                                    self.strategy_engine.record_success(host, strategy, ip=target_ip)

                        if other is client_sock:
                            try:
                                other.sendall(data)
                            except (socket.error, OSError, TimeoutError) as ce:
                                is_client_error = True
                                raise ce
                        else:
                            other.sendall(data)
                    except (socket.error, OSError, TimeoutError):
                        has_socket_error = True
                        now = time.time()
                        is_upload_flow = total_server_bytes > 0 and (client_bytes_piped > total_server_bytes or client_bytes_piped > 1024) and not is_error_response
                        if is_upload_flow:
                            if not success_recorded:
                                success_recorded = True
                                mark_ip_working(target_ip, host)
                                if host and strategy and strategy not in ("direct", "http"):
                                    self.strategy_engine.record_success(host, strategy, ip=target_ip)
                        elif is_discord_media:
                            if success_recorded or (server_replied_in_pipe and total_server_bytes > 0):
                                client_closed_normally = True
                                if not success_recorded and not is_error_response:
                                    success_recorded = True
                                    mark_ip_working(target_ip, host)
                                    if host and strategy and strategy not in ("direct", "http"):
                                        self.strategy_engine.record_success(host, strategy, ip=target_ip)
                            elif is_client_error or s is client_sock:
                                # Сброс / отключение со стороны клиента (Chromium отменил загрузку аватарки/медиа при скролле/смене канала)
                                # Не помечаем IP мертвым и не регистрируем сбой стратегии
                                client_closed_normally = True
                                has_socket_error = False
                                if target_ip:
                                    _RECENT_DISCORD_IPS.set(target_ip, now)
                            elif (pending_client_request or client_sent_app_data) and not server_replied_in_pipe:
                                # Сбой со стороны сервера (target_sock таймаут / RST) при ожидании ответа
                                client_closed_normally = False
                                has_socket_error = True
                                is_client_stalled_abort = True
                                _WORKING_IP_CACHE.pop(host, None)
                                _WORKING_IP_CACHE.pop(effective_host, None)
                                if host and strategy and strategy not in ("direct", "http"):
                                    self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                                if target_ip:
                                    self._record_route_failure(host, target_port, target_ip)
                                    _RECENT_DISCORD_IPS.set(target_ip, now)
                            elif got_initial_response and not client_sent_app_data:
                                client_closed_normally = True
                                if not success_recorded and not is_error_response:
                                    success_recorded = True
                                    mark_ip_working(target_ip, host)
                                    if host and strategy and strategy not in ("direct", "http"):
                                        self.strategy_engine.record_success(host, strategy, ip=target_ip)
                            else:
                                client_closed_normally = True
                        elif is_discord and not is_discord_media and (total_server_bytes > 0 or client_sent_app_data) and total_server_bytes < 32768:
                            is_gateway_flow = (is_ws or "gateway" in host.lower() or host.lower().endswith(".discord.gg") or host.lower() == "discord.gg")
                            is_stalled = (
                                (client_sent_app_data and not server_replied_app_data and total_server_bytes == 0)
                                or (is_gateway_flow and total_server_bytes > 0 and (now - last_server_byte_time >= 3.0))
                                or (is_bundle_flow and total_server_bytes > 0 and (now - last_server_byte_time >= 3.0))
                            )
                            if is_stalled:
                                client_closed_normally = False
                                has_socket_error = True
                                is_client_stalled_abort = True
                                _WORKING_IP_CACHE.pop(host, None)
                                _WORKING_IP_CACHE.pop(effective_host, None)
                                if host and strategy and strategy not in ("direct", "http"):
                                    self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                                if target_ip:
                                    self._record_route_failure(host, target_port, target_ip)
                                    _RECENT_DISCORD_IPS.set(target_ip, now)
                            else:
                                client_closed_normally = True
                                if not success_recorded and not is_error_response and not is_upload_flow and (total_server_bytes > 0 or server_replied_app_data):
                                    success_recorded = True
                                    if is_discord:
                                        mark_ip_working(target_ip, host)
                                    if host and strategy and strategy not in ("direct", "http"):
                                        self.strategy_engine.record_success(host, strategy, ip=target_ip)
                        return

                if client_disconnected:
                    break
        finally:
            _safe_close_socket(client_sock)
            _safe_close_socket(target_sock)
            if is_http_route and has_socket_error and not client_closed_normally and not http_failure_recorded and target_ip and host:
                if not server_replied_in_pipe and not server_replied_app_data:
                    http_failure_recorded = True
                    self._record_route_failure(host, target_port, target_ip, network)
                    if evidence is not None and strategy:
                        now_ev = time.monotonic()
                        evidence.record(Observation(
                            RouteKey(network, host, target_port, target_ip, strategy),
                            uuid.uuid4().hex, "client", "server_error",
                            min(pipe_started, now_ev), now_ev,
                            sent_bytes=client_bytes_piped, received_bytes=total_server_bytes,
                        ))
            if strategy in ("http", "http_split"):
                logger.debug(
                    '[HTTP-маршрут] %s:%s через %s, техника %s: tx=%s rx=%s, %.2f с, ошибка=%s',
                    host, target_port, target_ip, strategy, client_bytes_piped, total_server_bytes,
                    time.monotonic() - pipe_started, has_socket_error
                )
            # Завершение сессии: анализ результата работы стратегии
            if has_socket_error and not client_closed_normally:
                if not is_client_stalled_abort:
                    # Ошибка (таймаут/RST сервера) фиксируется только если клиент реально отправил запрос, а сервер так и не ответил
                    if client_sent_app_data and not server_replied_app_data and total_server_bytes == 0:
                        if host and strategy and strategy not in non_tls_strategies:
                            self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                    elif client_sent_app_data and is_discord and not is_discord_media and total_server_bytes == 0:
                        _WORKING_IP_CACHE.pop(host, None)
                        _WORKING_IP_CACHE.pop(effective_host, None)
                        if host and strategy and strategy not in non_tls_strategies:
                            self.strategy_engine.record_failure(host, strategy, ip=target_ip, is_tspu=False)
                        if target_ip:
                            self._record_route_failure(host, target_port, target_ip)
                            _RECENT_DISCORD_IPS.set(target_ip, time.time())
            elif not is_client_stalled_abort and (not has_socket_error or client_closed_normally) and (client_closed_normally or total_server_bytes > 0 or server_replied_app_data) and not is_error_response:
                # Сессия завершилась штатно или данные получены: подтверждаем успех, если не был подтвержден ранее
                is_upload_flow = total_server_bytes > 0 and (client_bytes_piped > total_server_bytes or client_bytes_piped > 1024) and not is_error_response
                is_discord_ready = (total_server_bytes >= 32768 or is_upload_flow or is_discord_media) if is_discord else True
                if not success_recorded and total_server_bytes > 0 and client_sent_app_data and (is_discord_ready or (client_closed_normally and not is_discord)) and host and strategy and strategy not in non_tls_strategies:
                    if is_discord:
                        mark_ip_working(target_ip, host)
                    self.strategy_engine.record_success(host, strategy, ip=target_ip)


# Явные пользовательские сопоставления адресов; по умолчанию отключены.
_USE_HOSTS_FILE = False

def set_use_hosts_file(val: bool) -> None:
    """Совместимый переключатель для вызовов без объекта Config."""
    global _USE_HOSTS_FILE
    enabled = bool(val)
    if enabled != _USE_HOSTS_FILE:
        _DNS_CACHE.clear()
        _RESOLVED_IPS_CACHE.clear()
        _WORKING_IP_CACHE.clear()
    _USE_HOSTS_FILE = enabled


def _configured_host_ip(host, config=None):
    if not _USE_HOSTS_FILE and getattr(config, 'use_hosts_file', False) is not True:
        return None
    config_path = getattr(config, 'config_path', 'config.ini')
    path = os.path.join(os.path.dirname(os.path.abspath(config_path)), 'hosts.txt')
    return load_custom_hosts(path).get(_normalized_host(host))

def get_custom_host_ip(host: str) -> Optional[str]:
    hosts = load_custom_hosts()
    return hosts.get(_normalized_host(host))

def format_speed(bps: float) -> str:
    if bps >= 1024 * 1024:
        return f"{bps / (1024 * 1024):.2f} MB/s"
    elif bps >= 1024:
        return f"{bps / 1024:.2f} KB/s"
    return f"{bps:.0f} B/s"

def load_custom_hosts(filepath: str = "hosts.txt") -> Dict[str, str]:
    """Читает стандартные строки IP/имена; недопустимые записи не применяются."""
    hosts = {}
    try:
        with open(filepath, encoding='utf-8') as stream:
            for number, line in enumerate(stream, 1):
                fields = line.split('#', 1)[0].split()
                if len(fields) < 2:
                    continue
                try:
                    address = str(ipaddress.ip_address(fields[0]))
                except ValueError:
                    logger.debug('Некорректный IP в %s, строка %s', filepath, number)
                    continue
                for name in fields[1:]:
                    hosts[_normalized_host(name)] = address
    except FileNotFoundError:
        return hosts
    except (OSError, UnicodeError) as error:
        logger.warning('Не удалось прочитать %s: %s', filepath, error)
    return hosts

def is_plain_ip(host: Optional[str]) -> bool:
    if not host or not isinstance(host, str):
        return False
    import re
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host) or ":" in host)


def is_captive_portal_host(host: Optional[str]) -> bool:
    """Проверяет, является ли хост системным зондом проверки связности (NCSI/Captive Portal)."""
    if not host or not isinstance(host, str):
        return False
    h = host.lower().strip().rstrip(".")
    return (
        "msftncsi" in h
        or "msftconnecttest" in h
        or "connectivitycheck" in h
        or "captive.apple.com" in h
        or "detectportal.firefox.com" in h
        or any(k in h for k in ("captive", "hotspot-login", "routerlogin"))
    )


