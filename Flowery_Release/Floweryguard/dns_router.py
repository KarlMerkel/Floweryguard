"""Маршрутизатор DNS / DoH Flowery v2.0 (защита от sinkhole + hedged DoH).

- Отсекает служебные и sinkhole-адреса (127.0.0.0/8, 0.0.0.0, RFC 1918, 198.18.0.0/15,
  CGNAT, link-local, multicast, IPv6-mapped) на каждом ответе DoH.
- Если один DoH-провайдер (например, AdGuard) вернул 127.0.0.1, запрос автоматически
  переходит к следующему провайдеру.
- Поддерживает hedged DoH: если первичный провайдер не ответил за hedge_delay (по умолчанию
  0.25 с), параллельно отправляется запрос к резервному провайдеру.
- Строго стандартная библиотека Python 3.8+.
"""

from concurrent.futures import ThreadPoolExecutor, FIRST_COMPLETED, wait
import ipaddress
import os
import socket
import ssl
import struct
import threading
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

try:
    from flowguard.doh_resolver import DNS_PRESETS, DoHProvider, DoHResolver
except ImportError:
    from Floweryguard.doh_resolver import DNS_PRESETS, DoHProvider, DoHResolver

# Служебные диапазоны IPv4: RFC 1918, RFC 6598, RFC 2544 и зарезервированные классы.
_NON_PUBLIC_V4 = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "198.18.0.0/15",
        "240.0.0.0/4",
    )
)
_LOCAL_V6 = ipaddress.ip_network("fc00::/7")  # ULA, RFC 4193.


def is_bogon_or_sinkhole_ip(ip: Optional[str]) -> bool:
    """Отсекает служебные и sinkhole-адреса; не объявляет публичные узлы заглушками."""
    if not isinstance(ip, str) or not ip.strip():
        return True
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        return True
    if address.version == 4:
        return any(address in network for network in _NON_PUBLIC_V4)
    return address in _LOCAL_V6


def _encode_dns_query(host: str, qtype: int) -> bytes:
    """Кодирует минимальный DNS-запрос (RFC 1035) для DoH application/dns-message."""
    tid = os.urandom(2)
    labels = [p.encode("ascii") for p in host.strip().lower().rstrip(".").split(".") if p]
    qname = b"".join(bytes([len(p)]) + p for p in labels) + b"\x00"
    return tid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)


def parse_https_ech_config(rdata: bytes) -> Optional[bytes]:
    """Извлекает SvcParam 'ech' (ключ 5, RFC 9460) из RDATA записи типа HTTPS (65)."""
    if not rdata or len(rdata) < 3:
        return None
    # SvcPriority (2 Б) + TargetName (DNS wire name)
    pos = 2
    while pos < len(rdata):
        label_len = rdata[pos]
        if label_len == 0:
            pos += 1
            break
        if label_len & 0xC0 == 0xC0:
            pos += 2
            break
        pos += 1 + label_len
    # SvcParams: key(2) + length(2) + value(length)
    while pos + 4 <= len(rdata):
        key, val_len = struct.unpack("!HH", rdata[pos:pos + 4])
        pos += 4
        if pos + val_len > len(rdata):
            break
        val = rdata[pos:pos + val_len]
        pos += val_len
        if key == 5 and val:
            return val
    return None


def _extract_https_rdata(dns_response: bytes) -> List[bytes]:
    """Извлекает все RDATA записей типа HTTPS (65) из бинарного DNS-ответа."""
    if not dns_response or len(dns_response) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", dns_response[4:8])
    pos = 12
    # Пропуск вопросов
    for _ in range(qdcount):
        while pos < len(dns_response):
            ll = dns_response[pos]
            if ll == 0:
                pos += 1
                break
            if ll & 0xC0 == 0xC0:
                pos += 2
                break
            pos += 1 + ll
        pos += 4
    results: List[bytes] = []
    for _ in range(ancount):
        if pos >= len(dns_response):
            break
        if dns_response[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while pos < len(dns_response) and dns_response[pos] != 0:
                pos += 1 + dns_response[pos]
            pos += 1
        if pos + 10 > len(dns_response):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", dns_response[pos:pos + 10])
        pos += 10
        if pos + rdlen > len(dns_response):
            break
        rdata = dns_response[pos:pos + rdlen]
        pos += rdlen
        if rtype == 65:
            results.append(rdata)
    return results


def filter_public_ips(ips: Sequence[str], allow_ipv6: bool = False) -> List[str]:
    """Удаляет sinkhole/bogon адреса и дубликаты, сохраняя исходный порядок."""
    result: List[str] = []
    seen = set()
    for raw in ips:
        if not isinstance(raw, str):
            continue
        ip = raw.strip()
        if not ip or ip in seen:
            continue
        if not allow_ipv6 and ":" in ip:
            continue
        if is_bogon_or_sinkhole_ip(ip):
            continue
        seen.add(ip)
        result.append(ip)
    return result


class DNSRouter:
    """Быстрый DoH-маршрутизатор с защитой от sinkhole и hedged failover."""

    def __init__(
        self,
        providers: Optional[Sequence[DoHProvider]] = None,
        timeout: float = 2.5,
        hedge_delay: float = 0.25,
        cache_ttl: float = 180.0,
        resolver_factory: Optional[Callable[[DoHProvider, float], object]] = None,
    ):
        default_providers = (
            DNS_PRESETS["cloudflare"],
            DNS_PRESETS["google"],
            DNS_PRESETS["quad9"],
        )
        self.providers: Tuple[DoHProvider, ...] = tuple(providers or default_providers)
        self.timeout = float(timeout)
        self.hedge_delay = float(hedge_delay)
        self.cache_ttl = float(cache_ttl)
        factory = resolver_factory or (lambda p, t: DoHResolver(p, timeout=t))
        self._resolvers = [factory(p, self.timeout) for p in self.providers]
        self._cache: Dict[Tuple[str, str, int], Tuple[float, List[str]]] = {}
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="DNSRouter")

    def _query_resolver(self, resolver: object, host: str, qtype: int, allow_ipv6: bool) -> List[str]:
        try:
            raw = resolver.resolve(host, qtype=qtype)  # type: ignore[attr-defined]
        except Exception:
            return []
        if not raw:
            return []
        return filter_public_ips(raw, allow_ipv6=allow_ipv6)

    def resolve(
        self,
        host: str,
        qtype: int = 1,
        allow_ipv6: bool = False,
        network: str = "default",
    ) -> List[str]:
        """Возвращает проверенный список публичных IP (hedged DoH + sinkhole failover)."""
        norm = (host or "").strip().lower().rstrip(".")
        if not norm:
            return []
        cache_key = (network or "default", norm, qtype if not allow_ipv6 else qtype | 0x100)
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(cache_key)
            if entry and now - entry[0] < self.cache_ttl:
                return list(entry[1])

        if not self._resolvers:
            return []

        # 1. Hedged запрос между первыми двумя провайдерами (Cloudflare + Google)
        if len(self._resolvers) >= 2 and self.hedge_delay >= 0:
            fut_primary = self._executor.submit(self._query_resolver, self._resolvers[0], norm, qtype, allow_ipv6)
            done, _ = wait({fut_primary}, timeout=self.hedge_delay)
            if fut_primary in done:
                ips = fut_primary.result()
                if ips:
                    self._store(cache_key, ips)
                    return ips
                # Первичный вернул пусто или sinkhole (127.0.0.1) — немедленно идём к остальным
                remaining = self._resolvers[1:]
            else:
                # Первичный медленнее hedge_delay — параллельно запускаем резервный
                fut_secondary = self._executor.submit(self._query_resolver, self._resolvers[1], norm, qtype, allow_ipv6)
                pending = {fut_primary, fut_secondary}
                while pending:
                    finished, pending = wait(pending, return_when=FIRST_COMPLETED)
                    for fut in finished:
                        ips = fut.result()
                        if ips:
                            self._store(cache_key, ips)
                            return ips
                remaining = self._resolvers[2:]
        else:
            remaining = self._resolvers

        # 2. Последовательный failover по оставшимся провайдерам
        for resolver in remaining:
            ips = self._query_resolver(resolver, norm, qtype, allow_ipv6)
            if ips:
                self._store(cache_key, ips)
                return ips

        return []

    def _store(self, key: Tuple[str, str, int], ips: List[str]) -> None:
        with self._lock:
            if len(self._cache) >= 2048:
                # Удаляем самую старую четверть записей
                oldest = sorted(self._cache.items(), key=lambda kv: kv[1][0])[:512]
                for k, _ in oldest:
                    self._cache.pop(k, None)
            self._cache[key] = (time.monotonic(), list(ips))

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    def query_ech_config(self, host: str, timeout: Optional[float] = None) -> Optional[bytes]:
        """Запрашивает HTTPS RR (type 65) по DoH и возвращает ECHConfigList (если опубликован)."""
        norm = (host or "").strip().lower().rstrip(".")
        if not norm or not self.providers:
            return None
        query_wire = _encode_dns_query(norm, 65)
        req_timeout = float(timeout if timeout is not None else self.timeout)
        ctx = ssl.create_default_context()
        for provider in self.providers[:2]:
            for ip in provider.server_ips[:1]:
                raw = None
                ss = None
                try:
                    raw = socket.create_connection((ip, provider.port), timeout=req_timeout)
                    raw.settimeout(req_timeout)
                    ss = ctx.wrap_socket(raw, server_hostname=provider.doh_host)
                    raw = None
                    req = (
                        f"POST {provider.doh_path} HTTP/1.1\r\n"
                        f"Host: {provider.doh_host}\r\n"
                        f"Content-Type: application/dns-message\r\n"
                        f"Accept: application/dns-message\r\n"
                        f"Content-Length: {len(query_wire)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii") + query_wire
                    ss.sendall(req)
                    data = b""
                    while len(data) < 16384:
                        chunk = ss.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    if b"\r\n\r\n" not in data:
                        continue
                    head, body = data.split(b"\r\n\r\n", 1)
                    if b" 200 " not in head.split(b"\r\n", 1)[0]:
                        continue
                    for rdata in _extract_https_rdata(body):
                        ech = parse_https_ech_config(rdata)
                        if ech:
                            return ech
                except Exception:
                    continue
                finally:
                    for obj in (ss, raw):
                        if obj is not None:
                            try:
                                obj.close()
                            except OSError:
                                pass
        return None

    def close(self) -> None:
        self._executor.shutdown(wait=False)


__all__ = [
    "DNSRouter",
    "filter_public_ips",
    "is_bogon_or_sinkhole_ip",
    "parse_https_ech_config",
]
