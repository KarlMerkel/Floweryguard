"""Модуль «Калибровка» (Calibration Engine) для Flowery 1.4.0 / Packet-first.

Объединяет:
1. Быструю и полную калибровку user-space стратегий (включая multi_tls_record_frag).
2. Предварительный единый DoH-резолвинг через DNSRouter (Cloudflare + Google hedged +
   фильтр sinkhole 127.0.0.1) — каждый домен резолвится один раз вместо N×M.
3. Опциональный пакетный турнир winws2 (run_live_winws2_synthesis) с обновлением
   постоянной /24-памяти subnet_memory.json и flowery-seeds.lua (flowery_circular).
4. Очищенные пулы доменов без мёртвых/битых корневых сертификатов (googlevideo.com,
   waybackmachine.org, устаревшие rr*-шарды).
5. Защита от двойного десинка в WarmUpHarvester при активном TCP-перехвате winws2.

Строго стандартная библиотека Python 3.8+.
"""

import os
import sys
import ssl
import socket
import time
import random
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Tuple, Optional, Any, Callable, Iterable

# Обеспечиваем доступность корневого каталога пакета при прямом запуске скрипта
base_pkg_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if base_pkg_dir not in sys.path:
    sys.path.insert(0, base_pkg_dir)

from flowguard.config import get_app_base_dir
from flowguard.dns_router import DNSRouter
from flowguard.http_handler import is_acceptable_http_probe_status, parse_http_status_code
from flowguard.logger import get_logger
from flowguard.sni_spoofer import build_fake_client_hello
from flowguard.strategy import (
    STRATEGY_DISPATCH,
    StrategyExecutor,
    ThompsonStrategySelector,
    get_strategy_engine,
)
try:
    from flowguard.packet_engine import is_winws_tcp_filtering_active
except ImportError:
    is_winws_tcp_filtering_active = lambda *a, **kw: False
try:
    from flowguard.proxy import resolve_fallback_dns
except ImportError:
    resolve_fallback_dns = None

logger = get_logger("Calibration")

# ---------------------------------------------------------------------------
# 1. Актуальные пулы целевых доменов для калибровки
# ---------------------------------------------------------------------------

FAST_CALIBRATION_DOMAINS: List[str] = [
    "www.youtube.com",
    "i.ytimg.com",
    "discord.com",
    "cdn.discordapp.com",
    "gateway.discord.gg",
    "x.com",
    "instagram.com",
    "cloudflare-ech.com",
    "rutracker.org",
    "ntc.party",
    "www.bbc.com",
    "proton.me",
    "soundcloud.com",
]

FULL_CALIBRATION_DOMAINS: List[str] = [
    # Соцсети и коммуникации
    "instagram.com",
    "facebook.com",
    "twitter.com",
    "x.com",
    "discord.com",
    "discord.gg",
    "linkedin.com",
    # Торрент-трекеры и онлайн-библиотеки
    "rutracker.org",
    "nnmclub.to",
    "rutor.info",
    "kinozal.tv",
    "flibusta.is",
    "archive.org",
    # Онлайн-кинотеатры и аниме
    "lostfilm.tv",
    "animego.org",
    "seasonvar.ru",
    "baskino.me",
    "hdrezka.ag",
    # Информационные порталы и независимые СМИ
    "meduza.io",
    "bbc.com",
    "dw.com",
    "svoboda.org",
    "currenttime.tv",
    "novayagazeta.eu",
    "themoscowtimes.com",
    "tvrain.tv",
    "echofm.online",
    "holod.media",
    "zona.media",
    "istories.media",
    "agentura.ru",
    "grani.ru",
    "charter97.org",
    "unian.net",
    "pravda.com.ua",
    "censor.net",
    "korrespondent.net",
    "tsn.ua",
    "telegraf.com.ua",
    "obozrevatel.com",
    "rbc.ua",
    "gordonua.com",
    "nv.ua",
    "hromadske.ua",
    # Правозащитные и общественные организации
    "amnesty.org",
    "hrw.org",
    "rsf.org",
    "memohrc.org",
    "gulagu.net",
    "ovd.info",
    "navalny.com",
    # Развлекательные и медиа ресурсы
    "pornhub.com",
    "xvideos.com",
    "xnxx.com",
    "redtube.com",
    "youporn.com",
    "chaturbate.com",
    "stripchat.com",
    "bonga-cams.com",
    "canva.com",
    "patreon.com",
    "boosty.to",
    "soundcloud.com",
    # Приватность, VPN и прокси
    "proton.me",
    "protonvpn.com",
    "protonmail.com",
    "nordvpn.com",
    "expressvpn.com",
    "surfshark.com",
    "mullvad.net",
    "windscribe.com",
    "hidemy.name",
    "cyberghostvpn.com",
    "vpngate.net",
    "torproject.org",
    "i2pproject.net",
    "tailscale.com",
    # Мессенджеры и голосовая связь
    "signal.org",
    "viber.com",
    "line.me",
    "zello.com",
    # Игры, графические стоки, музыка
    "chess.com",
    "metacritic.com",
    "boardgamegeek.com",
    "deviantart.com",
    "shutterstock.com",
    "pixabay.com",
    "unsplash.com",
    "quora.com",
    "scribd.com",
    "genius.com",
    "last.fm",
    # Видео, стриминг и гейминг
    "youtube.com",
    "i.ytimg.com",
    "twitch.tv",
    "steamcommunity.com",
    "steampowered.com",
    "roblox.com",
    # ИИ, разработка, базы знаний и сервисы
    "openai.com",
    "chatgpt.com",
    "claude.ai",
    "anthropic.com",
    "github.com",
    "reddit.com",
    "wikipedia.org",
    "notion.so",
    "figma.com",
    "spotify.com",
    "reuters.com",
    "bloomberg.com",
]

# Ключевые user-space стратегии, участвующие в калибровке
CALIBRATION_CANDIDATE_STRATEGIES: List[str] = [
    "multi_tls_record_frag",
    "combo_tlsrec_tcpsplit",
    "tcp_split_sni_mid",
    "tcp_overlap_sni",
    "tls_padding_split",
    "multi_split",
    "tls_record_frag",
    "disoob_sni",
    "boringssl_split",
    "direct",
]


def _resolve_domains_batch(
    domains: List[str],
    router: Optional[DNSRouter] = None,
    max_workers: int = 12,
) -> Dict[str, str]:
    """Один раз резолвит список доменов через hedged DoH (DNSRouter) с защитой от sinkhole."""
    dns = router if router is not None else DNSRouter(timeout=2.5, hedge_delay=0.25)
    resolved: Dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(domains) or 1))) as ex:
        futs = {ex.submit(dns.resolve, d): d for d in domains}
        for fut in as_completed(futs):
            dom = futs[fut]
            try:
                ips = fut.result()
            except Exception:
                ips = []
            if ips:
                resolved[dom] = ips[0]
    return resolved


# ---------------------------------------------------------------------------
# 2. Низкоуровневый зонд user-space стратегий
# ---------------------------------------------------------------------------

def probe_tls_strategy(
    domain: str,
    strategy: str,
    ip: Optional[str] = None,
    timeout: float = 2.5,
    dns_router: Optional[DNSRouter] = None,
) -> Tuple[bool, float, str]:
    """Отправляет тестовый TLS ClientHello с указанной стратегией к целевому домену.

    Возвращает: (success: bool, latency_ms: float, error_detail: str).
    """
    t0 = time.time()
    target_ip = ip
    if not target_ip:
        try:
            # Приоритет — hedged DoH (DNSRouter) с фильтрацией sinkhole 127.0.0.1
            if dns_router is not None:
                try:
                    ips = dns_router.resolve(domain)
                    if ips:
                        target_ip = ips[0]
                except Exception:
                    target_ip = None
            if not target_ip and resolve_fallback_dns is not None:
                try:
                    target_ip = resolve_fallback_dns(domain)
                except Exception:
                    target_ip = None
            if not target_ip:
                try:
                    try:
                        from flowguard.proxy import _resolve_system_dns
                    except ImportError:
                        from Floweryguard.proxy import _resolve_system_dns
                    addr_infos = _resolve_system_dns(domain, 443, min(1.5, timeout))
                    for ai in addr_infos:
                        ip_cand = ai[4][0]
                        if ip_cand and ":" not in ip_cand:
                            target_ip = ip_cand
                            break
                    if not target_ip and addr_infos:
                        target_ip = addr_infos[0][4][0]
                except ImportError:
                    target_ip = socket.gethostbyname(domain)
            if not target_ip:
                return False, (time.time() - t0) * 1000.0, "DNS timeout"
        except Exception as de:
            return False, 0.0, f"DNS error: {de}"

    family = socket.AF_INET6 if ":" in str(target_ip) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception as e:
            logger.debug("Failed setting TCP_NODELAY on probe socket: %s", e)

        time.sleep(random.uniform(0.010, 0.040))

        try:
            sock.connect((target_ip, 443))
        except (socket.timeout, TimeoutError):
            return False, (time.time() - t0) * 1000.0, "Connect timeout (TSPU drop)"
        except ConnectionResetError:
            return False, (time.time() - t0) * 1000.0, "Connect TCP RST (TSPU block)"
        except Exception as ce:
            return False, (time.time() - t0) * 1000.0, f"Connect failed: {ce}"

        try:
            ch = build_fake_client_hello(domain)
        except Exception as be:
            return False, (time.time() - t0) * 1000.0, f"ClientHello build failed: {be}"

        executor = STRATEGY_DISPATCH.get(strategy, StrategyExecutor.direct)
        try:
            executor(sock, ch, delay=random.uniform(0.001, 0.003))
        except Exception as se:
            return False, (time.time() - t0) * 1000.0, f"Send error: {se}"

        try:
            resp = sock.recv(2048)
            latency = (time.time() - t0) * 1000.0

            if resp and len(resp) >= 5 and resp[0] == 0x16:
                return True, latency, "TLS ServerHello OK"
            if resp and resp[0] == 0x15:
                alert_desc = f"0x{resp[-1]:02x}" if len(resp) >= 2 else "unknown"
                return False, latency, f"TLS Alert ({alert_desc})"
            if resp and resp.startswith(b"HTTP/"):
                return False, latency, "HTTP block page injection"
            if resp and len(resp) >= 5 and resp[0] == 0x17:
                return True, latency, "TLS Application Data OK"
            return False, latency, "Invalid TLS response (Silent drop / DPI block)"
        except (socket.timeout, TimeoutError):
            return False, (time.time() - t0) * 1000.0, "TSPU Timeout"
        except ConnectionResetError:
            return False, (time.time() - t0) * 1000.0, "TSPU TCP RST"
        except Exception as re_err:
            return False, (time.time() - t0) * 1000.0, str(re_err)
    finally:
        try:
            sock.close()
        except Exception as e:
            logger.debug("Error closing probe socket: %s", e)


def _resolve_probe_ip(
    domain: str,
    ip: Optional[str],
    timeout: float,
    dns_router: Optional[DNSRouter] = None,
) -> Tuple[Optional[str], str]:
    """Возвращает (target_ip, error_detail) через hedged DoH / fallback / системный DNS."""
    if ip:
        return ip, ""
    target_ip: Optional[str] = None
    try:
        if dns_router is not None:
            try:
                ips = dns_router.resolve(domain)
                if ips:
                    target_ip = ips[0]
            except Exception:
                target_ip = None
        if not target_ip and resolve_fallback_dns is not None:
            try:
                target_ip = resolve_fallback_dns(domain)
            except Exception:
                target_ip = None
        if not target_ip:
            try:
                try:
                    from flowguard.proxy import _resolve_system_dns
                except ImportError:
                    from Floweryguard.proxy import _resolve_system_dns
                addr_infos = _resolve_system_dns(domain, 443, min(1.5, timeout))
                for ai in addr_infos:
                    ip_cand = ai[4][0]
                    if ip_cand and ":" not in ip_cand:
                        target_ip = ip_cand
                        break
                if not target_ip and addr_infos:
                    target_ip = addr_infos[0][4][0]
            except ImportError:
                target_ip = socket.gethostbyname(domain)
        if not target_ip:
            return None, "DNS timeout"
        return target_ip, ""
    except Exception as de:
        return None, f"DNS error: {de}"


def probe_http_strategy(
    domain: str,
    strategy: str,
    ip: Optional[str] = None,
    timeout: float = 3.0,
    read_limit: int = 65536,
    path: str = "/",
    dns_router: Optional[DNSRouter] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[bool, float, str]:
    """Выполняет реальную HTTPS/HTTP-пробу с применением user-space стратегии на ClientHello.

    Использует ssl.MemoryBIO: извлекает реальный OpenSSL ClientHello, отправляет его
    через STRATEGY_DISPATCH[strategy], завершает TLS handshake, шлёт GET / HTTP/1.1,
    валидирует HTTP-статус и читает до read_limit байт с детекцией 16KB stall.
    """
    t0 = time.time()
    target_ip, dns_err = _resolve_probe_ip(domain, ip, timeout, dns_router=dns_router)
    if not target_ip:
        return False, (time.time() - t0) * 1000.0 if dns_err == "DNS timeout" else 0.0, dns_err

    family = socket.AF_INET6 if ":" in str(target_ip) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception as e:
            logger.debug("Failed setting TCP_NODELAY on HTTP probe socket: %s", e)

        time.sleep(random.uniform(0.010, 0.040))

        try:
            sock.connect((target_ip, 443))
        except (socket.timeout, TimeoutError):
            return False, (time.time() - t0) * 1000.0, "Connect timeout (TSPU drop)"
        except ConnectionResetError:
            return False, (time.time() - t0) * 1000.0, "Connect TCP RST (TSPU block)"
        except Exception as ce:
            return False, (time.time() - t0) * 1000.0, f"Connect failed: {ce}"

        in_bio = ssl.MemoryBIO()
        out_bio = ssl.MemoryBIO()
        ctx = ssl_context or ssl.create_default_context()
        ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_hostname=domain)

        # 1. Получаем реальный OpenSSL ClientHello и применяем стратегию
        try:
            ssl_obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError as exc:
            return False, (time.time() - t0) * 1000.0, f"TLS error: {exc}"

        ch_bytes = out_bio.read()
        executor = STRATEGY_DISPATCH.get(strategy, StrategyExecutor.direct)
        try:
            if ch_bytes:
                executor(sock, ch_bytes, delay=random.uniform(0.001, 0.003))
        except Exception as se:
            return False, (time.time() - t0) * 1000.0, f"Send error: {se}"

        def _flush_out() -> None:
            while out_bio.pending:
                data = out_bio.read()
                if data:
                    sock.sendall(data)

        # 2. Завершаем реальный TLS handshake
        deadline = time.monotonic() + max(0.5, float(timeout))
        saw_server_chunk = False
        while True:
            try:
                ssl_obj.do_handshake()
                _flush_out()
                break
            except ssl.SSLWantReadError:
                _flush_out()
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False, (time.time() - t0) * 1000.0, "TSPU Timeout"
                sock.settimeout(max(0.05, rem))
                try:
                    chunk = sock.recv(4096)
                except (socket.timeout, TimeoutError):
                    return False, (time.time() - t0) * 1000.0, "TSPU Timeout"
                except ConnectionResetError:
                    return False, (time.time() - t0) * 1000.0, "TSPU TCP RST"
                if not chunk:
                    return False, (time.time() - t0) * 1000.0, "Invalid TLS response (Silent drop / DPI block)"
                if not saw_server_chunk:
                    saw_server_chunk = True
                    if chunk.startswith(b"HTTP/"):
                        return False, (time.time() - t0) * 1000.0, "HTTP block page injection"
                    if len(chunk) >= 2 and chunk[0] == 0x15:
                        alert_desc = f"0x{chunk[-1]:02x}"
                        return False, (time.time() - t0) * 1000.0, f"TLS Alert ({alert_desc})"
                in_bio.write(chunk)
            except ssl.SSLWantWriteError:
                _flush_out()
            except ssl.SSLError as exc:
                return False, (time.time() - t0) * 1000.0, f"TLS error: {exc}"
            except ConnectionResetError:
                return False, (time.time() - t0) * 1000.0, "TSPU TCP RST"
            except Exception as exc:
                return False, (time.time() - t0) * 1000.0, str(exc)

        # 3. Отправляем реальный HTTP/1.1 GET и читаем тело до read_limit
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        try:
            ssl_obj.write(req)
            _flush_out()
        except ConnectionResetError:
            return False, (time.time() - t0) * 1000.0, "TSPU TCP RST"
        except Exception as exc:
            return False, (time.time() - t0) * 1000.0, f"HTTP send error: {exc}"

        read_deadline = time.monotonic() + max(float(timeout), 3.5)
        head_buf = bytearray()
        total = 0
        while total < read_limit:
            try:
                data = ssl_obj.read(min(16384, read_limit - total))
                if not data:
                    break
                if len(head_buf) < 256:
                    head_buf.extend(data[:256 - len(head_buf)])
                total += len(data)
            except ssl.SSLZeroReturnError:
                break
            except ssl.SSLWantReadError:
                _flush_out()
                rem = read_deadline - time.monotonic()
                if rem <= 0:
                    latency = (time.time() - t0) * 1000.0
                    if 10240 <= total <= 26624:
                        return False, latency, f"HTTP 16KB stall ({total}B)"
                    return False, latency, f"HTTP read timeout ({total}B)"
                sock.settimeout(max(0.05, rem))
                try:
                    raw = sock.recv(16384)
                except (socket.timeout, TimeoutError):
                    latency = (time.time() - t0) * 1000.0
                    if 10240 <= total <= 26624:
                        return False, latency, f"HTTP 16KB stall ({total}B)"
                    return False, latency, f"HTTP read timeout ({total}B)"
                except ConnectionResetError:
                    latency = (time.time() - t0) * 1000.0
                    if 10240 <= total <= 26624:
                        return False, latency, f"HTTP 16KB stall ({total}B)"
                    return False, latency, "TSPU TCP RST"
                if not raw:
                    break
                in_bio.write(raw)
            except ssl.SSLWantWriteError:
                _flush_out()
            except (socket.timeout, TimeoutError):
                latency = (time.time() - t0) * 1000.0
                if 10240 <= total <= 26624:
                    return False, latency, f"HTTP 16KB stall ({total}B)"
                return False, latency, f"HTTP read timeout ({total}B)"
            except ssl.SSLError as exc:
                return False, (time.time() - t0) * 1000.0, f"TLS error: {exc}"
            except ConnectionResetError:
                return False, (time.time() - t0) * 1000.0, "TSPU TCP RST"

        latency = (time.time() - t0) * 1000.0
        code = parse_http_status_code(bytes(head_buf))
        if code <= 0:
            return False, latency, "Invalid HTTP response"
        if not is_acceptable_http_probe_status(domain, code):
            return False, latency, f"HTTP {code} ({total}B)"
        size_str = f"{total // 1024}KB" if total >= 1024 else f"{total}B"
        return True, latency, f"HTTP {code} OK ({size_str})"
    finally:
        try:
            sock.close()
        except Exception as e:
            logger.debug("Error closing HTTP probe socket: %s", e)


# ---------------------------------------------------------------------------
# 3. Диспетчер калибровки (user-space + пакетный автосинтез winws2)
# ---------------------------------------------------------------------------

class StrategyCalibrator:
    """Управляет калибровкой user-space стратегий и пакетным автосинтезом winws2 (/24)."""

    CALIBRATION_MIN_INTERVAL: float = 45.0
    _last_calibration_time: float = 0.0

    def __init__(
        self,
        engine: Optional[ThompsonStrategySelector] = None,
        max_workers: int = 4,
        dns_router: Optional[DNSRouter] = None,
    ):
        self.engine = engine or get_strategy_engine()
        self.max_workers = min(16, max(1, max_workers))
        self._dns_router = dns_router
        self._cancel_flag = threading.Event()

    def cancel(self) -> None:
        """Сигнал прерывания калибровки."""
        self._cancel_flag.set()

    def run_packet_calibration(
        self,
        domains: List[str],
        bin_dir: str,
        network: str = "default",
        memory_path: Optional[str] = None,
        seeds_lua_path: Optional[str] = None,
        split_seqovl: int = 16,
        repeats: int = 6,
        max_targets: int = 24,
        ip_map: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Выполняет быстрый остаточный турнир winws2 и обновляет flowery-seeds.lua."""
        try:
            from flowguard.strategy_synthesizer import (
                TargetSpec,
                run_live_winws2_synthesis,
                select_canary_targets,
            )
        except ImportError:
            from Floweryguard.strategy_synthesizer import (
                TargetSpec,
                run_live_winws2_synthesis,
                select_canary_targets,
            )

        resolved = ip_map if ip_map is not None else _resolve_domains_batch(domains, router=self._dns_router)
        raw_targets = [TargetSpec(host=d, ip=ip) for d, ip in resolved.items() if ip]
        canary = select_canary_targets(raw_targets, limit=max_targets)
        if not canary:
            return {"ok": False, "error": "no_targets_resolved", "subnets_learned": 0}

        base_dir = get_app_base_dir()
        mem_file = memory_path or os.path.join(base_dir, "subnet_memory.json")
        lua_file = seeds_lua_path or os.path.join(base_dir, "flowery-seeds.lua")
        report = run_live_winws2_synthesis(
            bin_dir=bin_dir,
            targets=canary,
            network=network,
            memory_path=mem_file,
            seeds_lua_path=lua_file,
            split_seqovl=split_seqovl,
            repeats=repeats,
            confirm_primary=True,
        )
        return {
            "ok": True,
            "elapsed_ms": report.elapsed_ms,
            "probes_executed": report.probes_executed,
            "targets_tested": len(canary),
            "subnets_learned": len(report.subnet_assignments),
            "selected_labels": [g.label() for g in report.selected_genes],
            "memory_path": mem_file,
            "seeds_lua_path": lua_file,
        }

    def run_calibration(
        self,
        mode: str = "fast",
        progress_callback: Optional[Callable[[int, int, str, str, bool], None]] = None,
        reset_cancel: bool = False,
        synthesize_packet_seeds: bool = False,
        bin_dir: Optional[str] = None,
        network: str = "default",
        split_seqovl: int = 16,
        repeats: int = 6,
    ) -> Dict[str, Any]:
        """Запускает калибровку ('fast' или 'full') с единым DoH-резолвингом и опцией winws2-синтеза."""
        if reset_cancel:
            self._cancel_flag.clear()

        StrategyCalibrator._last_calibration_time = time.time()
        target_domains = FAST_CALIBRATION_DOMAINS if mode == "fast" else FULL_CALIBRATION_DOMAINS
        strategies_to_test = CALIBRATION_CANDIDATE_STRATEGIES

        if self._cancel_flag.is_set():
            return {
                "mode": mode,
                "total_domains": len(target_domains),
                "completed_probes": 0,
                "ranked_strategies": [],
                "winning_strategy": "combo_tlsrec_tcpsplit",
                "domain_matrix": {},
                "cancelled": True,
            }

        # Единый предварительный DoH-резолв (только при реальном запуске, не при unit-моках без роутера)
        ip_cache: Dict[str, str] = {}
        if self._dns_router is not None:
            ip_cache = _resolve_domains_batch(target_domains, router=self._dns_router, max_workers=min(12, len(target_domains)))

        total_probes = len(target_domains) * len(strategies_to_test)
        completed_probes = 0
        strat_stats: Dict[str, Dict[str, Any]] = {
            s: {"success": 0, "total": 0, "latency_sum": 0.0, "domains_won": 0, "stall_16k_count": 0}
            for s in strategies_to_test
        }
        domain_matrix: Dict[str, Dict[str, Tuple[bool, float]]] = {d: {} for d in target_domains}

        logger.info(
            "[Калибровка] Старт HTTP-режима '%s': %d доменов x %d стратегий (предзагружено IP: %d)",
            mode, len(target_domains), len(strategies_to_test), len(ip_cache),
        )

        tasks = [(d, s) for d in target_domains for s in strategies_to_test]
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_probe = {
                executor.submit(
                    probe_http_strategy,
                    domain,
                    strategy,
                    ip=ip_cache.get(domain),
                ) if domain in ip_cache else executor.submit(
                    probe_http_strategy,
                    domain,
                    strategy,
                ): (domain, strategy)
                for domain, strategy in tasks
            }

            for future in as_completed(future_to_probe):
                if self._cancel_flag.is_set():
                    logger.warning("[Калибровка] Прервано пользователем")
                    break

                domain, strategy = future_to_probe[future]
                completed_probes += 1

                try:
                    success, latency, detail = future.result()
                except Exception as e:
                    success, latency, detail = False, 0.0, str(e)

                domain_matrix[domain][strategy] = (success, latency)
                strat_stats[strategy]["total"] += 1
                if success:
                    strat_stats[strategy]["success"] += 1
                    strat_stats[strategy]["latency_sum"] += latency
                elif "16KB stall" in detail:
                    strat_stats[strategy]["stall_16k_count"] += 1

                if self.engine:
                    if success:
                        self.engine.record_success(domain, strategy, rtt_ms=latency, is_calibration=True)
                    else:
                        detail_low = detail.lower()
                        is_tspu = (
                            "TSPU" in detail
                            or "RST" in detail
                            or "Timeout" in detail
                            or "stall" in detail_low
                            or "block page" in detail_low
                        )
                        self.engine.record_failure(domain, strategy, is_tspu=is_tspu, is_calibration=True)

                if progress_callback:
                    progress_callback(completed_probes, total_probes, domain, strategy, success)

        logger.info("[Калибровка] HTTP-калибровка стратегий завершена; боевые веса strategy_scores.json не изменялись")

        for domain, strats in domain_matrix.items():
            successful = [(s, lat) for s, (succ, lat) in strats.items() if succ]
            if successful:
                best_for_domain = min(successful, key=lambda x: x[1])[0]
                strat_stats[best_for_domain]["domains_won"] += 1

        ranked_strategies = []
        for s, data in strat_stats.items():
            tot = data["total"] or 1
            succ = data["success"]
            rate = (succ / tot) * 100.0
            avg_lat = (data["latency_sum"] / succ) if succ > 0 else 999.0
            ranked_strategies.append({
                "strategy": s,
                "success_count": succ,
                "total_count": tot,
                "success_rate": rate,
                "avg_latency": avg_lat,
                "domains_won": data["domains_won"],
                "stall_16k_count": data["stall_16k_count"],
            })

        ranked_strategies.sort(key=lambda x: (-x["success_rate"], x["avg_latency"]))
        winner = ranked_strategies[0]["strategy"] if ranked_strategies else "combo_tlsrec_tcpsplit"

        report: Dict[str, Any] = {
            "mode": mode,
            "total_domains": len(target_domains),
            "completed_probes": completed_probes,
            "ranked_strategies": ranked_strategies,
            "winning_strategy": winner,
            "domain_matrix": domain_matrix,
        }

        if synthesize_packet_seeds and bin_dir and not self._cancel_flag.is_set():
            try:
                report["packet_synthesis"] = self.run_packet_calibration(
                    domains=target_domains,
                    bin_dir=bin_dir,
                    network=network,
                    split_seqovl=split_seqovl,
                    repeats=repeats,
                    max_targets=16 if mode == "fast" else 28,
                    ip_map=ip_cache if ip_cache else None,
                )
            except Exception as exc:
                logger.warning("[Калибровка] Ошибка пакетного автосинтеза winws2: %s", exc)
                report["packet_synthesis"] = {"ok": False, "error": str(exc)}

        return report


class WarmUpHarvester:
    """Проактивный фоновый сборщик (Warm-Up Harvester) для прогрева user-space стратегий.

    При активной TCP-фильтрации winws2 автоматически пропускает user-space пробы,
    чтобы не плодить двойную нагрузку и ложные отказы.
    """

    def __init__(
        self,
        strategy_engine,
        whitelist_domains: Optional[Iterable[str]] = None,
        delay_start: float = 3.0,
        interval: float = 1.5,
    ):
        self.strategy_engine = strategy_engine
        self.whitelist_domains = set(whitelist_domains or ())
        self.delay_start = delay_start
        self.interval = interval
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="WarmUpHarvester")
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._thread = None

    def _get_target_domains(self) -> List[str]:
        targets: List[str] = []
        priority_domains = [
            "www.youtube.com",
            "i.ytimg.com",
            "discord.com",
            "cdn.discordapp.com",
            "gateway.discord.gg",
            "x.com",
            "instagram.com",
            "rutracker.org",
            "ntc.party",
            "www.bbc.com",
            "proton.me",
            "meduza.io",
            "lostfilm.tv",
            "nnmclub.to",
            "archive.org",
            "cloudflare-ech.com",
            "twitch.tv",
        ]
        targets.extend(priority_domains)

        try:
            from flowguard.strategy import is_domestic_domain
        except ImportError:
            try:
                from Floweryguard.strategy import is_domestic_domain
            except ImportError:
                is_domestic_domain = lambda d: False

        for d in sorted(self.whitelist_domains):
            if d and not is_domestic_domain(d) and d not in targets:
                targets.append(d)

        return targets[:25]

    def _run(self) -> None:
        if self._stop_event.wait(self.delay_start):
            return

        # При активном пакетном движке winws2 TCP прогревать user-space стратегии бессмысленно.
        try:
            if is_winws_tcp_filtering_active(strict=True):
                logger.info("[WarmUpHarvester] Активен пакетный TCP-движок winws2 — user-space прогрев пропущен")
                return
        except Exception:
            pass

        targets = self._get_target_domains()
        logger.info("[WarmUpHarvester] Запуск проактивного прогрева стратегий для %d доменов...", len(targets))
        router = DNSRouter(timeout=2.0, hedge_delay=0.25)
        try:
            for domain in targets:
                if self._stop_event.is_set():
                    break
                try:
                    scores = self.strategy_engine.get_scores_for_key(domain)
                    if scores:
                        top_alpha = max(ab[0] for ab in scores.values())
                        if top_alpha >= 5.0:
                            continue

                    strat = self.strategy_engine.select_strategy(domain)
                    success, latency, _ = probe_http_strategy(domain, strat, timeout=2.5, dns_router=router)
                    if success:
                        self.strategy_engine.record_success(domain, strat, rtt_ms=latency, is_calibration=True)
                        logger.debug("[WarmUpHarvester] Прогрет %s -> %s (latency=%.1fms)", domain, strat, latency)
                    else:
                        fb_strat = self.strategy_engine.get_fallback_strategy(domain, failed_strategy=strat)
                        if fb_strat != strat:
                            success_fb, lat_fb, _ = probe_http_strategy(domain, fb_strat, timeout=2.5, dns_router=router)
                            if success_fb:
                                self.strategy_engine.record_success(domain, fb_strat, rtt_ms=lat_fb, is_calibration=True)
                                self.strategy_engine.record_failure(domain, strat, is_tspu=True, is_calibration=True)
                                logger.debug("[WarmUpHarvester] Fallback прогрет %s -> %s", domain, fb_strat)
                except Exception as e:
                    logger.debug("[WarmUpHarvester] Ошибка зондирования %s: %s", domain, e)

                if self._stop_event.wait(self.interval):
                    break
        finally:
            router.close()

        logger.info("[WarmUpHarvester] Проактивный прогрев стратегий завершен.")


def print_calibration_report(report: Dict[str, Any], elapsed: float) -> None:
    """Форматированный вывод отчета калибровки (включая итог пакетного синтеза winws2)."""
    ranked = report.get("ranked_strategies", [])
    winner = report.get("winning_strategy", "combo_tlsrec_tcpsplit")

    print("\033[1;92m" + "=" * 74 + "\033[0m")
    print(f"\033[1;97m       РЕЗУЛЬТАТЫ КАЛИБРОВКИ ({elapsed:.1f} сек, {report.get('completed_probes', 0)} проверок)\033[0m")
    print("\033[1;92m" + "=" * 74 + "\033[0m\n")
    print(f"  {'Стратегия':<24} {'Успех':<14} {'Ср. пинг':<10} {'Доменов выиграно':<18} {'Рейтинг'}")
    print("  " + "-" * 72)

    for i, r in enumerate(ranked):
        s_name = r["strategy"]
        rate_str = f"{r['success_rate']:.1f}% ({r['success_count']}/{r['total_count']})"
        lat_str = f"{r['avg_latency']:.0f} ms" if r["success_count"] > 0 else "—"
        won_str = str(r["domains_won"])
        if r["success_rate"] >= 90.0:
            stars = "\033[92m★★★★★\033[0m"
        elif r["success_rate"] >= 75.0:
            stars = "\033[92m★★★★☆\033[0m"
        elif r["success_rate"] >= 50.0:
            stars = "\033[93m★★★☆☆\033[0m"
        elif r["success_rate"] >= 25.0:
            stars = "\033[91m★★☆☆☆\033[0m"
        else:
            stars = "\033[91m★☆☆☆☆\033[0m"
        marker = "\033[1;92m🏆 [ЛИДЕР]\033[0m" if i == 0 else ""
        stall_cnt = int(r.get("stall_16k_count", 0) or 0)
        stall_str = f" \033[91m[16KB stall: {stall_cnt}]\033[0m" if stall_cnt > 0 else ""
        print(f"  {s_name:<24} {rate_str:<14} {lat_str:<10} {won_str:<18} {stars} {marker}{stall_str}")

    ps = report.get("packet_synthesis")
    if isinstance(ps, dict):
        if ps.get("ok"):
            print(
                f"\n\033[92m[+] Пакетный автосинтез winws2 завершён за {ps['elapsed_ms']:.0f} мс: "
                f"проб={ps['probes_executed']}, /24-подсетей={ps['subnets_learned']}\033[0m"
            )
            print(f"    -> Выбранные слоты: {', '.join(ps.get('selected_labels', []))}")
            print(f"    -> Lua seeds: {ps.get('seeds_lua_path')}")
        else:
            print(f"\n\033[93m[!] Пакетный автосинтез winws2 пропущен/ошибка: {ps.get('error')}\033[0m")

    print("\n\033[92m[+] HTTP-калибровка стратегий завершена (боевые веса strategy_scores.json не изменялись).\033[0m")
    print(f"\033[96m[+] Оптимальная user-space стратегия: \033[1;97m{winner}\033[0m\n")
    logger.info("Калибровка завершена за %.1fs (%d проверок). Оптимальная стратегия: %s", elapsed, report.get("completed_probes", 0), winner)


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Калибровка стратегий Flowery (user-space + winws2)")
    parser.add_argument("--mode", choices=["fast", "quick", "full"], default="full", help="Режим: fast или full")
    parser.add_argument("--workers", type=int, default=16, help="Количество параллельных сокет-воркеров")
    parser.add_argument("--with-winws2", action="store_true", help="Дополнительно выполнить автосинтез слотов winws2 (/24)")
    args = parser.parse_args()

    m = "fast" if args.mode in ("fast", "quick") else "full"
    engine = get_strategy_engine()
    router = DNSRouter(timeout=2.5, hedge_delay=0.25)
    calibrator = StrategyCalibrator(engine=engine, max_workers=args.workers, dns_router=router)
    bin_dir = os.path.join(get_app_base_dir(), "zapret_bin") if args.with_winws2 else None

    last_len = [0]

    def on_progress(current: int, total: int, domain: str, strategy: str, success: bool):
        pct = int((current / total) * 100) if total else 0
        bar_len = 20
        filled = int(bar_len * (current / total)) if total else 0
        bar = "█" * filled + "░" * (bar_len - filled)
        status_icon = "\033[92m✓\033[0m" if success else "\033[91m✗\033[0m"
        line = f"\r\033[96m[{bar}] {pct:>3}%\033[0m ({current}/{total}) {status_icon} {domain:<24} -> {strategy:<22}"
        pad = max(0, last_len[0] - len(line))
        sys.stdout.write(line + " " * pad)
        sys.stdout.flush()
        last_len[0] = len(line)

    desc = f"Быстрая ({len(FAST_CALIBRATION_DOMAINS)} сервисов)" if m == "fast" else f"Полная ({len(FULL_CALIBRATION_DOMAINS)} сервисов)"
    print(f"\033[1;96m[*] Запуск калибровки: {desc} (потоков: {args.workers})...\033[0m")
    t0 = time.time()
    try:
        report = calibrator.run_calibration(
            mode=m,
            progress_callback=on_progress,
            synthesize_packet_seeds=bool(args.with_winws2),
            bin_dir=bin_dir,
        )
    finally:
        router.close()
    elapsed = time.time() - t0
    print("\n")
    print_calibration_report(report, elapsed)


if __name__ == "__main__":
    main()
