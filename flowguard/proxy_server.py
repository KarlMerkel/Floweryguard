"""Тонкий асинхронный прокси-сервер Flowery v2.0 (stdlib asyncio).

Предназначен для работы поверх PacketEngine (winws2):
- Неблокирующий приём до max_connections (по умолчанию 2048) одновременных
  keep-alive соединений без создания тысяч потоков ОС.
- Hedged DoH с фильтрацией sinkhole через DNSRouter.
- Единое состояние маршрутов RouteState с SYN-tarpit cooldown (15с -> 45с -> 120с).
- Асинхронный Happy Eyeballs со стаггером 150 мс.
- Двунаправленная прокачка с TransferProgress (16 КБ stall на границе TLS-записи)
  и корректным half-close write_eof().
- Синхронная обёртка start()/stop() для совместимости с main.py и PowerWatchdog.
"""

import asyncio
import ipaddress
import socket
import threading
import time
from typing import Callable, List, Optional, Tuple

try:
    from flowguard.dns_router import DNSRouter, filter_public_ips, is_bogon_or_sinkhole_ip
    from flowguard.http_handler import (
        build_ncsi_response,
        is_ncsi_request,
        obfuscate_http_host,
        parse_connect_target,
        parse_http_target,
        rewrite_request_target,
        strip_proxy_connection_header,
    )
    from flowguard.logger import get_logger
    from flowguard.packet_engine import is_winws_tcp_filtering_active
    from flowguard.route_recovery import CDN_RECOVERY_CANDIDATES, recovery_tls_port_allowed
    from flowguard.route_state import RouteState, TransferProgress
    from flowguard.tls_parser import is_replayable_client_hello, parse_sni
    from flowguard.tls_relay import build_strategy_plan, fragment_client_hello
except ImportError:
    from Floweryguard.dns_router import DNSRouter, filter_public_ips, is_bogon_or_sinkhole_ip
    from Floweryguard.http_handler import (
        build_ncsi_response,
        is_ncsi_request,
        obfuscate_http_host,
        parse_connect_target,
        parse_http_target,
        rewrite_request_target,
        strip_proxy_connection_header,
    )
    from Floweryguard.logger import get_logger
    from Floweryguard.packet_engine import is_winws_tcp_filtering_active
    from Floweryguard.route_recovery import CDN_RECOVERY_CANDIDATES, recovery_tls_port_allowed
    from Floweryguard.route_state import RouteState, TransferProgress
    from Floweryguard.tls_parser import is_replayable_client_hello, parse_sni
    from Floweryguard.tls_relay import build_strategy_plan, fragment_client_hello

logger = get_logger("AsyncProxy")

_CLOUDFLARE_EDGE_PREFIXES = (
    "162.159.",
    "104.16.", "104.17.", "104.18.", "104.19.", "104.20.",
    "104.21.", "104.22.", "104.23.", "104.24.", "104.25.",
    "104.26.", "104.27.",
    "172.64.", "172.65.", "172.66.", "172.67.",
)


def _is_cf_edge_ip(ip: str) -> bool:
    return bool(ip) and ip.startswith(_CLOUDFLARE_EDGE_PREFIXES)


def _is_literal_ip(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip())
        return True
    except ValueError:
        return False


class AsyncProxyServer:
    """Лёгкий asyncio HTTP/HTTPS-прокси (Packet-first, Proxy-assist)."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8118,
        dns_router: Optional[DNSRouter] = None,
        route_state: Optional[RouteState] = None,
        winws_tcp_checker: Optional[Callable[[], bool]] = None,
        max_connections: int = 2048,
        connect_timeout: float = 3.0,
        tls_probe_timeout: float = 2.2,
        idle_timeout: float = 90.0,
        fragment_delay: float = 0.001,
        http_host_obfuscation: bool = True,
        ncsi_spoof: bool = False,
        allow_ipv6: bool = False,
        network: str = "default",
    ):
        self.host = host
        self.port = port
        self.dns_router = dns_router if dns_router is not None else DNSRouter()
        self.route_state = route_state if route_state is not None else RouteState()
        self._winws_tcp_checker = winws_tcp_checker or (lambda: is_winws_tcp_filtering_active(strict=True))
        self.max_connections = max_connections
        self.connect_timeout = connect_timeout
        self.tls_probe_timeout = tls_probe_timeout
        self.idle_timeout = idle_timeout
        self.fragment_delay = fragment_delay
        self.http_host_obfuscation = http_host_obfuscation
        self.ncsi_spoof = ncsi_spoof
        self.allow_ipv6 = allow_ipv6
        self.network = network

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._start_error: Optional[BaseException] = None
        self._sem: Optional[asyncio.Semaphore] = None
        self.is_running = False

    def start(self, timeout: float = 5.0) -> None:
        """Запускает event loop в выделенном фоновом потоке и ждёт открытия порта."""
        if self.is_running:
            return
        self._ready.clear()
        self._start_error = None
        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="FloweryAsyncProxyLoop",
        )
        self._thread.start()
        if not self._ready.wait(timeout=timeout):
            raise RuntimeError("AsyncProxyServer не успел запуститься")
        if self._start_error is not None:
            raise self._start_error

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._sem = asyncio.Semaphore(self.max_connections)
        try:
            self._server = loop.run_until_complete(
                asyncio.start_server(
                    self._handle_client,
                    self.host,
                    self.port,
                    reuse_address=True,
                    backlog=512,
                )
            )
            if self._server.sockets:
                self.port = self._server.sockets[0].getsockname()[1]
            self.is_running = True
            self._ready.set()
            logger.info("[AsyncProxy] Запущен на %s:%d (max_connections=%d)", self.host, self.port, self.max_connections)
            loop.run_forever()
        except BaseException as exc:
            self._start_error = exc
            self.is_running = False
            self._ready.set()
        finally:
            try:
                if self._server is not None:
                    self._server.close()
                    loop.run_until_complete(self._server.wait_closed())
            except Exception:
                pass
            pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
            for task in pending:
                task.cancel()
            if pending:
                try:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                except Exception:
                    pass
            loop.close()
            self._loop = None
            self._server = None
            self.is_running = False

    def stop(self, timeout: float = 3.0) -> None:
        """Корректно останавливает event loop и закрывает серверный сокет."""
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
        self.is_running = False

    def flush_stale_caches(self) -> None:
        """Очищает DNS-кэш и маршрутное состояние (например, после сна или смены сети)."""
        self.dns_router.clear_cache()
        self.route_state.clear()

    def _resolve_candidates(self, host: str, port: int) -> List[str]:
        if _is_literal_ip(host):
            return [] if is_bogon_or_sinkhole_ip(host) else [host]
        ips = self.dns_router.resolve(host, qtype=1, allow_ipv6=self.allow_ipv6, network=self.network)
        if not ips:
            try:
                family = socket.AF_UNSPEC if self.allow_ipv6 else socket.AF_INET
                infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
                ips = filter_public_ips([i[4][0] for i in infos], allow_ipv6=self.allow_ipv6)
            except OSError:
                ips = []
        ranked = self.route_state.health.rank(self.network, host, port, ips)
        return self.route_state.filter_candidates(self.network, host, port, ranked)

    async def _connect_happy_eyeballs(
        self,
        host: str,
        port: int,
        candidates: List[str],
        stagger: float = 0.15,
    ) -> Optional[Tuple[str, asyncio.StreamReader, asyncio.StreamWriter]]:
        """Асинхронный Happy Eyeballs со стаггером 150 мс и учётом SYN-cooldown."""
        if not candidates:
            return None

        async def _dial(ip: str):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=self.connect_timeout,
                )
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                return ip, reader, writer
            except (OSError, asyncio.TimeoutError):
                self.route_state.record_connect_failure(self.network, host, port, ip)
                return None

        tasks: List[asyncio.Task] = []
        winner = None
        for idx, ip in enumerate(candidates[:4]):
            tasks.append(asyncio.create_task(_dial(ip)))
            if idx + 1 < len(candidates[:4]):
                done, _ = await asyncio.wait(tasks, timeout=stagger, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    res = t.result()
                    if res is not None:
                        winner = res
                        break
                if winner is not None:
                    break
        if winner is None and tasks:
            pending = {t for t in tasks if not t.done()}
            for t in tasks:
                if t.done() and t.result() is not None:
                    winner = t.result()
                    break
            while winner is None and pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    res = t.result()
                    if res is not None:
                        winner = res
                        break
        for t in tasks:
            if not t.done():
                t.cancel()
            else:
                try:
                    res = t.result()
                except Exception:
                    res = None
                if res is not None and res is not winner:
                    await self._safe_close_writer(res[2])
        return winner

    async def _collect_client_hello(
        self,
        reader: asyncio.StreamReader,
        data: bytes,
        timeout: float = 5.0,
        limit: int = 65536,
    ) -> bytes:
        """Асинхронно дочитывает полный TLS ClientHello через границы TCP-сегментов."""
        if not data or data[0] != 0x16:
            return data
        deadline = time.monotonic() + min(5.0, max(0.2, timeout))

        async def _read_to(size: int) -> None:
            nonlocal data
            if size > limit:
                raise ValueError("ClientHello превышает ограничение размера")
            while len(data) < size:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise asyncio.TimeoutError("Истёк срок получения ClientHello")
                chunk = await asyncio.wait_for(reader.read(size - len(data)), timeout=rem)
                if not chunk:
                    raise asyncio.IncompleteReadError(data, size)
                data += chunk

        await _read_to(2)
        if data[1] != 3:
            return data
        offset = 0
        handshake = bytearray()
        while True:
            await _read_to(offset + 5)
            if data[offset] != 0x16 or data[offset + 1] != 3:
                raise ValueError("Неожиданная TLS-запись внутри ClientHello")
            record_size = int.from_bytes(data[offset + 3:offset + 5], "big")
            if not 0 < record_size <= 16384:
                raise ValueError("Некорректная длина TLS-записи")
            end = offset + 5 + record_size
            await _read_to(end)
            handshake.extend(data[offset + 5:end])
            if not handshake or handshake[0] != 1:
                return data
            if len(handshake) >= 4:
                expected = 4 + int.from_bytes(handshake[1:4], "big")
                if expected > limit:
                    raise ValueError("ClientHello превышает ограничение размера")
                if len(handshake) >= expected:
                    return data
            offset = end

    def _ordered_strategies(
        self,
        host: str,
        port: int,
        ip: str,
        winws_active: bool,
        replayable: bool,
    ) -> List[str]:
        """Формирует порядок стратегий с учётом winws2 и памяти RouteHealth."""
        if winws_active and replayable:
            base = ["direct", "direct", "combo_tlsrec_tcpsplit", "multi_tls_record_frag"]
        else:
            base = build_strategy_plan(winws_tcp_active=winws_active, max_attempts=3)
        if not replayable:
            return base[:1]
        progressing = list(self.route_state.health.progressing_strategies(self.network, host, port, ip))
        stalled = set(self.route_state.health.stalled_strategies(self.network, host, port, ip))
        proven: List[str] = [s for s in progressing if s in base]
        neutral: List[str] = []
        suspect: List[str] = []
        for strat in base:
            if strat in proven:
                continue
            if strat in stalled:
                suspect.append(strat)
            else:
                neutral.append(strat)
        return proven + neutral + suspect

    async def _send_client_hello(self, writer: asyncio.StreamWriter, hello: bytes, strategy: str) -> None:
        segments = fragment_client_hello(hello, strategy)
        for idx, seg in enumerate(segments):
            writer.write(seg)
            await writer.drain()
            if self.fragment_delay > 0 and idx + 1 < len(segments):
                await asyncio.sleep(self.fragment_delay)

    async def _open_tls_tunnel(
        self,
        host: str,
        port: int,
        hello: bytes,
    ) -> Optional[Tuple[str, str, asyncio.StreamReader, asyncio.StreamWriter, bytes]]:
        """Подбирает рабочий (IP, strategy) до отправки данных приложения."""
        effective_host = host
        parsed = parse_sni(hello)
        if parsed and parsed[0]:
            effective_host = parsed[0]

        loop = asyncio.get_running_loop()
        candidates = await loop.run_in_executor(None, self._resolve_candidates, effective_host, port)
        if not candidates:
            return None

        try:
            winws_active = bool(self._winws_tcp_checker())
        except Exception:
            winws_active = False

        replayable = is_replayable_client_hello(hello)
        max_ips = 6
        primary_ips = list(candidates[:max_ips])
        deadline = time.monotonic() + 12.0
        tried_ips = set()

        async def _attempt_ip(
            ip: str,
            strategies: List[str],
            ip_budget: float,
        ) -> Optional[Tuple[str, str, asyncio.StreamReader, asyncio.StreamWriter, bytes]]:
            ip_deadline = min(deadline, time.monotonic() + ip_budget)
            for strat_idx, strat in enumerate(strategies):
                rem = ip_deadline - time.monotonic()
                if rem <= 0.05:
                    break
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port),
                        timeout=min(self.connect_timeout, rem),
                    )
                except (OSError, asyncio.TimeoutError):
                    self.route_state.record_connect_failure(self.network, effective_host, port, ip)
                    break  # SYN-отказ — сразу следующий IP, без повторов в этот же адрес!

                sock = writer.get_extra_info("socket")
                if sock is not None:
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                try:
                    await self._send_client_hello(writer, hello, strat)
                    step_cap = 1.6 if (len(primary_ips) > 1 and strat_idx == 0) else self.tls_probe_timeout
                    probe_to = min(step_cap, max(0.2, ip_deadline - time.monotonic()))
                    first_resp = await asyncio.wait_for(reader.read(16384), timeout=probe_to)
                    # Отбрасываем пустой ответ, TLS Alert (0x15) и HTTP-заглушку на порту 443.
                    if (
                        first_resp
                        and first_resp[0] != 0x15
                        and not first_resp.startswith((b"HTTP/1.1 ", b"HTTP/1.0 "))
                    ):
                        self.route_state.syn_cooldown.record_success(self.network, effective_host, port, ip)
                        return ip, strat, reader, writer, first_resp
                    self.route_state.record_transfer_outcome(
                        self.network, effective_host, port, ip, strat, "suspect"
                    )
                except (OSError, asyncio.TimeoutError):
                    self.route_state.record_transfer_outcome(
                        self.network, effective_host, port, ip, strat, "suspect"
                    )
                await self._safe_close_writer(writer)
                if not replayable:
                    return None
                # Небольшая пауза перед повтором на том же IP, чтобы circular завершил переключение.
                if winws_active and strat_idx + 1 < len(strategies):
                    await asyncio.sleep(0.15)
            return None

        # 1. Основные адреса DNS с ограниченным бюджетом на каждый IP,
        # чтобы один мёртвый адрес не съедал весь общий deadline.
        per_ip_budget = 3.8 if len(primary_ips) > 1 else 8.0
        for ip in primary_ips:
            if time.monotonic() >= deadline:
                break
            tried_ips.add(ip)
            strategies = self._ordered_strategies(effective_host, port, ip, winws_active, replayable)
            res = await _attempt_ip(ip, strategies, per_ip_budget)
            if res is not None:
                return res
            if not replayable:
                return None

        # 2. Резервный CDN-обход только после отказа ВСЕХ DNS-адресов и только
        # для доменов, уже указывавших на ту же Anycast-семью (без закреплённых IP
        # сайтов). Клиент всё равно строго проверяет TLS-сертификат имени.
        if (
            replayable
            and not _is_literal_ip(effective_host)
            and recovery_tls_port_allowed(effective_host, port)
            and any(_is_cf_edge_ip(ip) for ip in primary_ips)
            and time.monotonic() < deadline
        ):
            recent = [
                ip for ip in self.route_state.health.proven_ips(self.network, port)
                if (_is_cf_edge_ip(ip) or ip in CDN_RECOVERY_CANDIDATES)
                and not is_bogon_or_sinkhole_ip(ip)
                and ip not in tried_ips
            ]
            cdn_pool = list(dict.fromkeys(
                recent + [ip for ip in CDN_RECOVERY_CANDIDATES if ip not in tried_ips]
            ))[:4]
            fallback_strategies = ["combo_tlsrec_tcpsplit", "multi_tls_record_frag"]
            for ip in cdn_pool:
                if time.monotonic() >= deadline:
                    break
                res = await _attempt_ip(ip, fallback_strategies, 2.5)
                if res is not None:
                    logger.info(
                        "[AsyncProxy] Резервный CDN-маршрут %s:%d -> %s (%s)",
                        effective_host, port, ip, res[1],
                    )
                    return res
        return None

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
        host: str,
        port: int,
        ip: str,
        strategy: str,
        initial_server_bytes: bytes = b"",
    ) -> None:
        progress = TransferProgress()
        if initial_server_bytes:
            progress.observe_initial(initial_server_bytes)
        reason = "closed"

        async def _pipe_c2s() -> None:
            nonlocal reason
            try:
                while True:
                    data = await asyncio.wait_for(client_reader.read(65536), timeout=self.idle_timeout)
                    if not data:
                        progress.client_closed_at = time.monotonic()
                        if up_writer.can_write_eof():
                            up_writer.write_eof()
                        reason = "client_eof"
                        return
                    progress.sent(len(data), time.monotonic())
                    up_writer.write(data)
                    await up_writer.drain()
            except asyncio.TimeoutError:
                reason = "idle_timeout"
            except (ConnectionResetError, BrokenPipeError, OSError):
                reason = "client_reset"

        async def _pipe_s2c() -> None:
            nonlocal reason
            try:
                while True:
                    data = await asyncio.wait_for(up_reader.read(65536), timeout=self.idle_timeout)
                    if not data:
                        if client_writer.can_write_eof():
                            client_writer.write_eof()
                        reason = "server_eof"
                        return
                    progress.received(len(data), time.monotonic(), data=data)
                    client_writer.write(data)
                    await client_writer.drain()
            except asyncio.TimeoutError:
                reason = "idle_timeout"
            except (ConnectionResetError, BrokenPipeError, OSError):
                reason = "server_error"

        t_c2s = asyncio.create_task(_pipe_c2s())
        t_s2c = asyncio.create_task(_pipe_s2c())
        try:
            done, pending = await asyncio.wait({t_c2s, t_s2c}, return_when=asyncio.FIRST_COMPLETED)
            if t_s2c in done and not t_c2s.done():
                t_c2s.cancel()
            elif t_c2s in done and not t_s2c.done():
                try:
                    await asyncio.wait_for(t_s2c, timeout=5.0)
                except asyncio.TimeoutError:
                    t_s2c.cancel()
            for t in pending:
                if not t.done():
                    try:
                        await t
                    except asyncio.CancelledError:
                        pass
        finally:
            outcome = progress.finish(reason, time.monotonic())
            self.route_state.record_transfer_outcome(self.network, host, port, ip, strategy, outcome)

    async def _relay_socks_stream(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
        host: str,
        port: int,
        ip: str,
    ) -> Optional[asyncio.StreamWriter]:
        """Определяет TLS / non-TLS / server-first поток поверх установленного SOCKS-туннеля."""
        c_task = asyncio.create_task(client_reader.read(16384))
        s_task = asyncio.create_task(up_reader.read(16384))
        done, pending = await asyncio.wait(
            {c_task, s_task},
            timeout=min(self.idle_timeout, 5.0),
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        if not done:
            await self._relay(client_reader, client_writer, up_reader, up_writer, host, port, ip, "direct")
            return up_writer

        if s_task in done and c_task not in done:
            try:
                s_first = s_task.result()
            except Exception:
                return up_writer
            if not s_first:
                return up_writer
            client_writer.write(s_first)
            await client_writer.drain()
            await self._relay(
                client_reader, client_writer, up_reader, up_writer,
                host, port, ip, "direct", initial_server_bytes=s_first,
            )
            return up_writer

        try:
            first_packet = c_task.result()
        except Exception:
            return up_writer
        if not first_packet:
            return up_writer

        if first_packet[:1] == b"\x16":
            try:
                first_packet = await self._collect_client_hello(client_reader, first_packet, timeout=5.0)
            except (ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError):
                return up_writer
            await self._safe_close_writer(up_writer)
            res = await self._open_tls_tunnel(host, port, first_packet)
            if res is None:
                return None
            tls_ip, strat, tls_reader, tls_writer, first_resp = res
            client_writer.write(first_resp)
            await client_writer.drain()
            await self._relay(
                client_reader, client_writer, tls_reader, tls_writer,
                host, port, tls_ip, strat, initial_server_bytes=first_resp,
            )
            return tls_writer

        up_writer.write(first_packet)
        await up_writer.drain()
        await self._relay(client_reader, client_writer, up_reader, up_writer, host, port, ip, "direct")
        return up_writer

    async def _handle_socks5(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> Optional[asyncio.StreamWriter]:
        """Обрабатывает клиентское подключение по SOCKS5 (RFC 1928, TCP CONNECT)."""
        nmethods = (await asyncio.wait_for(client_reader.readexactly(1), timeout=15.0))[0]
        methods = await asyncio.wait_for(client_reader.readexactly(nmethods), timeout=15.0)
        if 0x00 not in methods:
            client_writer.write(b"\x05\xff")
            await client_writer.drain()
            return None
        client_writer.write(b"\x05\x00")
        await client_writer.drain()

        req_hdr = await asyncio.wait_for(client_reader.readexactly(4), timeout=15.0)
        req_ver, cmd, _rsv, atyp = req_hdr
        if req_ver != 0x05:
            return None
        if cmd != 0x01:
            client_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return None

        if atyp == 0x01:
            host = socket.inet_ntoa(await asyncio.wait_for(client_reader.readexactly(4), timeout=15.0))
        elif atyp == 0x03:
            dlen = (await asyncio.wait_for(client_reader.readexactly(1), timeout=15.0))[0]
            if dlen == 0:
                client_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await client_writer.drain()
                return None
            raw_host = await asyncio.wait_for(client_reader.readexactly(dlen), timeout=15.0)
            host = raw_host.decode("utf-8", errors="ignore").strip() or raw_host.decode("latin1", errors="ignore")
        elif atyp == 0x04:
            raw_ip = await asyncio.wait_for(client_reader.readexactly(16), timeout=15.0)
            host = socket.inet_ntop(socket.AF_INET6, raw_ip)
        else:
            client_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return None

        port = int.from_bytes(await asyncio.wait_for(client_reader.readexactly(2), timeout=15.0), "big")
        loop = asyncio.get_running_loop()
        candidates = await loop.run_in_executor(None, self._resolve_candidates, host, port)
        dialed = await self._connect_happy_eyeballs(host, port, candidates)
        if dialed is None:
            client_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return None
        ip, up_reader, up_writer = dialed
        client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await client_writer.drain()
        return await self._relay_socks_stream(client_reader, client_writer, up_reader, up_writer, host, port, ip)

    async def _handle_socks4(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> Optional[asyncio.StreamWriter]:
        """Обрабатывает клиентское подключение по SOCKS4 / SOCKS4a (TCP CONNECT)."""
        header = await asyncio.wait_for(client_reader.readexactly(7), timeout=15.0)
        cmd = header[0]
        port = int.from_bytes(header[1:3], "big")
        ip_bytes = header[3:7]
        await asyncio.wait_for(client_reader.readuntil(b"\x00"), timeout=15.0)
        if cmd != 0x01:
            client_writer.write(b"\x00\x5b\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return None

        if ip_bytes[:3] == b"\x00\x00\x00" and ip_bytes[3] != 0:
            raw_host = (await asyncio.wait_for(client_reader.readuntil(b"\x00"), timeout=15.0))[:-1]
            host = raw_host.decode("utf-8", errors="ignore").strip() or raw_host.decode("latin1", errors="ignore")
        else:
            host = socket.inet_ntoa(ip_bytes)

        loop = asyncio.get_running_loop()
        candidates = await loop.run_in_executor(None, self._resolve_candidates, host, port)
        dialed = await self._connect_happy_eyeballs(host, port, candidates)
        if dialed is None:
            client_writer.write(b"\x00\x5b\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return None
        ip, up_reader, up_writer = dialed
        client_writer.write(b"\x00\x5a\x00\x00\x00\x00\x00\x00")
        await client_writer.drain()
        return await self._relay_socks_stream(client_reader, client_writer, up_reader, up_writer, host, port, ip)

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if self._sem is None:
            await self._safe_close_writer(client_writer)
            return
        async with self._sem:
            up_writer: Optional[asyncio.StreamWriter] = None
            try:
                first_byte = await asyncio.wait_for(client_reader.readexactly(1), timeout=15.0)
                if first_byte == b"\x05":
                    up_writer = await self._handle_socks5(client_reader, client_writer)
                    return
                if first_byte == b"\x04":
                    up_writer = await self._handle_socks4(client_reader, client_writer)
                    return
                if not (65 <= first_byte[0] <= 90 or 97 <= first_byte[0] <= 122):
                    return
                head = first_byte + await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=15.0)
                first_line = head.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
                parts = first_line.split()
                if len(parts) < 2:
                    return
                method, target = parts[0].upper(), parts[1]

                if method == "CONNECT":
                    host, port = parse_connect_target(target)
                    client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await client_writer.drain()
                    first_packet = await asyncio.wait_for(client_reader.read(16384), timeout=15.0)
                    if not first_packet:
                        return
                    if first_packet[0] == 0x16:
                        try:
                            first_packet = await self._collect_client_hello(
                                client_reader, first_packet, timeout=5.0
                            )
                        except (ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError):
                            return
                        res = await self._open_tls_tunnel(host, port, first_packet)
                        if res is None:
                            return
                        ip, strat, up_reader, up_writer, first_resp = res
                        client_writer.write(first_resp)
                        await client_writer.drain()
                        await self._relay(
                            client_reader, client_writer, up_reader, up_writer,
                            host, port, ip, strat, initial_server_bytes=first_resp,
                        )
                    else:
                        loop = asyncio.get_running_loop()
                        candidates = await loop.run_in_executor(None, self._resolve_candidates, host, port)
                        dialed = await self._connect_happy_eyeballs(host, port, candidates)
                        if dialed is None:
                            return
                        ip, up_reader, up_writer = dialed
                        up_writer.write(first_packet)
                        await up_writer.drain()
                        await self._relay(
                            client_reader, client_writer, up_reader, up_writer,
                            host, port, ip, "direct",
                        )
                    return

                # Обычный HTTP-запрос
                host, port, path = parse_http_target(head, target)
                if self.ncsi_spoof and is_ncsi_request(host, path):
                    client_writer.write(build_ncsi_response(host, path))
                    await client_writer.drain()
                    return

                req = strip_proxy_connection_header(rewrite_request_target(head, target, path))
                req = obfuscate_http_host(req, enabled=self.http_host_obfuscation)
                loop = asyncio.get_running_loop()
                candidates = await loop.run_in_executor(None, self._resolve_candidates, host, port)
                dialed = await self._connect_happy_eyeballs(host, port, candidates)
                if dialed is None:
                    client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await client_writer.drain()
                    return
                ip, up_reader, up_writer = dialed
                up_writer.write(req)
                await up_writer.drain()
                await self._relay(
                    client_reader, client_writer, up_reader, up_writer,
                    host, port, ip, "http",
                )
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError):
                pass
            finally:
                if up_writer is not None:
                    await self._safe_close_writer(up_writer)
                await self._safe_close_writer(client_writer)

    @staticmethod
    async def _safe_close_writer(writer: asyncio.StreamWriter) -> None:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


__all__ = ["AsyncProxyServer"]
