"""Тесты архитектуры Flowery v2.0 (Packet-first + RouteState + DNSRouter + AsyncProxyServer)."""
import asyncio
import concurrent.futures
import socket
import struct
import threading
import time
import unittest
from unittest.mock import Mock, patch

from flowguard.config import DEFAULT_CONFIG
from flowguard.dns_router import DNSRouter, filter_public_ips, is_bogon_or_sinkhole_ip, parse_https_ech_config
from flowguard.doh_resolver import DNS_PRESETS
from flowguard.http_handler import (
    is_replayable_http_request,
    obfuscate_http_host,
    parse_connect_target,
    parse_http_target,
    strip_proxy_connection_header,
)
from flowguard.packet_engine import (
    PacketEngine,
    PacketProfile,
    ZERO_UDP_BLOB,
    invalidate_tcp_status_cache,
)
from flowguard.proxy_server import AsyncProxyServer
from flowguard.route_state import RouteState, SynCooldownTracker
from flowguard.tls_relay import build_strategy_plan, fragment_client_hello


def _build_client_hello(sni: str = "arbitrary.example") -> bytes:
    sb = sni.encode("ascii")
    sni_list = b"\x00" + struct.pack("!H", len(sb)) + sb
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list) + 2) + struct.pack("!H", len(sni_list)) + sni_list
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class TestPacketEngineV2(unittest.TestCase):
    def test_zero_blob_udp_mode_keeps_cleanup_marker(self):
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig")
        self.assertEqual(pe.udp_voice_mode, "blob")
        args_default = pe.build_winws2_args()
        self.assertTrue(any(a.startswith("--blob=flowery_discord_udp:@") for a in args_default))
        self.assertTrue(any("fake:blob=flowery_quic_udp:repeats=6" in a for a in args_default))
        self.assertTrue(any("fake:blob=flowery_stun_udp:repeats=6" in a for a in args_default))

        args = pe.build_winws2_args(udp_voice_mode="zero_blob")
        self.assertTrue(any(a.startswith("--blob=flowery_discord_udp:@") for a in args))
        self.assertTrue(any(f"fake:blob={ZERO_UDP_BLOB}:repeats=2" in a for a in args))
        self.assertTrue(any("circular:fails=2:retrans=2" in a for a in args))
        self.assertTrue(any("tcp_md5" in a and "strategy=1" in a for a in args))
        self.assertTrue(any("multidisorder:pos=1,midsld:strategy=2" in a for a in args))
        self.assertTrue(any("multisplit:pos=1,sniext+1,midsld:seqovl=2:seqovl_pattern=0x0000:strategy=3" in a for a in args))
        self.assertTrue(any("hostfakesplit:midhost=midsld" in a and "strategy=1" in a for a in args))

    def test_dynamic_l7_filters_keep_voice_dtls_untouched(self):
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig")
        args = pe.build_winws2_args()
        first_new = args.index("--new")
        head = args[:first_new]
        self.assertTrue(any("windivert_part.tls_anyport.txt" in a for a in head))
        self.assertFalse(any("windivert_part.dtls.txt" in a for a in head))
        self.assertIn("--filter-l7=discord,stun", head)
        self.assertIn("--out-range=-n4", head)
        self.assertIn("--payload=discord_ip_discovery", head)
        self.assertIn("--payload=stun", head)
        self.assertNotIn("--payload=dtls_client_hello", head)
        self.assertTrue(any("fake:blob=flowery_quic_udp:repeats=6" in a for a in head))
        self.assertTrue(any("fake:blob=flowery_stun_udp:repeats=6" in a for a in head))
        # Убедимся, что discord_media фильтр не прибит к ручному списку портов
        import os
        dm_path = os.path.join(pe.filter_dir, "windivert_part.discord_media.txt")
        with open(dm_path, "r", encoding="utf-8") as f:
            dm_txt = f.read()
        self.assertNotIn("DstPort", dm_txt)
        self.assertIn("0x00010046", dm_txt)
        self.assertIn("0x00020046", dm_txt)

    def test_apply_profile_restarts_only_on_arg_change(self):
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig")
        pe.managed_by_us = True
        pe._last_args = pe.build_args()
        pe.stop = Mock()
        pe.start = Mock(return_value=True)
        with patch.object(pe, "is_running", return_value=True):
            # Без изменений — перезапуска быть не должно
            self.assertFalse(pe.apply_profile(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig"))
            pe.stop.assert_not_called()
            # Смена fooling — перезапуск выполняется
            self.assertTrue(pe.apply_profile(tcp_fooling="badseq"))
            pe.stop.assert_called_once()
            pe.start.assert_called_once()

    def test_default_dns_is_cloudflare(self):
        self.assertEqual(DEFAULT_CONFIG["dns"]["server"], "Cloudflare")
        self.assertEqual(DEFAULT_CONFIG["dns"]["primary"], "1.1.1.1")
        self.assertEqual(DEFAULT_CONFIG["dns"]["doh_url"], DNS_PRESETS["cloudflare"].doh_url)

    def test_packet_engine_status_dataclass(self):
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig")
        with patch("flowguard.packet_engine.is_system_winws_running", return_value=False):
            st = pe.status()
        self.assertFalse(st.running)
        self.assertEqual(st.engine, "none")
        self.assertEqual(st.mode, "hybrid")
        invalidate_tcp_status_cache()


class TestRouteStateAndSynCooldown(unittest.TestCase):
    def test_syn_cooldown_exponential_and_per_host_scope(self):
        now = [100.0]
        tracker = SynCooldownTracker(clock=lambda: now[0])
        self.assertEqual(tracker.record_syn_failure("home", "a.example", 443, "93.184.216.34"), 15.0)
        self.assertTrue(tracker.is_cooling_down("home", "a.example", 443, "93.184.216.34"))
        # Чужой домен не блокируется
        self.assertFalse(tracker.is_cooling_down("home", "b.example", 443, "93.184.216.34"))
        self.assertEqual(tracker.record_syn_failure("home", "a.example", 443, "93.184.216.34"), 45.0)
        self.assertEqual(tracker.record_syn_failure("home", "a.example", 443, "93.184.216.34"), 120.0)

        rs = RouteState(syn_cooldown=tracker)
        ordered = rs.filter_candidates("home", "a.example", 443, ["93.184.216.34", "93.184.216.35"])
        self.assertEqual(ordered, ["93.184.216.35"])
        # Если все адреса на cooldown, список не опустошается
        self.assertEqual(rs.filter_candidates("home", "a.example", 443, ["93.184.216.34"]), ["93.184.216.34"])

        now[0] += 130.0
        self.assertFalse(tracker.is_cooling_down("home", "a.example", 443, "93.184.216.34"))


class TestDNSRouterV2(unittest.TestCase):
    def test_sinkhole_filtered_and_fails_over_to_next_provider(self):
        class FakeResolver:
            def __init__(self, answers, delay=0.0):
                self._answers = answers
                self._delay = delay

            def resolve(self, host, qtype=1):
                if self._delay:
                    time.sleep(self._delay)
                return self._answers

        mapping = {
            "Cloudflare": FakeResolver(["127.0.0.1", "0.0.0.0"]),
            "Google": FakeResolver(["104.21.5.10"]),
        }
        router = DNSRouter(
            providers=(DNS_PRESETS["cloudflare"], DNS_PRESETS["google"]),
            hedge_delay=0.25,
            resolver_factory=lambda p, t: mapping[p.name],
        )
        try:
            ips = router.resolve("arbitrary.example")
            self.assertEqual(ips, ["104.21.5.10"])
        finally:
            router.close()

    def test_hedged_doh_picks_fast_secondary_when_primary_stalls(self):
        class FakeResolver:
            def __init__(self, answers, delay):
                self._answers = answers
                self._delay = delay

            def resolve(self, host, qtype=1):
                time.sleep(self._delay)
                return self._answers

        mapping = {
            "Cloudflare": FakeResolver(["104.16.1.1"], delay=0.6),
            "Google": FakeResolver(["8.8.4.4"], delay=0.01),
        }
        router = DNSRouter(
            providers=(DNS_PRESETS["cloudflare"], DNS_PRESETS["google"]),
            hedge_delay=0.05,
            resolver_factory=lambda p, t: mapping[p.name],
        )
        try:
            t0 = time.monotonic()
            ips = router.resolve("hedged.example")
            dt = time.monotonic() - t0
            self.assertEqual(ips, ["8.8.4.4"])
            self.assertLess(dt, 0.35)
        finally:
            router.close()

    def test_filter_public_ips(self):
        self.assertEqual(
            filter_public_ips(["127.0.0.1", "10.0.0.1", "::ffff:127.0.0.1", "1.1.1.1", "2606:4700::1"], allow_ipv6=False),
            ["1.1.1.1"],
        )
        self.assertTrue(is_bogon_or_sinkhole_ip("198.18.0.1"))
        self.assertFalse(is_bogon_or_sinkhole_ip("1.1.1.1"))


class TestHttpHandlerAndTlsRelay(unittest.TestCase):
    def test_http_handler_helpers(self):
        req = b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nContent-Length: 4\r\n\r\nHost: x"
        self.assertFalse(is_replayable_http_request(req))
        stripped = strip_proxy_connection_header(req)
        self.assertNotIn(b"Proxy-Connection:", stripped)
        obf = obfuscate_http_host(stripped, enabled=True)
        self.assertIn(b"\r\nhoSt: example.com\r\n", obf)
        self.assertTrue(obf.endswith(b"Host: x"))
        self.assertEqual(parse_connect_target("[::1]:8443"), ("::1", 8443))
        self.assertEqual(parse_http_target(b"GET /p HTTP/1.1\r\nHost: ex.org:8080\r\n\r\n", "/p"), ("ex.org", 8080, "/p"))

    def test_tls_relay_strategy_plan_and_integrity(self):
        self.assertEqual(build_strategy_plan(winws_tcp_active=True)[0], "direct")
        self.assertEqual(build_strategy_plan(winws_tcp_active=False)[0], "combo_tlsrec_tcpsplit")
        hello = _build_client_hello("arbitrary.example")
        segs = fragment_client_hello(hello, "multi_tls_record_frag")
        self.assertGreaterEqual(len(segs), 4)

        def _payload(buf):
            out = bytearray()
            off = 0
            while off + 5 <= len(buf) and buf[off] == 0x16:
                rlen = struct.unpack("!H", buf[off + 3:off + 5])[0]
                out.extend(buf[off + 5:off + 5 + rlen])
                off += 5 + rlen
            return bytes(out)

        self.assertEqual(_payload(b"".join(segs)), _payload(hello))


class TestAsyncProxyServerLoopback(unittest.TestCase):
    def test_50_concurrent_connections_no_double_desync(self):
        # Локальный echo-сервер имитирует апстрим
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(128)
        up_port = srv.getsockname()[1]
        stop_evt = threading.Event()

        def _accept():
            srv.settimeout(0.2)
            while not stop_evt.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_handle_up, args=(c,), daemon=True).start()

        def _handle_up(c):
            try:
                data = c.recv(4096)
                if data:
                    c.sendall(b"OK:" + data)
            finally:
                c.close()

        threading.Thread(target=_accept, daemon=True).start()

        class LoopbackDNS:
            def resolve(self, host, qtype=1, allow_ipv6=False, network="default"):
                return ["127.0.0.1"]

            def clear_cache(self):
                pass

        proxy = AsyncProxyServer(
            host="127.0.0.1",
            port=0,
            dns_router=LoopbackDNS(),  # type: ignore[arg-type]
            winws_tcp_checker=lambda: True,
            max_connections=128,
            idle_timeout=5.0,
        )
        # Подменяем резолвер напрямую, т.к. 127.0.0.1 отфильтровывается is_bogon_or_sinkhole_ip
        proxy._resolve_candidates = lambda host, port: ["127.0.0.1"]  # type: ignore[method-assign]
        proxy.start()
        try:
            def _client(i):
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                    s.sendall(f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode())
                    hdr = s.recv(1024)
                    if b"200 Connection Established" not in hdr:
                        return False
                    payload = f"MSG-{i}".encode()
                    s.sendall(payload)
                    resp = s.recv(1024)
                    return resp == b"OK:" + payload

            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
                results = list(ex.map(_client, range(50)))
            self.assertEqual(sum(results), 50)
        finally:
            proxy.stop()
            stop_evt.set()
            srv.close()

    def test_packet_engine_opt_in_quic_desync_filter_before_new(self):
        pe_off = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig")
        off_args = pe_off.build_winws2_args()
        self.assertFalse(any("windivert_part.quic_initial_ietf.txt" in a for a in off_args))
        self.assertNotIn("--filter-l7=quic", off_args)
        self.assertNotIn("--payload=quic_initial", off_args)
        pe_on = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig", enable_quic_desync=True)
        args = pe_on.build_winws2_args()
        first_new = args.index("--new")
        self.assertTrue(any("windivert_part.quic_initial_ietf.txt" in a for a in args[:first_new]))
        self.assertIn("--filter-l7=quic", args[first_new:])
        self.assertTrue(any("flowery_quic_udp" in a for a in args[first_new:]))

    def test_parse_https_ech_config_rfc9460(self):
        ech_bytes = b"\x00\x20\xfe\x0d" + b"\xab" * 16
        rdata = struct.pack("!H", 1) + b"\x00" + struct.pack("!HH", 1, 3) + b"\x02h2" + struct.pack("!HH", 5, len(ech_bytes)) + ech_bytes
        self.assertEqual(parse_https_ech_config(rdata), ech_bytes)
        no_ech = struct.pack("!H", 1) + b"\x00" + struct.pack("!HH", 1, 3) + b"\x02h2"
        self.assertIsNone(parse_https_ech_config(no_ech))

    def test_async_proxy_rejects_tls_alert_and_retries(self):
        import asyncio
        state = {"n": 0}

        async def fake_server(reader, writer):
            state["n"] += 1
            await reader.read(4096)
            if state["n"] == 1:
                writer.write(b"\x15\x03\x03\x00\x02\x02\x28")
            else:
                writer.write(b"\x16\x03\x03\x00\x05hello")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        async def run():
            srv = await asyncio.start_server(fake_server, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            try:
                proxy = AsyncProxyServer(
                    host="127.0.0.1",
                    port=0,
                    dns_router=Mock(),
                    winws_tcp_checker=lambda: True,
                    connect_timeout=1.0,
                    tls_probe_timeout=1.0,
                )
                proxy._resolve_candidates = lambda host, p: ["127.0.0.1"]  # type: ignore[method-assign]
                hello = _build_client_hello("alert.example")
                res = await proxy._open_tls_tunnel("alert.example", port, hello)
                self.assertIsNotNone(res)
                _, strat, _, writer, first_resp = res
                self.assertEqual(strat, "direct")
                self.assertEqual(first_resp[0], 0x16)
                writer.close()
                await writer.wait_closed()
                self.assertEqual(state["n"], 2)
            finally:
                srv.close()
                await srv.wait_closed()

        asyncio.run(run())

    def test_async_proxy_collects_fragmented_client_hello(self):
        hello = _build_client_hello("frag.example")
        self.assertGreater(len(hello), 40)

        async def run():
            reader = asyncio.StreamReader()
            first = hello[:12]
            reader.feed_data(hello[12:30])

            async def feed_rest():
                await asyncio.sleep(0.02)
                reader.feed_data(hello[30:])
                reader.feed_eof()

            proxy = AsyncProxyServer(host="127.0.0.1", port=0, dns_router=Mock())
            task = asyncio.create_task(feed_rest())
            assembled = await proxy._collect_client_hello(reader, first, timeout=2.0)
            await task
            self.assertEqual(assembled, hello)

        asyncio.run(run())

    def test_async_proxy_ordered_strategies_uses_route_health(self):
        proxy = AsyncProxyServer(host="127.0.0.1", port=0, dns_router=Mock())
        proxy.route_state.health.record_strategy("default", "h.example", 443, "93.184.216.34", "direct", "suspect")
        proxy.route_state.health.record_strategy("default", "h.example", 443, "93.184.216.34", "multi_tls_record_frag", "progress")
        ordered = proxy._ordered_strategies("h.example", 443, "93.184.216.34", winws_active=True, replayable=True)
        self.assertEqual(ordered[0], "multi_tls_record_frag")
        self.assertEqual(ordered[-1], "direct")

    def test_async_proxy_falls_back_to_proven_cdn_after_primary_exhaustion(self):
        tried = []

        async def run():
            srv = await asyncio.start_server(
                lambda r, w: self._reply_server_hello(r, w),
                "127.0.0.1", 0,
            )
            port = srv.sockets[0].getsockname()[1]
            try:
                proxy = AsyncProxyServer(
                    host="127.0.0.1", port=0, dns_router=Mock(),
                    winws_tcp_checker=lambda: True, connect_timeout=0.5, tls_probe_timeout=0.5,
                )
                # Первичные адреса принадлежат CF-диапазону, но эмулируем их отказ
                proxy._resolve_candidates = lambda host, p: ["104.20.1.154", "104.20.2.154"]  # type: ignore[method-assign]
                # Добавляем 104.21.32.39 в proven_ips для текущего порта
                proxy.route_state.health.record("default", "other.example", 443, "104.21.32.39", "progress")
                orig_open = asyncio.open_connection

                async def fake_open(ip, p):
                    tried.append(ip)
                    if ip == "104.21.32.39":
                        return await orig_open("127.0.0.1", port)
                    raise OSError("simulated primary drop")

                hello = _build_client_hello("cdn.example")
                with patch("flowguard.proxy_server.asyncio.open_connection", side_effect=fake_open):
                    res = await proxy._open_tls_tunnel("cdn.example", 443, hello)
                self.assertIsNotNone(res)
                ip, strat, _, writer, resp = res
                self.assertEqual(ip, "104.21.32.39")
                self.assertEqual(strat, "combo_tlsrec_tcpsplit")
                self.assertEqual(resp[0], 0x16)
                writer.close()
                await writer.wait_closed()
                self.assertEqual(tried[:3], ["104.20.1.154", "104.20.2.154", "104.21.32.39"])
            finally:
                srv.close()
                await srv.wait_closed()

        asyncio.run(run())

    @staticmethod
    async def _reply_server_hello(reader, writer):
        # Реальный TLS-сервер ждёт полный ClientHello перед ответом, не закрывая
        # сокет после первого фрагмента multi-segment отправки.
        buf = bytearray()
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=0.05)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            buf.extend(chunk)
        writer.write(b"\x16\x03\x03\x00\x05hello")
        await writer.drain()
        writer.close()
        await writer.wait_closed()


if __name__ == "__main__":
    unittest.main()
