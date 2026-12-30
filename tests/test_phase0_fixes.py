"""Регрессионные тесты Фазы 0 (общие алгоритмические исправления, без привязки к сайтам)."""
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from flowguard.doh_resolver import DoHProvider, DoHResolver, DNSResponse
from flowguard.proxy import (
    DPIBypassProxy,
    GOOGLE_VIDEO_ANYCAST_IPS,
    YOUTUBE_WEB_ANYCAST_IPS,
    _RESOLVED_IPS_CACHE,
    _WORKING_IP_CACHE,
    _get_socket_meta,
)
from flowguard.route_evidence import RouteEvidence, RouteKey, classify_transfer
from flowguard.route_health import RouteHealth, TransferProgress
from flowguard.route_recovery import CDN_RECOVERY_CANDIDATES, RecoveryRoutes
from flowguard.strategy import ThompsonStrategySelector
from flowguard.system_proxy import SystemProxyManager
from flowguard.tls_parser import (
    create_multi_tls_record_fragments,
    create_tls_record_fragments,
    parse_sni,
)
from flowguard.tls_transport import relay_tls
from flowguard.ttl_fix import MTUManager, TTLManager
from flowguard.voice_helper import (
    PID_FILE,
    VoiceHelper,
    cleanup_orphaned_winws,
    is_system_winws_running,
    is_winws_tcp_filtering_active,
)


def _build_client_hello_body(sni: str, extra_ext_size: int = 0) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_list = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list) + 2) + struct.pack("!H", len(sni_list)) + sni_list
    exts = sni_ext
    if extra_ext_size > 0:
        exts = struct.pack("!HH", 0x0033, extra_ext_size) + (b"\x42" * extra_ext_size) + sni_ext
    body = (
        b"\x03\x03"
        + (b"\x01" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _wrap_multi_record_hello(sni: str, first_chunk_len: int = 600, extra_ext_size: int = 1100) -> bytes:
    hs = _build_client_hello_body(sni, extra_ext_size=extra_ext_size)
    part1 = hs[:first_chunk_len]
    part2 = hs[first_chunk_len:]
    rec1 = b"\x16\x03\x01" + struct.pack("!H", len(part1)) + part1
    rec2 = b"\x16\x03\x03" + struct.pack("!H", len(part2)) + part2
    return rec1 + rec2


class TestPhase0StallAndRecovery(unittest.TestCase):
    def test_h2_frame_after_complete_16kb_record_closes_on_short_idle_and_marks_suspect(self):
        client, upstream = Mock(), Mock()
        client.recv.side_effect = [b"GET-request", b"h2-window-update"]
        rec = b"\x17\x03\x03" + (16000).to_bytes(2, "big") + b"x" * 16000
        upstream.recv.return_value = rec
        client.send.side_effect = lambda d: len(d)
        upstream.send.side_effect = lambda d: len(d)

        now = [0.0]
        events = iter([(0.0, client), (0.5, upstream), (1.0, client)])

        def ready(readers, writers, *_):
            if writers:
                return [], writers, []
            ev = next(events, None)
            if ev is None:
                now[0] += 1.0
                return [], [], []
            now[0], src = ev
            return [src], [], []

        with patch("flowguard.tls_transport.select.select", side_effect=ready), \
             patch("flowguard.tls_transport.time.monotonic", side_effect=lambda: now[0]):
            progress, reason = relay_tls(client, upstream, lambda: True, 15, 65536, Mock(), Mock())

        self.assertEqual(reason, "idle_timeout")
        self.assertLessEqual(now[0], 17.0)
        self.assertFalse(progress.incomplete_record)
        self.assertEqual(progress.finish(reason, now[0]), "suspect")
        self.assertEqual(classify_transfer(progress, reason), "response_timeout")

    def test_client_reset_after_16kb_complete_record_wait_marks_suspect(self):
        progress = TransferProgress()
        progress.observe_initial(b"\x16\x03\x03" + b"a" * 1323)
        progress.sent(300, now=0.0)
        complete_15k = b"\x17\x03\x03" + (15000).to_bytes(2, "big") + b"b" * 15000
        progress.received(len(complete_15k), now=0.5, data=complete_15k)
        self.assertFalse(progress.incomplete_record)
        self.assertEqual(progress.finish("client_reset", now=4.0), "suspect")
        # Мгновенная отмена (< 3 с) не наказывает маршрут
        self.assertEqual(progress.finish("client_reset", now=1.5), "unknown")

    def test_long_lived_stalled_start_uses_short_idle(self):
        client, upstream = Mock(), Mock()
        client.recv.return_value = b"upgrade-request"
        client.send.side_effect = lambda d: len(d)
        upstream.send.side_effect = lambda d: len(d)
        now = [0.0]
        events = iter([(0.0, client)])

        def ready(readers, writers, *_):
            if writers:
                return [], writers, []
            ev = next(events, None)
            if ev is None:
                now[0] += 1.0
                return [], [], []
            now[0], src = ev
            return [src], [], []

        with patch("flowguard.tls_transport.select.select", side_effect=ready), \
             patch("flowguard.tls_transport.time.monotonic", side_effect=lambda: now[0]):
            progress, reason = relay_tls(
                client, upstream, lambda: True, 15, 65536, Mock(), Mock(), long_lived=True
            )
        self.assertEqual(reason, "idle_timeout")
        self.assertLessEqual(now[0], 16.0)
        self.assertEqual(progress.finish(reason, now[0]), "suspect")

    def test_recovery_routes_schedule_runs_multiple_hosts_and_deduplicates_key(self):
        recovery = RecoveryRoutes()
        self.addCleanup(recovery.close)
        gate = threading.Event()
        started = []
        lock = threading.Lock()

        def job(name):
            with lock:
                started.append(name)
            gate.wait(2.0)

        try:
            self.assertTrue(recovery.schedule(lambda: job("a"), key=("wifi", "a.example", 443)))
            # Дубликат того же scope отбрасывается
            self.assertFalse(recovery.schedule(lambda: job("a2"), key=("wifi", "a.example", 443)))
            # Другой scope принимается и не теряется
            self.assertTrue(recovery.schedule(lambda: job("b"), key=("wifi", "b.example", 443)))
            self.assertTrue(recovery.schedule(lambda: job("c"), key=("wifi", "c.example", 443)))
        finally:
            gate.set()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and len(started) < 3:
            time.sleep(0.02)
        self.assertEqual(set(started), {"a", "b", "c"})

    def test_flush_stale_caches_clears_new_routing_subsystems(self):
        proxy = object.__new__(DPIBypassProxy)
        proxy.route_health = RouteHealth()
        proxy.route_evidence = RouteEvidence()
        proxy.route_recovery = RecoveryRoutes()
        self.addCleanup(proxy.route_recovery.close)
        proxy.doh_harvester = Mock(_cache={"k": "v"})
        proxy.dns_failover = Mock(cache={"k": "v"}, _active_resolver=Mock(cache={"r": "v"}))
        proxy.route_health.record("wifi", "arbitrary.example", 443, "8.6.112.0", "progress")
        route = RouteKey("wifi", "arbitrary.example", 443, "8.6.112.0", "direct")
        from flowguard.route_evidence import Observation
        proxy.route_evidence.record(Observation(route, "1", "client", "server_error", 0.0, 0.1))
        proxy.route_recovery._states[("wifi", "arbitrary.example", 443)] = {"route": ("8.6.112.0", "direct"), "expires": 9999999999}

        proxy.flush_stale_caches()

        self.assertEqual(proxy.route_health.status("wifi", "arbitrary.example", 443, "8.6.112.0"), "unknown")
        self.assertEqual(proxy.route_evidence.summary(route).attempts, 0)
        self.assertIsNone(proxy.route_recovery.get("wifi", "arbitrary.example", 443))
        self.assertEqual(proxy.doh_harvester._cache, {})
        self.assertEqual(proxy.dns_failover.cache, {})
        self.assertEqual(proxy.dns_failover._active_resolver.cache, {})


class TestPhase0RoutingAndCaches(unittest.TestCase):
    def setUp(self):
        for cache in (_WORKING_IP_CACHE, _RESOLVED_IPS_CACHE):
            cache.clear()
            self.addCleanup(cache.clear)
        self.proxy = object.__new__(DPIBypassProxy)
        self.proxy.timeout = 2
        self.proxy.config = None
        self.proxy.is_running = True
        self.proxy.dns_failover = None
        self.proxy.doh_harvester = None
        self.proxy.strategy_engine = Mock(_current_network="wifi")
        self.proxy.strategy_engine.allowed_strategy.side_effect = lambda s: s
        self.proxy.strategy_engine.get_user_override.return_value = None
        self.proxy.route_health = RouteHealth()
        self.proxy.route_evidence = RouteEvidence()
        self.proxy.route_recovery = Mock()
        self.proxy.route_recovery.get.return_value = None

    def test_working_ip_cache_has_bounded_default_ttl(self):
        self.assertIsNotNone(_WORKING_IP_CACHE._default_ttl)
        self.assertLessEqual(_WORKING_IP_CACHE._default_ttl, 300.0)

    def test_ytimg_keeps_dns_order_before_youtube_anycast(self):
        dns_ip = "192.0.2.55"
        _RESOLVED_IPS_CACHE.set(self.proxy._resolved_cache_key("i.ytimg.com"), (time.time(), [dns_ip]))
        sock = Mock(spec=socket.socket)
        sock.connect_ex.return_value = 0
        with patch("flowguard.proxy.socket.socket", return_value=sock):
            res = self.proxy._connect_target("i.ytimg.com", 443)
        self.assertIsNotNone(res)
        self.assertEqual(_get_socket_meta(res)["target_ip"], dns_ip)
        self.assertNotIn(dns_ip, YOUTUBE_WEB_ANYCAST_IPS)

    def test_googlevideo_never_uses_static_anycast_pool(self):
        host = "rr9---sn-arbitrary.googlevideo.com"
        with patch("flowguard.proxy._resolve_system_dns", return_value=[]), \
             patch("flowguard.proxy.resolve_fallback_dns", return_value=None):
            res = self.proxy._connect_target(host, 443)
        self.assertIsNone(res)
        self.assertTrue(len(GOOGLE_VIDEO_ANYCAST_IPS) > 0)

    def test_discover_tls_route_prioritizes_proven_cdn_recovery_candidates(self):
        host = "cdn.discordapp.com"
        self.proxy.route_health.record("wifi", host, 443, CDN_RECOVERY_CANDIDATES[1], "progress")
        self.proxy.route_recovery.find.return_value = None
        self.proxy._discover_tls_route(host, 443, "direct", 2.0)
        pairs = self.proxy.route_recovery.find.call_args.args[3]
        first_ips = [ip for ip, _ in pairs[:len(CDN_RECOVERY_CANDIDATES)]]
        self.assertEqual(first_ips[0], CDN_RECOVERY_CANDIDATES[1])


class TestPhase0TlsScoresVoiceCleanDoh(unittest.TestCase):
    def test_multi_record_pqc_client_hello_parse_and_fragment(self):
        hello = _wrap_multi_record_hello("arbitrary.example", first_chunk_len=600, extra_ext_size=1100)
        parsed = parse_sni(hello)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed[0], "arbitrary.example")
        host, start, length = parsed
        self.assertEqual(hello[start:start + length], host.encode("ascii"))

        frags = create_tls_record_fragments(hello)
        self.assertEqual(len(frags), 2)
        # Проверяем, что склеенный handshake payload сохранился без потерь
        def _payload(buf):
            out = bytearray()
            off = 0
            while off + 5 <= len(buf) and buf[off] == 0x16:
                rlen = struct.unpack("!H", buf[off + 3:off + 5])[0]
                out.extend(buf[off + 5:off + 5 + rlen])
                off += 5 + rlen
            return bytes(out)

        self.assertEqual(_payload(b"".join(frags)), _payload(hello))
        multi = create_multi_tls_record_fragments(hello)
        self.assertGreaterEqual(len(multi), 3)
        self.assertEqual(_payload(b"".join(multi)), _payload(hello))

    def test_strategy_scores_v2_does_not_overwrite_default_network(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "scores.json")
            data = {
                "arbitrary.example": {"direct": [9.0, 1.0]},
                "default": {},
                "_metadata": {
                    "version": 2,
                    "saved_at": time.time(),
                    "current_network": "gw:192.168.3.0/24",
                    "networks": {
                        "default": {"arbitrary.example": {"combo_tlsrec_tcpsplit": [6.0, 1.0]}},
                        "gw:192.168.3.0/24": {"arbitrary.example": {"direct": [9.0, 1.0]}},
                    },
                },
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            engine = ThompsonStrategySelector(cache_file=path)
            self.assertAlmostEqual(engine._scores["default"]["arbitrary.example"]["combo_tlsrec_tcpsplit"][0], 6.0, places=4)
            self.assertNotIn("direct", engine._scores["default"]["arbitrary.example"])
            self.assertIn("direct", engine._scores["gw:192.168.3.0/24"]["arbitrary.example"])
            copy_scores = engine.get_scores_for_key("arbitrary.example")
            copy_scores["combo_tlsrec_tcpsplit"][0] = 999.0
            self.assertAlmostEqual(engine.get_scores_for_key("arbitrary.example")["combo_tlsrec_tcpsplit"][0], 6.0, places=4)

    def test_voice_helper_detects_winws2_and_places_wf_tcp_before_new(self):
        with patch("subprocess.check_output", side_effect=[b"", b"winws2.exe   1234 Console   1   10,000 K\r\n"]):
            self.assertTrue(is_system_winws_running())

        ext_vh = VoiceHelper(mode="proxy")
        ext_vh.managed_by_us = False
        with patch("flowguard.voice_helper.is_system_winws_running", return_value=True), \
             patch("flowguard.voice_helper.get_winws_command_lines",
                   return_value=["winws2.exe --wf-raw-part=@x.txt --payload=tls_client_hello"]):
            self.assertTrue(is_winws_tcp_filtering_active(voice_helper=ext_vh, force_refresh=True, strict=True))

        vh = VoiceHelper(mode="hybrid", tcp_desync=True)
        with patch("os.path.exists", return_value=True):
            args = vh.build_winws_args()
        self.assertIn("--wf-tcp=80,443", args)
        self.assertLess(args.index("--wf-tcp=80,443"), args.index("--new"))

    def test_voice_helper_crash_on_start_does_not_write_pid_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            pid_file = os.path.join(tmpdir, "flowery_winws.pid")
            vh = VoiceHelper(mode="proxy")
            crashed = MagicMock()
            crashed.pid = 54321
            crashed.poll.return_value = 1275
            with patch("flowguard.packet_engine.PID_FILE", pid_file), \
                 patch("flowguard.voice_helper.is_system_winws_running", return_value=False), \
                 patch("flowguard.voice_helper.is_admin", return_value=True), \
                 patch.object(vh, "is_available", return_value=True), \
                 patch("subprocess.Popen", return_value=crashed):
                self.assertFalse(vh.start())
            self.assertFalse(os.path.exists(pid_file))
            self.assertFalse(vh.managed_by_us)

    def test_cleanup_orphaned_winws_fallback_omits_generic_discord_bin(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            pid_file = os.path.join(tmpdir, "flowery_winws.pid")
            with patch("flowguard.packet_engine.PID_FILE", pid_file), \
                 patch("subprocess.run") as mock_run:
                cleanup_orphaned_winws()
                ps_script = mock_run.call_args[0][0][-1]
                self.assertNotIn("discord-ip-discovery.bin", ps_script)
                self.assertIn("ACTIVE_DISCORD_UDP.bin", ps_script)
                self.assertIn("winws2.exe", ps_script)

    def test_system_proxy_exact_match_and_force_cleanup_access(self):
        mgr = SystemProxyManager(proxy_address="127.0.0.1:8118")
        self.assertTrue(mgr._matches_proxy_address("127.0.0.1:8118"))
        self.assertTrue(mgr._matches_proxy_address("http=127.0.0.1:8118;https=127.0.0.1:8118"))
        self.assertFalse(mgr._matches_proxy_address("127.0.0.1:81180"))

        fake_key = MagicMock()
        fake_cm = MagicMock()
        fake_cm.__enter__.return_value = fake_key
        fake_cm.__exit__.return_value = False
        values = {
            "ProxyServer": ("127.0.0.1:8118", 1),
            "ProxyOverride": ("<local>;msftconnecttest.com", 1),
        }
        with patch("flowguard.system_proxy.winreg.OpenKey", return_value=fake_cm) as mock_open, \
             patch("flowguard.system_proxy.winreg.QueryValueEx", side_effect=lambda k, name: values[name]), \
             patch("flowguard.system_proxy.winreg.DeleteValue") as mock_del, \
             patch("flowguard.system_proxy.winreg.SetValueEx"), \
             patch("flowguard.system_proxy.refresh_system_proxy_settings"):
            self.assertTrue(mgr.force_cleanup())
            access = mock_open.call_args[0][3]
            import winreg
            self.assertTrue(access & winreg.KEY_QUERY_VALUE)
            self.assertTrue(access & winreg.KEY_SET_VALUE)
            deleted = {c.args[1] for c in mock_del.call_args_list}
            self.assertEqual(deleted, {"ProxyServer", "ProxyOverride"})

    def test_ttl_and_mtu_managers_restore_from_snapshot_in_fresh_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = os.path.join(tmp, "net_state_backup.json")
            ttl1 = TTLManager(target_ttl=65, enable_timestamps=True, state_file=state_file)
            fake_cm = MagicMock()
            fake_cm.__enter__.return_value = MagicMock()
            fake_cm.__exit__.return_value = False
            with patch("flowguard.ttl_fix.is_admin", return_value=True), \
                 patch.object(ttl1, "get_current_ttl", return_value=(128, None)), \
                 patch("flowguard.ttl_fix.winreg.CreateKeyEx", return_value=fake_cm), \
                 patch("flowguard.ttl_fix.winreg.SetValueEx"), \
                 patch("flowguard.ttl_fix.run_command", return_value=Mock(returncode=0)):
                self.assertTrue(ttl1.apply_ttl())

            ttl2 = TTLManager(target_ttl=65, enable_timestamps=True, state_file=state_file)
            cmds = []
            with patch("flowguard.ttl_fix.is_admin", return_value=True), \
                 patch("flowguard.ttl_fix.winreg.OpenKey", return_value=fake_cm), \
                 patch("flowguard.ttl_fix.winreg.SetValueEx"), \
                 patch("flowguard.ttl_fix.winreg.DeleteValue"), \
                 patch("flowguard.ttl_fix.run_command", side_effect=lambda c: (cmds.append(c), Mock(returncode=0))[1]):
                self.assertTrue(ttl2.restore_ttl(force=True))
            self.assertTrue(any("timestamps=default" in " ".join(c) for c in cmds))
            self.assertFalse(os.path.exists(state_file))

            # MTU snapshot restore
            from flowguard.ttl_fix import _save_net_state_section
            _save_net_state_section(state_file, "mtu", {"original_mtus": {"Wi-Fi": 1500}, "original_mtus_v6": {"Wi-Fi": 1500}})
            mtu2 = MTUManager(target_mtu=1380, state_file=state_file)
            mtu_cmds = []
            with patch("flowguard.ttl_fix.is_admin", return_value=True), \
                 patch("flowguard.ttl_fix.sys.platform", "win32"), \
                 patch("flowguard.ttl_fix.run_command", side_effect=lambda c: (mtu_cmds.append(c), Mock(returncode=0))[1]):
                self.assertTrue(mtu2.restore_mtu(force=True))
            self.assertEqual(len(mtu_cmds), 2)
            self.assertFalse(os.path.exists(state_file))

    def test_doh_resolver_fails_over_on_servfail_but_returns_empty_on_nxdomain(self):
        provider = DoHProvider("test", "dns.example", "/dns-query", ("192.0.2.1", "192.0.2.2"), 443)
        resolver = DoHResolver(provider)
        with patch.object(resolver, "_query_ip", side_effect=[b"r1", b"r2"]), \
             patch("flowguard.doh_resolver.parse_dns_response", side_effect=[
                 DNSResponse(id=1, flags=0, rcode=2, answers=[]),
                 DNSResponse(id=2, flags=0, rcode=0, answers=[]),
             ]):
            self.assertEqual(resolver.resolve("arbitrary.example"), [])
            self.assertEqual(resolver._query_ip.call_count, 2)

        with patch.object(resolver, "_query_ip", return_value=b"r1"), \
             patch("flowguard.doh_resolver.parse_dns_response", return_value=DNSResponse(id=3, flags=0, rcode=3, answers=[])):
            self.assertEqual(resolver.resolve("missing.example"), [])
            self.assertEqual(resolver._query_ip.call_count, 1)


if __name__ == "__main__":
    unittest.main()
