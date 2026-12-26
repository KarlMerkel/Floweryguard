"""Тесты Фазы 2: гибридный winws2, без двойного десинка, удаление badsum_injector и мёртвых опций,
multi_tls_record_frag, stateful ТСПУ и детектор ограничений."""
import struct
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from flowguard.config import DEFAULT_CONFIG
from flowguard.detector import check_dns_poisoning
from flowguard.power_watchdog import PowerWatchdog
from flowguard.profiles import BUILTIN_PROFILES
from flowguard.proxy import DPIBypassProxy
from flowguard.sni_spoofer import SNISpoofer
from flowguard.strategy import ALL_STRATEGIES, STRATEGY_DISPATCH, StrategyExecutor
from flowguard.voice_helper import VoiceHelper


def _build_client_hello(sni: str = "arbitrary.example") -> bytes:
    sb = sni.encode("ascii")
    sni_list = b"\x00" + struct.pack("!H", len(sb)) + sb
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list) + 2) + struct.pack("!H", len(sni_list)) + sni_list
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class TestPhase2HybridAndCleanup(unittest.TestCase):
    def test_winws2_hybrid_circular_and_tethering_without_badsum(self):
        tether_fooling = BUILTIN_PROFILES["tethering"]["settings"]["packet_desync_fooling"]
        self.assertNotIn("badsum", tether_fooling)
        self.assertEqual(tether_fooling, "badseq")
        self.assertEqual(BUILTIN_PROFILES["home_wifi"]["settings"]["packet_desync_fooling"], "md5sig")
        self.assertEqual(DEFAULT_CONFIG["mode"]["kind"], "hybrid")
        self.assertTrue(DEFAULT_CONFIG["desync"]["tcp_fake_desync"])
        self.assertEqual(BUILTIN_PROFILES["home_wifi"]["settings"]["mode_kind"], "hybrid")
        self.assertTrue(BUILTIN_PROFILES["home_wifi"]["settings"]["packet_desync_tcp"])

        vh = VoiceHelper(
            mode="hybrid",
            tcp_desync=True,
            fooling="none",
            tcp_fooling=tether_fooling,
            tcp_autottl=True,
            repeats=6,
            split_seqovl=16,
        )
        args = vh.build_args()
        new_idx = args.index("--new")
        self.assertIn("--wf-tcp-out=80,443,2053,2083,2087,2096,8443", args[:new_idx])
        self.assertIn("--wf-tcp-in=80,443,2053,2083,2087,2096,8443", args[:new_idx])
        self.assertIn("--out-range=-n4", args[:new_idx])
        tcp = args[new_idx:]
        self.assertTrue(any("circular:fails=2:retrans=2" in a for a in tcp))
        self.assertIn("--payload=tls_client_hello", tcp)
        self.assertIn("--payload=http_req", tcp)
        self.assertFalse(any("badsum" in a for a in tcp))
        self.assertTrue(any("tcp_seq=-10000" in a and "strategy=1" in a for a in tcp))
        self.assertTrue(any("multidisorder:pos=1,midsld:strategy=1" in a for a in tcp))
        self.assertTrue(any("multidisorder:pos=1,midsld:strategy=2" in a for a in tcp))
        self.assertTrue(any("multisplit:pos=1,sniext+1,midsld:seqovl=2:seqovl_pattern=0x0000:strategy=3" in a for a in tcp))
        self.assertTrue(any("multisplit:pos=1,sniext+1,midsld:seqovl=16:seqovl_pattern=flowery_tls:strategy=4" in a for a in tcp))
        self.assertTrue(any("hostfakesplit:midhost=midsld" in a and "strategy=5" in a for a in tcp))

        # Поддержка tcp_ts fooling
        ts_opts = VoiceHelper._format_winws2_fooling("ts", False, 2, 0, for_udp=False)
        self.assertIn("tcp_ts=-1000", ts_opts)
        self.assertNotIn("tcp_ts=-1000", VoiceHelper._format_winws2_fooling("ts", False, 2, 0, for_udp=True))

    def test_proxy_no_double_desync_for_all_domains_including_discord(self):
        proxy = object.__new__(DPIBypassProxy)
        proxy.config = Mock(whitelist_whitelisted_sni="gosuslugi.ru", fragment_delay=0.0)
        proxy.whitelist_domains = set()
        proxy._whitelist_lock = threading.Lock()
        proxy._logged_whitelisted = set()
        proxy._logged_whitelisted_lock = threading.Lock()
        proxy.strategy_engine = Mock()
        proxy.strategy_engine.get_user_override.return_value = None
        proxy.strategy_engine.allowed_strategy.side_effect = lambda s: s
        proxy.strategy_engine.select_strategy.return_value = "combo_tlsrec_tcpsplit"
        proxy.strategy_engine.get_scores_for_key.return_value = None
        proxy.route_health = None
        proxy.route_evidence = None

        hello = _build_client_hello("discord.com")
        for host in ("arbitrary.example", "discord.com"):
            sock = MagicMock()
            with patch("flowguard.proxy.is_winws_tcp_filtering_active", return_value=True):
                strat, _ = proxy._send_tls_client_hello_with_bypass(sock, hello, host)
            self.assertEqual(strat, "direct", host)
            sock.sendall.assert_called_once_with(hello)

    def test_proxy_fast_fallback_keeps_direct_when_winws_tcp_active(self):
        proxy = object.__new__(DPIBypassProxy)
        proxy.is_running = True
        proxy.buffer_size = 65536
        proxy.config = Mock(whitelist_whitelisted_sni="gosuslugi.ru", fragment_delay=0.0, ipv6_mode="disabled")
        proxy.whitelist_domains = set()
        proxy._whitelist_lock = threading.Lock()
        proxy._logged_whitelisted = set()
        proxy._logged_whitelisted_lock = threading.Lock()
        proxy.strategy_engine = Mock(_current_network="net-a")
        proxy.strategy_engine.get_user_override.return_value = None
        proxy.strategy_engine.allowed_strategy.side_effect = lambda s: s
        proxy.strategy_engine.select_strategy.return_value = "combo_tlsrec_tcpsplit"
        proxy.strategy_engine.get_fallback_strategy.return_value = "combo_tlsrec_tcpsplit"
        proxy.route_health = Mock()
        proxy.route_health.rank.return_value = ["1.2.3.4"]
        proxy.route_evidence = None
        proxy._fixed_strategy = Mock(return_value=None)
        proxy._discover_tls_route = Mock(return_value=None)
        proxy._record_route_failure = Mock()
        proxy._try_direct_connect = Mock(return_value=MagicMock())
        proxy._connect_target = Mock(side_effect=[None, MagicMock()])
        proxy._probe_socket_response = Mock(side_effect=[
            ("silent_drop", None, 1200.0),
            ("success", b"\x16\x03\x03\x00\x05hello", 50.0),
        ])
        proxy._safe_execute_strategy = Mock(return_value=True)
        proxy._send_tls_client_hello_with_bypass = Mock(return_value=("direct", "rr1.example"))
        proxy._strategy_after_stall = Mock(return_value="combo_tlsrec_tcpsplit")
        proxy._tls_probe_timeout = Mock(return_value=1.2)
        proxy._resolve_fallback_target = Mock(return_value=None)
        proxy._connect_fallback_socket = Mock(return_value=MagicMock())
        client_sock = MagicMock()
        target_sock = MagicMock()
        hello = _build_client_hello("rr1.example")
        with patch("flowguard.proxy.is_winws_tcp_filtering_active", return_value=True), \
             patch("flowguard.proxy._get_socket_meta", return_value={"target_ip": "1.2.3.4", "connect_rtt": 0.02}), \
             patch("flowguard.proxy._configured_host_ip", return_value=None):
            res_sock, res_strat, _, _ = proxy._handshake_with_fast_fallback(
                client_sock, target_sock, "rr1.example", 443, hello
            )
        self.assertIsNotNone(res_sock)
        self.assertEqual(res_strat, "direct")
        proxy._strategy_after_stall.assert_not_called()
        proxy.strategy_engine.get_fallback_strategy.assert_not_called()

    def test_watchdog_degrades_to_proxy_mode_when_winws_crashes_repeatedly(self):
        app = Mock(_is_active=True)
        vh = Mock(mode="hybrid", tcp_desync=True, managed_by_us=True)
        vh.process = Mock()
        vh.process.poll.return_value = 1275
        vh.start.return_value = False
        app.voice_helper = vh

        wd = PowerWatchdog(app)
        with patch("flowguard.voice_helper.is_winws_tcp_filtering_active") as mock_refresh:
            wd._handle_voice_helper_crash(vh)
            self.assertEqual(vh.start.call_count, 1)
            self.assertEqual(vh.mode, "proxy")
            self.assertFalse(vh.tcp_desync)
            self.assertFalse(vh.managed_by_us)
            self.assertIsNone(vh.process)
            self.assertTrue(mock_refresh.called)

    def test_badsum_injector_removed_and_sni_spoofer_safe(self):
        with self.assertRaises(ModuleNotFoundError):
            __import__("flowguard.badsum_injector")
        spoofer = SNISpoofer(delay=0)
        sock = MagicMock()
        self.assertFalse(spoofer.send_with_fake_sni_desync(sock, _build_client_hello()))
        sock.sendall.assert_not_called()

    def test_dead_config_options_removed(self):
        removed = {
            ("bypass", "strip_ech"),
            ("bypass", "tls_padding"),
            ("bypass", "oob_data"),
            ("whitelist_bypass", "fake_sni_record"),
            ("tethering", "mask_user_agent"),
            ("proxy", "early_connect"),
            ("fragmentation", "fragment_size"),
            ("fragmentation", "tlsrec_split_at_sni"),
            ("desync", "enabled"),
        }
        for section, key in removed:
            self.assertNotIn(key, DEFAULT_CONFIG.get(section, {}), f"{section}.{key}")

    def test_multi_tls_record_frag_strategy_preserves_handshake_payload(self):
        self.assertIn("multi_tls_record_frag", ALL_STRATEGIES)
        self.assertIn("multi_tls_record_frag", STRATEGY_DISPATCH)
        hello = _build_client_hello("arbitrary.example")
        sent = []
        sock = MagicMock()
        sock.sendall.side_effect = lambda d: sent.append(d)
        StrategyExecutor.multi_tls_record_frag(sock, hello, delay=0.0)
        self.assertGreaterEqual(len(sent), 3)

        def _payload(buf):
            out = bytearray()
            off = 0
            while off + 5 <= len(buf) and buf[off] == 0x16:
                rlen = struct.unpack("!H", buf[off + 3:off + 5])[0]
                out.extend(buf[off + 5:off + 5 + rlen])
                off += 5 + rlen
            return bytes(out)

        self.assertEqual(_payload(b"".join(sent)), _payload(hello))

    def test_tspu_stateful_reassembly_and_16kb_cutoff(self):
        import importlib
        import importlib.util
        if importlib.util.find_spec("ТСПУ") is None:
            self.skipTest("ТСПУ не копируется в изолированный каталог tests/run.py")
        dpi_cfg_mod = importlib.import_module("ТСПУ.config")
        dpi_mod = importlib.import_module("ТСПУ.dpi_engine")
        hello = _build_client_hello("youtube.com")
        chunks = [hello[:25], hello[25:]]
        times = [0.0, 0.002]

        stateless = dpi_cfg_mod.TSPUConfig(stateful_reassembly=False)
        r1 = dpi_mod.analyze_dpi_session(chunks, times, ("127.0.0.1", 12345), stateless)
        self.assertEqual(r1.verdict, dpi_mod.DPIVerdict.BYPASSED)

        stateful = dpi_cfg_mod.TSPUConfig(stateful_reassembly=True)
        r2 = dpi_mod.analyze_dpi_session(chunks, times, ("127.0.0.1", 12345), stateful)
        self.assertEqual(r2.verdict, dpi_mod.DPIVerdict.BLOCKED)

        # 16 КБ срез по границе целой TLS-записи
        resp = (b"\x17\x03\x03" + (4000).to_bytes(2, "big") + b"a" * 4000) * 6
        cut, stalled = dpi_mod.simulate_16kb_cutoff(resp, cutoff=16384, snap_to_record=True)
        self.assertTrue(stalled)
        self.assertEqual(len(cut), 4 * 4005)

    def test_detector_dns_poisoning_helper(self):
        with patch("flowguard.detector.socket.getaddrinfo", side_effect=OSError("NXDOMAIN")):
            poisoned, msg = check_dns_poisoning("arbitrary.example", timeout=1.0)
            self.assertTrue(poisoned)
            self.assertIn("arbitrary.example", msg)

    def test_cluster_scores_few_observations_do_not_erase_domain_priors(self):
        import tempfile
        import os
        from flowguard.strategy import ThompsonStrategySelector
        with tempfile.TemporaryDirectory() as tmp:
            sel = ThompsonStrategySelector(scores_file=os.path.join(tmp, "scores.json"))
            sel.set_network_context("test_net")
            # 3 успеха одной стратегии не должны обнулять априорные приоритеты остальных стратегий домена
            for _ in range(3):
                sel.record_success("discord.com", "combo_tlsrec_tcpsplit", ip="162.159.130.234", rtt_ms=40.0)
            priors = sel._init_domain_priors("discord.gg", is_youtube=False, is_discord=True)
            self.assertGreater(priors["tls_record_frag"][0], priors["multi_tls_record_frag"][0])
            self.assertEqual(priors["tls_record_frag"], [6.0, 2.0])


if __name__ == "__main__":
    unittest.main()
