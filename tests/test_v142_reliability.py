"""Кроссплатформенные тесты надёжности Flowery v1.4.2."""
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from flowguard.packet_engine import PacketEngine
from flowguard.power_watchdog import PowerWatchdog
from flowguard.proxy import DPIBypassProxy


class _FakeProc:
    def __init__(self, exit_code=None):
        self._exit_code = exit_code
        self.terminated = False
        self.killed = False
        self.wait_timeouts = []

    def poll(self):
        return self._exit_code

    def terminate(self):
        self.terminated = True
        self._exit_code = 0

    def kill(self):
        self.killed = True
        self._exit_code = -9

    def wait(self, timeout=None):
        self.wait_timeouts.append(timeout)
        return self._exit_code


class TestV142Reliability(unittest.TestCase):
    def test_packet_engine_reload_seeds_waits_for_dying_process_and_keeps_lock(self):
        with tempfile.TemporaryDirectory() as td:
            pe = PacketEngine(bin_dir=td, mode="hybrid")
            old_proc = _FakeProc(exit_code=None)
            pe.process = old_proc
            pe.managed_by_us = True
            pe.is_running = MagicMock(return_value=True)

            # Первые две проверки после stop() видят ещё завершающийся собственный winws2.exe.
            alive_checks = iter([True, True, False])
            seen_reloading_in_start = []

            def fake_start():
                seen_reloading_in_start.append(pe._reloading)
                pe.managed_by_us = True
                pe.process = _FakeProc(exit_code=None)
                return True

            with patch("flowguard.packet_engine.sys.platform", "win32"), \
                 patch("flowguard.packet_engine.is_system_winws_running", side_effect=lambda: next(alive_checks, False)), \
                 patch("flowguard.packet_engine.time.sleep") as mock_sleep, \
                 patch.object(pe, "start", side_effect=fake_start):
                ok = pe.reload_seeds()

            self.assertTrue(ok)
            self.assertTrue(old_proc.terminated)
            self.assertEqual(old_proc.wait_timeouts, [3])
            self.assertEqual(seen_reloading_in_start, [True])
            self.assertFalse(pe._reloading)
            self.assertTrue(pe.managed_by_us)
            self.assertGreaterEqual(mock_sleep.call_count, 2)

    def test_packet_engine_reload_seeds_logs_error_when_start_fails(self):
        with tempfile.TemporaryDirectory() as td:
            pe = PacketEngine(bin_dir=td, mode="hybrid")
            pe.process = _FakeProc(exit_code=None)
            pe.managed_by_us = True
            pe.is_running = MagicMock(return_value=True)

            with patch("flowguard.packet_engine.sys.platform", "linux"), \
                 patch.object(pe, "start", return_value=False), \
                 patch("flowguard.packet_engine.logger.error") as mock_error:
                ok = pe.reload_seeds()

            self.assertFalse(ok)
            self.assertFalse(pe._reloading)
            mock_error.assert_called_once()

    def test_packet_engine_stop_kills_and_waits_after_terminate_timeout(self):
        with tempfile.TemporaryDirectory() as td:
            pe = PacketEngine(bin_dir=td, mode="hybrid")
            proc = _FakeProc(exit_code=None)

            def flaky_wait(timeout=None):
                proc.wait_timeouts.append(timeout)
                if len(proc.wait_timeouts) == 1:
                    raise TimeoutError("still stopping")
                return -9

            proc.wait = flaky_wait
            pe.process = proc
            pe.managed_by_us = True

            pe.stop()
            self.assertTrue(proc.terminated)
            self.assertTrue(proc.killed)
            self.assertEqual(proc.wait_timeouts, [3, 2])
            self.assertIsNone(pe.process)
            self.assertFalse(pe.managed_by_us)

    def _make_watchdog_app(self, vh):
        app = MagicMock()
        app._is_active = True
        app.config.proxy_host = "127.0.0.1"
        app.config.proxy_port = 8118
        app.config.auto_system_proxy = False
        app.config.discord_voice_udp = True
        app.packet_engine = vh
        app.voice_helper = vh
        return app

    def test_watchdog_survives_exception_in_loop(self):
        vh = MagicMock()
        vh._reloading = False
        vh.managed_by_us = True
        vh.process = _FakeProc(exit_code=None)
        app = self._make_watchdog_app(vh)

        wd = PowerWatchdog(app, check_interval=0.05)
        wd.is_running = True
        wd._start_time = time.time() - 60.0

        calls = {"n": 0}
        done = threading.Event()

        def flaky_alive(_host, _port):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("transient socket check failure")
            done.set()
            wd._stop_event.set()
            wd.is_running = False
            return True

        with patch.object(wd, "_is_proxy_socket_alive", side_effect=flaky_alive), \
             patch("flowguard.power_watchdog.logger.exception") as mock_exc:
            wd._watchdog_loop()

        self.assertTrue(done.is_set())
        self.assertGreaterEqual(calls["n"], 2)
        mock_exc.assert_called_once()

    def test_watchdog_skips_reloading_and_resets_attempts_after_600s_uptime(self):
        vh = MagicMock()
        vh._reloading = True
        vh.managed_by_us = True
        vh.process = _FakeProc(exit_code=1)
        app = self._make_watchdog_app(vh)

        wd = PowerWatchdog(app, check_interval=0.01)
        wd.is_running = True
        wd._start_time = time.time() - 60.0
        wd._voice_restart_attempts = 2
        wd._last_voice_stable_mono = time.monotonic() - 605.0

        checks = {"n": 0}

        def stop_after_two(_timeout):
            checks["n"] += 1
            if checks["n"] == 5:
                # Во втором окне healthcheck процесс уже жив и стабилен >= 600 с.
                vh._reloading = False
                vh.process = _FakeProc(exit_code=None)
            if checks["n"] >= 9:
                wd.is_running = False
                return True
            return False

        with patch.object(wd._stop_event, "wait", side_effect=stop_after_two), \
             patch.object(wd, "_is_proxy_socket_alive", return_value=True), \
             patch.object(wd, "_handle_voice_helper_crash") as mock_crash:
            wd._watchdog_loop()

        mock_crash.assert_not_called()
        self.assertEqual(wd._voice_restart_attempts, 0)

    def test_watchdog_warns_once_when_unmanaged_dead_engine(self):
        vh = MagicMock()
        vh._reloading = False
        vh.managed_by_us = False
        vh.mode = "hybrid"
        vh.process = None
        vh.is_running.return_value = False
        app = self._make_watchdog_app(vh)

        wd = PowerWatchdog(app, check_interval=0.01)
        wd.is_running = True
        wd._start_time = time.time() - 60.0

        ticks = {"n": 0}

        def stop_after_two_windows(_timeout):
            ticks["n"] += 1
            if ticks["n"] >= 9:
                wd.is_running = False
                return True
            return False

        with patch.object(wd._stop_event, "wait", side_effect=stop_after_two_windows), \
             patch.object(wd, "_is_proxy_socket_alive", return_value=True), \
             patch("flowguard.power_watchdog.logger.warning") as mock_warn:
            wd._watchdog_loop()

        mock_warn.assert_called_once()
        self.assertTrue(wd._warned_unmanaged_voice)

    def test_proxy_switches_from_direct_when_winws2_transitions_down_and_back(self):
        proxy = object.__new__(DPIBypassProxy)
        proxy._logged_whitelisted = set()
        proxy._logged_whitelisted_lock = threading.Lock()
        proxy._whitelist_lock = threading.Lock()
        proxy.whitelist_domains = {"example.com"}
        proxy._check_reload_whitelist = MagicMock()
        proxy._last_winws_tcp_active = None
        proxy._winws_fallback_active = False
        proxy.config = MagicMock()
        proxy.config.whitelist_file = "whitelist.txt"
        proxy._fixed_strategy = MagicMock(return_value=None)
        proxy._strategy_after_stall = MagicMock(side_effect=lambda _h, _p, _ip, s: s)
        proxy._safe_execute_strategy = MagicMock()
        proxy.strategy_engine = MagicMock()
        proxy.strategy_engine.select_strategy.return_value = "direct"
        proxy.strategy_engine.allowed_strategy.side_effect = lambda s: s
        proxy.strategy_engine.get_scores_for_key.return_value = {}

        sock = MagicMock()
        client_hello = b"\x16\x03\x01\x00\x05hello"

        def run_once(winws_active: bool):
            with patch("flowguard.proxy.is_tls_client_hello", return_value=True), \
                 patch("flowguard.proxy.parse_sni", return_value=("example.com", 0, 11)), \
                 patch("flowguard.proxy.is_host_in_whitelist", return_value=True), \
                 patch("flowguard.proxy.is_discord_host", return_value=False), \
                 patch("flowguard.proxy.is_google_or_youtube_host", return_value=False), \
                 patch("flowguard.proxy.is_gaming_host", return_value=False), \
                 patch("flowguard.proxy.is_telegram_host", return_value=False), \
                 patch("flowguard.proxy.is_winws_tcp_filtering_active", return_value=winws_active):
                return proxy._send_tls_client_hello_with_bypass(
                    sock, client_hello, "example.com", ip="198.51.100.10", target_port=443
                )

        strat1, _ = run_once(True)
        self.assertEqual(strat1, "direct")
        self.assertFalse(proxy._winws_fallback_active)

        with patch("flowguard.proxy.logger.warning") as mock_warn:
            strat2, _ = run_once(False)
        self.assertEqual(strat2, "combo_tlsrec_tcpsplit")
        self.assertTrue(proxy._winws_fallback_active)
        mock_warn.assert_called_once()

        strat3, _ = run_once(True)
        self.assertEqual(strat3, "direct")
        self.assertFalse(proxy._winws_fallback_active)

    def test_self_check_suppresses_warning_while_external_binary_still_warns(self):
        cfg = MagicMock()
        cfg.proxy_host = "127.0.0.1"
        cfg.proxy_port = 0
        cfg.proxy_discord = True
        cfg.proxy_youtube = True
        cfg.whitelist_file = "whitelist.txt"
        cfg.auto_system_proxy = False
        cfg.enable_doh = False

        proxy = DPIBypassProxy(cfg)
        proxy.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy.server_socket.bind(("127.0.0.1", 0))
        proxy.server_socket.listen(8)
        proxy.port = proxy.server_socket.getsockname()[1]
        proxy.is_running = True

        def accept_loop():
            while proxy.is_running:
                try:
                    proxy.server_socket.settimeout(0.1)
                    conn, _ = proxy.server_socket.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    raw = conn.recv(64)
                    if raw.startswith(b"\x16"):
                        proxy._log_protocol_anomaly("unexpected_binary_prefix", raw[0], len(raw))

        server_thread = threading.Thread(target=accept_loop, daemon=True)
        server_thread.start()
        try:
            # Симулируем внутренний SelfCheck-пакет: WARNING не должен писаться.
            proxy._self_check_active = True
            with patch("flowguard.proxy.logger.warning") as mock_warn:
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=1.0) as s:
                    s.sendall(b"\x16\x03\x01\x00\x05probe")
                    self.assertEqual(s.recv(64), b"")
                time.sleep(0.05)
            mock_warn.assert_not_called()

            # Настоящий внешний бинарный пакет 0x16 по-прежнему пишет WARNING.
            proxy._self_check_active = False
            with patch("flowguard.proxy.logger.warning") as mock_warn:
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=1.0) as s:
                    s.sendall(b"\x16\x03\x01\x00\x05probe")
                    self.assertEqual(s.recv(64), b"")
                time.sleep(0.05)
            mock_warn.assert_called_once()
        finally:
            proxy.is_running = False
            proxy.server_socket.close()
            server_thread.join(timeout=1.0)

    def test_peer_ip_or_fallback_replaces_hostname_with_real_peer_ip(self):
        from flowguard.proxy import _peer_ip_or_fallback

        sock = MagicMock()
        sock.getpeername.return_value = ("34.107.243.93", 443)
        self.assertEqual(_peer_ip_or_fallback(sock, "push.services.mozilla.com"), "34.107.243.93")
        self.assertEqual(_peer_ip_or_fallback(sock, "198.51.100.10"), "198.51.100.10")

    def test_continue_tls_selection_leaves_direct_after_failure_with_winws(self):
        proxy = object.__new__(DPIBypassProxy)
        proxy.is_running = True
        proxy.buffer_size = 65536
        proxy._fixed_strategy = MagicMock(return_value=None)
        proxy._discover_tls_route = MagicMock(return_value=None)
        proxy._strategy_after_stall = MagicMock(side_effect=lambda _h, _p, _ip, s, _ex=(): s)
        proxy._record_route_failure = MagicMock()
        proxy.route_evidence = None
        proxy.route_health = MagicMock()
        proxy.route_health.rank.return_value = ["198.51.100.10"]
        proxy.strategy_engine = MagicMock()
        proxy.strategy_engine._current_network = "net"
        proxy.strategy_engine.select_strategy.return_value = "combo_tlsrec_tcpsplit"
        proxy.strategy_engine.allowed_strategy.side_effect = lambda s: s
        proxy.strategy_engine.get_fallback_strategy.return_value = "tcp_split_sni_mid"

        attempts = []

        def fake_exec(strat, _sock, _data, host=None):
            attempts.append(strat)
            return strat == "combo_tlsrec_tcpsplit"

        sock_fail, sock_ok, client = MagicMock(), MagicMock(), MagicMock()
        sock_ok.recv.return_value = b"\x16\x03\x03\x00\x05hello"
        proxy._safe_execute_strategy = MagicMock(side_effect=fake_exec)
        proxy._try_direct_connect = MagicMock(side_effect=[sock_fail, sock_ok])

        def fake_select(rlist, _wlist, _xlist, _timeout=None):
            if sock_ok in rlist:
                return ([sock_ok], [], [])
            return ([], [], [])

        with patch("flowguard.proxy.is_replayable_client_hello", return_value=True), \
             patch("flowguard.proxy.is_winws_tcp_filtering_active", return_value=True), \
             patch("flowguard.proxy.select.select", side_effect=fake_select), \
             patch("flowguard.proxy._get_socket_meta", return_value={"connect_rtt": 0.02}), \
             patch("flowguard.proxy._safe_close_socket"):
            res_sock, res_strat, _, res_resp = proxy._continue_tls_selection(
                client, "edge.example", "edge.example", 443,
                b"\x16\x03\x01\x00\x05hello", "net", ["198.51.100.10"],
                "direct", time.monotonic() + 5.0,
            )

        self.assertEqual(attempts, ["direct", "combo_tlsrec_tcpsplit"])
        self.assertIs(res_sock, sock_ok)
        self.assertEqual(res_strat, "combo_tlsrec_tcpsplit")
        self.assertEqual(res_resp, b"\x16\x03\x03\x00\x05hello")

    def test_incomplete_initial_record_with_zero_rx_client_reset_is_not_suspect(self):
        from flowguard.route_health import TransferProgress

        progress = TransferProgress()
        # Симулируем реальный кейс из живого лога: 1368 Б начального TLS-ответа,
        # затем мгновенный client_reset при tx=0 rx=0 на time.monotonic() >> 3.0.
        progress.observe_initial(b"\x16\x03\x03\x10\x00" + b"a" * 1363)
        self.assertTrue(progress.incomplete_record)
        self.assertEqual(progress.server_bytes, 0)
        self.assertEqual(progress.last_received, 0.0)
        self.assertEqual(progress.finish("client_reset", 100000.0), "unknown")

    def test_self_check_cli_does_not_create_winws2_hostlist(self):
        import subprocess
        import sys

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as cwd:
            proc = subprocess.run(
                [sys.executable, os.path.join(repo_root, "flowguard", "main.py"), "--self-check"],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertFalse(os.path.exists(os.path.join(cwd, "winws2_hostlist.txt")))
            self.assertFalse(os.path.exists(os.path.join(repo_root, "winws2_hostlist.txt")))


if __name__ == "__main__":
    unittest.main()
