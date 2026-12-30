"""Регрессионные тесты надёжности и безопасного восстановления для Flowery v1.4.3."""

import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
import urllib.request

from flowguard import __version__
from flowguard.config import Config
from flowguard.dns_config import DNSManager
from flowguard.firefox_helper import FirefoxPolicyManager
from flowguard.main import FloweryApp
from flowguard.packet_engine import get_pid_file, get_stderr_log_file, _resolve_pid_file
from flowguard.profiles import ProfileManager
from flowguard.system_proxy import SystemProxyManager
from flowguard.tester import test_proxy_connection


class TestV143Reliability(unittest.TestCase):
    def test_version_bumped_to_143(self):
        self.assertEqual(__version__, "1.4.3")

    def test_pid_and_stderr_files_respect_flowery_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"FLOWERY_HOME": tmp}, clear=False):
                pid_path = get_pid_file()
                err_path = get_stderr_log_file()
                self.assertEqual(os.path.dirname(pid_path), tmp)
                self.assertEqual(os.path.dirname(err_path), tmp)
                self.assertEqual(_resolve_pid_file(), pid_path)

    def test_system_proxy_enable_rolls_back_on_partial_registry_failure(self):
        if sys.platform != "win32":
            self.skipTest("Windows registry test")
        mgr = SystemProxyManager("127.0.0.1:8118")
        reg_state = {"ProxyEnable": 0}

        class FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        calls = {"set_override": 0}

        def fake_set(key, name, reserved, reg_type, value):
            if name == "ProxyOverride":
                calls["set_override"] += 1
            if name == "ProxyEnable" and value == 1:
                raise OSError("simulated registry write failure")
            reg_state[name] = value

        def fake_del(key, name):
            if name in reg_state:
                del reg_state[name]
            else:
                raise FileNotFoundError(name)

        def fake_query(key, name):
            if name in reg_state:
                return reg_state[name], 1
            raise FileNotFoundError(name)

        with patch("flowguard.system_proxy.winreg.OpenKey", return_value=FakeKey()), \
             patch("flowguard.system_proxy.winreg.SetValueEx", side_effect=fake_set), \
             patch("flowguard.system_proxy.winreg.DeleteValue", side_effect=fake_del), \
             patch("flowguard.system_proxy.winreg.QueryValueEx", side_effect=fake_query), \
             patch("flowguard.system_proxy.refresh_system_proxy_settings"):
            ok = mgr.enable()

        self.assertFalse(ok)
        self.assertFalse(mgr._is_active)
        self.assertEqual(reg_state.get("ProxyEnable"), 0)
        self.assertNotIn("ProxyServer", reg_state)
        self.assertNotIn("ProxyOverride", reg_state)
        self.assertGreaterEqual(calls["set_override"], 1)

    def test_system_proxy_force_cleanup_preserves_third_party_proxy(self):
        if sys.platform != "win32":
            self.skipTest("Windows registry test")
        mgr = SystemProxyManager("127.0.0.1:8118")
        reg_state = {
            "ProxyEnable": 1,
            "ProxyServer": "http=10.0.0.5:3128;https=10.0.0.5:3128",
            "ProxyOverride": "*.corp.local;<local>",
        }

        class FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        def fake_query(_k, name):
            if name in reg_state:
                return reg_state[name], 1
            raise FileNotFoundError(name)

        def fake_set(_k, name, _r, _t, value):
            reg_state[name] = value

        def fake_del(_k, name):
            del reg_state[name]

        with patch("flowguard.system_proxy.winreg.OpenKey", return_value=FakeKey()), \
             patch("flowguard.system_proxy.winreg.QueryValueEx", side_effect=fake_query), \
             patch("flowguard.system_proxy.winreg.SetValueEx", side_effect=fake_set), \
             patch("flowguard.system_proxy.winreg.DeleteValue", side_effect=fake_del), \
             patch("flowguard.system_proxy.refresh_system_proxy_settings"):
            ok = mgr.force_cleanup()

        self.assertFalse(ok)
        self.assertEqual(reg_state["ProxyEnable"], 1)
        self.assertEqual(reg_state["ProxyServer"], "http=10.0.0.5:3128;https=10.0.0.5:3128")
        self.assertEqual(reg_state["ProxyOverride"], "*.corp.local;<local>")

    def test_system_proxy_linux_disable_reports_failure(self):
        mgr = SystemProxyManager("127.0.0.1:8118")
        mgr._is_active = True
        fake_backend = MagicMock()
        fake_backend.clear_linux_desktop_proxy.return_value = False
        with patch("flowguard.system_proxy.sys.platform", "linux"), \
             patch.dict(sys.modules, {"flowguard.linux_backend": fake_backend}):
            ok = mgr.disable()
        self.assertFalse(ok)
        self.assertTrue(mgr._is_active)

    def test_firefox_helper_does_not_write_policy_when_backup_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = os.path.join(tmp, "distribution", "policies.json")
            backup_path = os.path.join(tmp, "firefox_policies_backup.json")
            helper = FirefoxPolicyManager(backup_dir=tmp, policy_paths=[policy_path])
            with patch.object(helper, "_save_backup", side_effect=OSError("disk full")):
                res = helper.enable(proxy_host="127.0.0.1", proxy_port=8118, mode="system", check_running=False)
            self.assertFalse(res["applied"])
            self.assertFalse(helper.is_active)
            self.assertFalse(os.path.exists(policy_path))
            self.assertTrue(res["warnings"])

    def test_dns_restore_does_not_wipe_untracked_static_dns(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"FLOWERY_HOME": tmp}, clear=False):
                mgr = DNSManager()
                with patch("flowguard.dns_config.is_admin", return_value=True), \
                     patch("flowguard.dns_config.run_command") as mock_cmd:
                    ok = mgr.restore_dns(force_all=True)
                self.assertTrue(ok)
                mock_cmd.assert_not_called()

    def test_start_services_rolls_back_on_self_check_failure_and_does_not_enable_proxy(self):
        app = object.__new__(FloweryApp)
        app._cleanup_lock = threading.RLock()
        app._is_active = False
        app._starting = False
        app._cleaned_up = False
        app._timer_period_active = False
        app.config = MagicMock(
            fix_ttl=False,
            clamp_mss=False,
            whitelist_auto_detect=False,
            enable_custom_dns=False,
            discord_voice_udp=False,
            tg_ws_enabled=False,
            auto_system_proxy=True,
            auto_configure_firefox=True,
            proxy_host="127.0.0.1",
            proxy_port=8118,
            block_quic=False,
        )
        app.dns_mgr = MagicMock(has_pending_restore=MagicMock(return_value=False))
        app.quic_blocker = MagicMock(_blocked=False, is_rule_present=MagicMock(return_value=False))
        app.proxy_server = MagicMock(is_running=True)
        app.proxy_server.start.return_value = True
        app.proxy_server.run_local_self_check.return_value = (False, ["SOCKS5 failed"])
        app.proxy_mgr = MagicMock(_is_active=False)
        app.firefox_helper = MagicMock(is_active=False)
        app.power_watchdog = MagicMock()
        app.auto_guardian = None
        app.profile_mgr = MagicMock()
        app.cleanup = MagicMock(return_value=True)

        with patch("flowguard.main.is_admin", return_value=False):
            ok = app.start_services(quiet=True)

        self.assertFalse(ok)
        self.assertFalse(app._is_active)
        app.proxy_mgr.enable.assert_not_called()
        app.firefox_helper.enable.assert_not_called()
        app.cleanup.assert_called_once_with(force=True)

    def test_start_services_handles_occupied_port_exception(self):
        app = object.__new__(FloweryApp)
        app._cleanup_lock = threading.RLock()
        app._is_active = False
        app._starting = False
        app._cleaned_up = False
        app._timer_period_active = False
        app.config = MagicMock(
            fix_ttl=False,
            clamp_mss=False,
            whitelist_auto_detect=False,
            enable_custom_dns=False,
            discord_voice_udp=False,
            tg_ws_enabled=False,
            auto_system_proxy=True,
            proxy_host="127.0.0.1",
            proxy_port=8118,
            block_quic=False,
        )
        app.dns_mgr = MagicMock(has_pending_restore=MagicMock(return_value=False))
        app.quic_blocker = MagicMock(_blocked=False, is_rule_present=MagicMock(return_value=False))
        app.proxy_server = MagicMock()
        app.proxy_server.start.side_effect = OSError("address already in use")
        app.proxy_mgr = MagicMock(_is_active=False)
        app.cleanup = MagicMock(return_value=True)

        with patch("flowguard.main.is_admin", return_value=False):
            ok = app.start_services(quiet=True)

        self.assertFalse(ok)
        self.assertFalse(app._is_active)
        app.proxy_mgr.enable.assert_not_called()
        app.cleanup.assert_called_once_with(force=True)

    def test_reset_system_returns_false_when_cleanup_step_fails(self):
        app = object.__new__(FloweryApp)
        app.proxy_mgr = MagicMock(force_cleanup=MagicMock(return_value=False))
        app.firefox_helper = MagicMock(force_cleanup=MagicMock(return_value=True))
        app.quic_blocker = MagicMock(is_rule_present=MagicMock(return_value=False))
        app.ttl_mgr = MagicMock(restore_ttl=MagicMock(return_value=True))
        app.mtu_mgr = MagicMock(restore_mtu=MagicMock(return_value=True))
        app.dns_mgr = MagicMock(restore_dns=MagicMock(return_value=True))
        app.voice_helper = MagicMock()
        with patch("flowguard.main.is_admin", return_value=True):
            ok = app.reset_system()
        self.assertFalse(ok)

    def test_config_section_overrides_do_not_collide(self):
        cfg = Config(config_path="nonexistent_test_config.ini")
        self.assertEqual(cfg.proxy_port, 8118)
        self.assertEqual(cfg.tg_ws_port, 1443)
        cfg.set_value("tg_ws_proxy", "port", 1666)
        self.assertEqual(cfg.tg_ws_port, 1666)
        self.assertEqual(cfg.proxy_port, 8118)
        with self.assertRaises(ValueError):
            cfg.set_override("port", 9999)
        self.assertEqual(cfg.proxy_port, 8118)

    def test_profiles_corrupt_file_not_overwritten_and_monitor_stops_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "network_profiles.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("{broken json")
            mgr = ProfileManager(profiles_file=path)
            self.assertTrue(mgr._load_corrupt)
            cfg = MagicMock()
            with patch("flowguard.profiles.get_network_fingerprint", return_value="gw:192.168.1.0/24"):
                mgr.auto_detect_and_apply(cfg)
            self.assertEqual(Path(path).read_text(encoding="utf-8"), "{broken json")

            # Монитор не должен вызывать callback после stop_network_monitor()
            called = []
            mgr.start_network_monitor(cfg, on_switch_callback=lambda *a: called.append(a))
            mgr.stop_network_monitor()
            time.sleep(0.05)
            self.assertEqual(called, [])

    def test_tester_rejects_empty_http_200_and_invalid_udp_response(self):
        class EmptyResp:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, _n):
                return b""

            def getcode(self):
                return 200

        fake_opener = MagicMock()
        fake_opener.open.return_value = EmptyResp()
        fake_udp = MagicMock()
        fake_udp.recvfrom.return_value = (b"X" * 74, ("35.217.11.71", 50007))

        with patch("flowguard.tester.TEST_TARGETS", [{"name": "Empty", "host": "empty.example", "port": 443}]), \
             patch("urllib.request.build_opener", return_value=fake_opener), \
             patch("socket.socket", return_value=fake_udp):
            res = test_proxy_connection("127.0.0.1", 8118)

        self.assertEqual(res[0]["status"], False)
        self.assertEqual(res[0]["error"], "empty_body")
        self.assertEqual(res[1]["status"], False)
        self.assertEqual(res[1]["error"], "invalid_response")

    def test_tester_accepts_valid_udp_discovery_and_distinguishes_timeout(self):
        valid_reply = struct.pack(">HHI64sH", 2, 70, 181451, b"203.0.113.10\x00", 51234)
        fake_udp_ok = MagicMock()
        fake_udp_ok.recvfrom.return_value = (valid_reply, ("35.217.11.71", 50007))
        with patch("flowguard.tester.TEST_TARGETS", []), \
             patch("socket.socket", return_value=fake_udp_ok):
            res_ok = test_proxy_connection("127.0.0.1", 8118)
        self.assertTrue(res_ok[0]["status"])

        fake_udp_rst = MagicMock()
        fake_udp_rst.recvfrom.side_effect = ConnectionResetError("reset by peer")
        with patch("flowguard.tester.TEST_TARGETS", []), \
             patch("socket.socket", return_value=fake_udp_rst):
            res_rst = test_proxy_connection("127.0.0.1", 8118)
        self.assertFalse(res_rst[0]["status"])
        self.assertEqual(res_rst[0]["error"], "connection_reset")

    def test_batch_scripts_contracts(self):
        root = Path(__file__).resolve().parents[1]
        start_bat = (root / "start.bat").read_text(encoding="utf-8")
        stop_bat = (root / "stop.bat").read_text(encoding="utf-8")
        self.assertIn("exit /b !FINAL_EXIT!", start_bat)
        self.assertNotIn("netsh interface ipv4 set dns", stop_bat)
        self.assertNotIn("taskkill /f /pid %%P", stop_bat)
        self.assertIn("exit /b !CLEAN_ERR!", stop_bat)

    def test_dns_restore_drops_missing_adapters_and_keeps_existing_failures(self):
        show_out = (
            b"Idx     Met         MTU          State                Name\r\n"
            b"---  ----------  ----------  ------------  ---------------------------\r\n"
            b"  1          75  4294967295  connected     Loopback Pseudo-Interface 1\r\n"
            b"  3          25        1420  connected     Ethernet 2\r\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"FLOWERY_HOME": tmp}, clear=False):
                mgr = DNSManager()
                mgr._changed_adapters = ["Wi-Fi 2", "Беспроводная сеть"]
                mgr._original_dns = {"Wi-Fi 2": "dhcp", "Беспроводная сеть": "dhcp"}
                mgr._save_backup_file()

                def fake_cmd(args, **kwargs):
                    if args[:4] == ["netsh", "interface", "ipv4", "show"]:
                        return MagicMock(returncode=0, stdout=show_out, stderr=b"")
                    if args[:2] == ["ipconfig", "/flushdns"]:
                        return MagicMock(returncode=0, stdout=b"", stderr=b"")
                    raise AssertionError(f"unexpected command: {args}")

                with patch("flowguard.dns_config.is_admin", return_value=True), \
                     patch("flowguard.dns_config.run_command", side_effect=fake_cmd):
                    self.assertTrue(mgr.restore_dns())
                self.assertFalse(mgr.has_pending_restore())

                mgr._changed_adapters = ["Wi-Fi 2", "Ethernet 2"]
                mgr._original_dns = {"Wi-Fi 2": "dhcp", "Ethernet 2": ["192.0.2.53"]}
                mgr._save_backup_file()

                def fake_cmd_fail_existing(args, **kwargs):
                    if args[:4] == ["netsh", "interface", "ipv4", "show"]:
                        return MagicMock(returncode=0, stdout=show_out, stderr=b"")
                    if args[:4] == ["netsh", "interface", "ipv4", "set"]:
                        return MagicMock(returncode=1, stdout=b"Access is denied.", stderr=b"")
                    if args[:2] == ["ipconfig", "/flushdns"]:
                        return MagicMock(returncode=0, stdout=b"", stderr=b"")
                    raise AssertionError(f"unexpected command: {args}")

                with patch("flowguard.dns_config.is_admin", return_value=True), \
                     patch("flowguard.dns_config.run_command", side_effect=fake_cmd_fail_existing):
                    self.assertFalse(mgr.restore_dns())
                self.assertEqual(mgr._changed_adapters, ["Ethernet 2"])
                self.assertEqual(mgr._original_dns, {"Ethernet 2": ["192.0.2.53"]})

    def test_start_services_returns_false_without_crash_when_dns_restore_fails(self):
        app = object.__new__(FloweryApp)
        app._cleanup_lock = threading.RLock()
        app._is_active = False
        app._starting = False
        app._cleaned_up = False
        app._timer_period_active = False
        app.dns_mgr = MagicMock(
            has_pending_restore=MagicMock(return_value=True),
            restore_dns=MagicMock(return_value=False),
            _get_backup_filepath=MagicMock(return_value="C:\\temp\\dns.json"),
        )
        app.proxy_mgr = MagicMock()
        app.firefox_helper = MagicMock()

        with patch("flowguard.main.is_admin", return_value=True):
            ok = app.start_services(quiet=True)

        self.assertFalse(ok)
        self.assertFalse(app._is_active)
        self.assertFalse(app._starting)
        app.proxy_mgr.enable.assert_not_called()
        app.firefox_helper.enable.assert_not_called()

    def test_packet_engine_reload_seeds_is_silent_in_console(self):
        if sys.platform != "win32":
            self.skipTest("Windows winws2 test")
        import io
        from contextlib import redirect_stdout
        from flowguard.packet_engine import PacketEngine

        from unittest.mock import PropertyMock
        pe = object.__new__(PacketEngine)
        pe._lifecycle_lock = threading.RLock()
        pe.managed_by_us = True
        pe._reloading = False
        pe._stderr_handle = None
        pe._linux_fw_tool = None
        pe.process = MagicMock(poll=MagicMock(return_value=None), pid=12345)
        pe.is_running = MagicMock(return_value=True)
        pe.ensure_hostlist = MagicMock()
        pe.is_available = MagicMock(return_value=True)
        pe.build_args = MagicMock(return_value=["winws2.exe"])
        pe.bin_dir = "."

        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, \
             redirect_stdout(buf), \
             patch.object(PacketEngine, "is_v2", new_callable=PropertyMock, return_value=True), \
             patch("flowguard.packet_engine.sys.platform", "win32"), \
             patch("flowguard.packet_engine.is_system_winws_running", return_value=False), \
             patch("flowguard.packet_engine.cleanup_orphaned_winws"), \
             patch("flowguard.packet_engine.is_admin", return_value=True), \
             patch("flowguard.packet_engine.subprocess.Popen", return_value=MagicMock(poll=MagicMock(return_value=None), pid=12346)), \
             patch("flowguard.packet_engine.time.sleep"), \
             patch("flowguard.packet_engine._resolve_pid_file", return_value=os.path.join(tmp, "winws.pid")), \
             patch("flowguard.packet_engine._resolve_stderr_log_file", return_value=os.path.join(tmp, "winws.err")):
            self.assertTrue(pe.reload_seeds())
            if pe._stderr_handle is not None:
                pe._stderr_handle.close()
        self.assertEqual(buf.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
