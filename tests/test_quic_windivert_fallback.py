"""Тесты резервной блокировки QUIC (UDP 443) через WinDivert и единой версии в main.py."""

import os
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from flowguard import __version__
from flowguard.main import FLOWERY_BANNER, FloweryApp
from flowguard.packet_engine import PacketEngine


class QuicWindivertFallbackTests(unittest.TestCase):
    def _make_engine(self, tmpdir: str, **kwargs) -> PacketEngine:
        lua_dir = os.path.join(tmpdir, "lua")
        flt_dir = os.path.join(tmpdir, "windivert.filter")
        os.makedirs(lua_dir, exist_ok=True)
        os.makedirs(flt_dir, exist_ok=True)
        for name in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua"):
            with open(os.path.join(lua_dir, name), "w", encoding="utf-8") as f:
                f.write("-- stub\n")
        for name in (
            "winws2.exe",
            "ACTIVE_DISCORD_UDP.bin",
            "stun.bin",
            "quic_initial_www_google_com.bin",
            "tls_clienthello_www_google_com.bin",
        ):
            with open(os.path.join(tmpdir, name), "wb") as f:
                f.write(b"\x00" * 16)
        for name in (
            "windivert_part.discord_media.txt",
            "windivert_part.stun.txt",
            "windivert_part.quic_initial_ietf.txt",
            "windivert_part.tls_anyport.txt",
        ):
            with open(os.path.join(flt_dir, name), "w", encoding="utf-8") as f:
                f.write("outbound\n")
        return PacketEngine(
            bin_dir=tmpdir,
            mode="hybrid",
            tcp_desync=True,
            tcp_fooling="md5sig",
            tcp_autottl=True,
            **kwargs,
        )

    def test_winws2_args_emit_udp_443_quic_drop_when_enabled(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pe = self._make_engine(tmpdir, block_quic_windivert=True, enable_quic_desync=True)
            args = pe.build_winws2_args()
            self.assertTrue(any(a.endswith("windivert_part.quic_initial_ietf.txt") for a in args))
            self.assertIn("--filter-udp=443", args)
            self.assertIn("--filter-l7=quic", args)
            self.assertIn("--payload=quic_initial", args)
            self.assertIn("--lua-desync=drop", args)
            # При включённом сбросе QUIC профиль --filter-l7=quic должен делать drop, а не fake
            quic_idx = args.index("--filter-l7=quic")
            self.assertEqual(args[quic_idx - 1], "--filter-udp=443")
            self.assertEqual(args[quic_idx + 1], "--payload=quic_initial")
            self.assertEqual(args[quic_idx + 2], "--lua-desync=drop")

    def test_winws2_args_omit_quic_drop_by_default(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pe = self._make_engine(tmpdir)
            args = pe.build_winws2_args()
            self.assertNotIn("--lua-desync=drop", args)
            self.assertNotIn("--filter-udp=443", args)
            self.assertFalse(any(a.endswith("windivert_part.quic_initial_ietf.txt") for a in args))

    @unittest.skipUnless(sys.platform == "win32", "winws2 WinDivert profile is Windows-only")
    def test_apply_profile_updates_block_quic_windivert_and_restarts_only_on_change(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pe = self._make_engine(tmpdir, block_quic_windivert=False)
            pe._last_args = pe.build_winws2_args()
            pe.managed_by_us = True
            with patch.object(pe, "is_running", return_value=True), \
                 patch.object(pe, "stop") as mock_stop, \
                 patch.object(pe, "start", return_value=True) as mock_start:
                changed = pe.apply_profile(block_quic_windivert=True)
                self.assertTrue(changed)
                self.assertTrue(pe.block_quic_windivert)
                mock_stop.assert_called_once()
                mock_start.assert_called_once()
                # Повторный вызов с тем же значением не перезапускает процесс
                pe._last_args = pe.build_winws2_args()
                mock_stop.reset_mock()
                mock_start.reset_mock()
                self.assertFalse(pe.apply_profile(block_quic_windivert=True))
                mock_stop.assert_not_called()
                mock_start.assert_not_called()

    def test_main_sync_quic_falls_back_to_windivert_when_firewall_fails(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            flt_dir = os.path.join(tmpdir, "windivert.filter")
            os.makedirs(flt_dir, exist_ok=True)
            with open(os.path.join(flt_dir, "windivert_part.quic_initial_ietf.txt"), "w", encoding="utf-8") as f:
                f.write("outbound\n")
            app = object.__new__(FloweryApp)
            app.config = SimpleNamespace(block_quic=True, discord_voice_udp=True)
            app.quic_blocker = MagicMock()
            app.quic_blocker.block_quic.return_value = False
            app.quic_blocker.is_rule_present.return_value = False
            app.voice_helper = SimpleNamespace(is_v2=True, filter_dir=flt_dir, block_quic_windivert=False)
            app.voice_helper.apply_profile = lambda **kw: setattr(
                app.voice_helper, "block_quic_windivert", bool(kw.get("block_quic_windivert"))
            )

            with patch("flowguard.main.is_admin", return_value=True), \
                 patch("flowguard.main.sys.platform", "win32"):
                mode = app._sync_quic_blocking(quiet=True, during_startup=True)
                self.assertEqual(mode, "windivert_pending")
                self.assertTrue(app.voice_helper.block_quic_windivert)

                # Когда Firewall заработал — резерв выключается
                app.quic_blocker.block_quic.return_value = True
                mode = app._sync_quic_blocking(quiet=True, during_startup=True)
                self.assertEqual(mode, "firewall")
                self.assertFalse(app.voice_helper.block_quic_windivert)

                # Когда пользователь выключил block_quic — снимается всё
                app.config.block_quic = False
                mode = app._sync_quic_blocking(quiet=True)
                self.assertEqual(mode, "none")
                self.assertFalse(app.voice_helper.block_quic_windivert)

    @unittest.skipUnless(sys.platform == "win32", "winws2.exe is Windows-only")
    def test_winws2_dry_run_accepts_generated_quic_drop_args(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        bin_dir = os.path.join(repo_root, "zapret_bin")
        winws2 = os.path.join(bin_dir, "winws2.exe")
        if not os.path.isfile(winws2):
            self.skipTest("zapret_bin/winws2.exe not present")
        pe = PacketEngine(
            bin_dir=bin_dir,
            mode="hybrid",
            tcp_desync=True,
            tcp_fooling="md5sig",
            tcp_autottl=True,
            block_quic_windivert=True,
        )
        args = pe.build_winws2_args()
        cmd = [args[0], "--dry-run"] + args[1:]
        try:
            res = subprocess.run(cmd, cwd=bin_dir, capture_output=True, text=True, timeout=10)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 740:
                self.skipTest("winws2.exe требует повышения прав (WinError 740)")
            raise
        self.assertEqual(res.returncode, 0, f"winws2 --dry-run failed: {res.stdout}\n{res.stderr}")

    def test_banner_uses_current_package_version(self):
        self.assertIn(f"v{__version__}", FLOWERY_BANNER)
        self.assertNotIn("v1.4.0", FLOWERY_BANNER)


if __name__ == "__main__":
    unittest.main()
