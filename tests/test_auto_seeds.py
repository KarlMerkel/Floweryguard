"""Тесты автоматической подготовки flowery-seeds.lua при запуске и приоритета пользовательских сидов."""
import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from flowguard.main import FloweryApp
from flowguard.packet_engine import PacketEngine
from flowguard.strategy_synthesizer import SubnetStrategyMemory, SynthesisReport


class TestAutoSeeds(unittest.TestCase):
    def _make_app(self, mode="hybrid", auto_strategy=True, is_v2=True):
        app = object.__new__(FloweryApp)
        app.config = SimpleNamespace(
            auto_strategy=auto_strategy,
            packet_desync_split_seqovl=16,
            packet_desync_repeats=6,
        )
        app.voice_helper = SimpleNamespace(
            is_v2=is_v2,
            mode=mode,
            lua_dir=tempfile.gettempdir(),
        )
        app.packet_engine = app.voice_helper
        app.current_network_fp = "net-test"
        return app

    def test_ensure_packet_seeds_exports_from_subnet_memory_without_probes(self):
        with tempfile.TemporaryDirectory() as td:
            mem_path = os.path.join(td, "subnet_memory.json")
            mem = SubnetStrategyMemory(path=mem_path)
            mem.record("net-test", "198.51.100.42", 3, gene_id="g3", score=1.0, ok=True)
            mem.save()

            app = self._make_app()
            app.voice_helper.lua_dir = os.path.join(td, "lua")
            os.makedirs(app.voice_helper.lua_dir, exist_ok=True)
            app._run_auto_synthesis = MagicMock()

            with patch("flowguard.main.get_app_base_dir", return_value=td), \
                 patch("flowguard.main.is_admin", return_value=True), \
                 patch("flowguard.packet_engine.is_system_winws_running", return_value=False), \
                 patch.dict(os.environ, {}, clear=False):
                os.environ.pop("FLOWERY_NO_AUTO_SYNTH", None)
                changed = app._ensure_packet_seeds(quiet=True)

            self.assertTrue(changed)
            app._run_auto_synthesis.assert_not_called()
            seeds_path = os.path.join(td, "flowery-seeds.lua")
            self.assertTrue(os.path.exists(seeds_path))
            with open(seeds_path, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn('["198.51.100.0/24"] = 3', content)

    def test_ensure_packet_seeds_runs_auto_synthesis_on_cold_start(self):
        with tempfile.TemporaryDirectory() as td:
            app = self._make_app()
            app.voice_helper.lua_dir = os.path.join(td, "lua")
            os.makedirs(app.voice_helper.lua_dir, exist_ok=True)
            fake_report = SynthesisReport(tuple(), tuple(), {"198.51.100.0/24": 1}, 4, 120.0)
            app._run_auto_synthesis = MagicMock(return_value=(fake_report, "", ""))

            with patch("flowguard.main.get_app_base_dir", return_value=td), \
                 patch("flowguard.main.is_admin", return_value=True), \
                 patch("flowguard.packet_engine.is_system_winws_running", return_value=False), \
                 patch.dict(os.environ, {}, clear=False):
                os.environ.pop("FLOWERY_NO_AUTO_SYNTH", None)
                changed = app._ensure_packet_seeds(quiet=True)

            self.assertTrue(changed)
            app._run_auto_synthesis.assert_called_once()

    def test_ensure_packet_seeds_respects_env_disable_and_fresh_file(self):
        with tempfile.TemporaryDirectory() as td:
            app = self._make_app()
            app.voice_helper.lua_dir = os.path.join(td, "lua")
            os.makedirs(app.voice_helper.lua_dir, exist_ok=True)
            app._run_auto_synthesis = MagicMock()

            with patch("flowguard.main.get_app_base_dir", return_value=td), \
                 patch("flowguard.main.is_admin", return_value=True), \
                 patch("flowguard.packet_engine.is_system_winws_running", return_value=False), \
                 patch.dict(os.environ, {"FLOWERY_NO_AUTO_SYNTH": "1"}):
                self.assertFalse(app._ensure_packet_seeds(quiet=True))
                app._run_auto_synthesis.assert_not_called()

            seeds_path = os.path.join(td, "flowery-seeds.lua")
            with open(seeds_path, "w", encoding="utf-8") as f:
                f.write("FLOWERY_SUBNET_SEEDS = {}\n")
            os.utime(seeds_path, (time.time(), time.time()))
            with patch("flowguard.main.get_app_base_dir", return_value=td), \
                 patch("flowguard.main.is_admin", return_value=True), \
                 patch("flowguard.packet_engine.is_system_winws_running", return_value=False), \
                 patch.dict(os.environ, {}, clear=False):
                os.environ.pop("FLOWERY_NO_AUTO_SYNTH", None)
                self.assertFalse(app._ensure_packet_seeds(quiet=True))
                app._run_auto_synthesis.assert_not_called()

    def test_packet_engine_prefers_runtime_user_seeds_over_bundled(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = os.path.join(td, "zapret_bin")
            lua_dir = os.path.join(bin_dir, "lua")
            os.makedirs(lua_dir, exist_ok=True)
            for name in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "flowery-memory.lua", "flowery-seeds.lua"):
                with open(os.path.join(lua_dir, name), "w", encoding="utf-8") as f:
                    f.write("-- stub\n")
            with open(os.path.join(bin_dir, "ACTIVE_DISCORD_UDP.bin"), "wb") as f:
                f.write(b"\x00\x01\x00\x46" + b"\x00" * 70)
            with open(os.path.join(bin_dir, "tls_clienthello_www_google_com.bin"), "wb") as f:
                f.write(b"\x16\x03\x01\x00\x10" + b"\x00" * 16)
            with open(os.path.join(bin_dir, "winws2.exe"), "wb") as f:
                f.write(b"MZ")
            user_seeds = os.path.join(td, "flowery-seeds.lua")
            with open(user_seeds, "w", encoding="utf-8") as f:
                f.write("FLOWERY_SUBNET_SEEDS = {}\n")

            engine = PacketEngine(bin_dir=bin_dir, mode="hybrid", tcp_desync=True)
            with patch("flowguard.packet_engine.get_app_base_dir", return_value=td):
                args = engine.build_winws2_args()
            self.assertIn(f"--lua-init=@{user_seeds}", args)
            self.assertNotIn(f"--lua-init=@{os.path.join(lua_dir, 'flowery-seeds.lua')}", args)


if __name__ == "__main__":
    unittest.main()
