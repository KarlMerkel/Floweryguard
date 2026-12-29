"""Тесты автономного zero-config модуля AutoGuardian и новых слотов winws2."""
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

from flowguard.auto_guardian import AutoGuardian
from flowguard.packet_engine import PacketEngine
from flowguard.proxy import DPIBypassProxy
from flowguard.strategy_synthesizer import SubnetStrategyMemory


class _FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = float(start)

    def __call__(self) -> float:
        return self.now


class TestAutoGuardian(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mem_path = os.path.join(self.tmp.name, "subnet_memory.json")
        self.seeds_path = os.path.join(self.tmp.name, "flowery-seeds.lua")
        self.clock = _FakeClock(1000.0)
        self.wall = _FakeClock(1700000000.0)
        self.memory = SubnetStrategyMemory(path=self.mem_path)

    def _make_engine(self, managed: bool = True, is_v2: bool = True, running: bool = True):
        pe = Mock()
        pe.managed_by_us = managed
        pe.is_v2 = is_v2
        pe.is_running.return_value = running
        pe.reload_seeds.return_value = True
        return pe

    def test_degraded_subnet_switches_from_fake_slot_1_to_slot_2_and_reloads(self):
        pe = self._make_engine()
        ag = AutoGuardian(
            memory=self.memory,
            packet_engine=pe,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            failure_threshold=3,
            reseed_debounce_sec=0.05,
            min_restart_interval_sec=0.0,
            clock=self.clock,
            wall_clock=self.wall,
        )
        ag.start()
        self.addCleanup(ag.stop)

        self.assertIsNone(ag.on_observation("a.example", "198.51.100.10", kind="silent_drop"))
        self.assertIsNone(ag.on_observation("b.example", "198.51.100.11", kind="silent_drop"))
        slot = ag.on_observation("c.example", "198.51.100.12", kind="silent_drop")
        self.assertEqual(slot, 2)
        self.assertEqual(self.memory.get_slot("home", "198.51.100.0/24", now=self.wall.now), 2)
        self.assertTrue(os.path.isfile(self.mem_path))
        self.assertTrue(os.path.isfile(self.seeds_path))
        with open(self.seeds_path, "r", encoding="utf-8") as f:
            self.assertIn('["198.51.100.0/24"] = 2,', f.read())

        deadline = time.monotonic() + 2.0
        while pe.reload_seeds.call_count == 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        pe.reload_seeds.assert_called_once()
        self.assertEqual(ag.adaptations_count, 1)
        self.assertEqual(ag.restarts_count, 1)

    def test_repeated_degradation_prefers_non_fake_slots_order(self):
        ag = AutoGuardian(
            memory=self.memory,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            failure_threshold=2,
            subnet_cooldown_sec=10.0,
            clock=self.clock,
            wall_clock=self.wall,
        )
        # Старт с 1 (tried={1}): обход безфейковых 2->3->6->4, затем ортогональный tcp_ts 7, затем 5, затем новый цикл с 2.
        expected = [2, 3, 6, 4, 7, 5, 2]
        got = []
        for idx in range(len(expected)):
            ag.on_observation("x.example", "203.0.113.5", kind="silent_drop")
            got.append(ag.on_observation("x.example", "203.0.113.5", kind="post_handshake_stall"))
            self.clock.now += 11.0
            self.wall.now += 11.0
        self.assertEqual(got, expected)

    def test_progress_resets_failure_window_and_locks_working_slot(self):
        ag = AutoGuardian(
            memory=self.memory,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            failure_threshold=3,
            clock=self.clock,
            wall_clock=self.wall,
        )
        self.memory.promote_slot("home", "198.51.100.0/24", 3, now=self.wall.now)
        ag.on_observation("a.example", "198.51.100.1", kind="silent_drop")
        ag.on_observation("a.example", "198.51.100.1", kind="silent_drop")
        self.assertIsNone(ag.on_observation("a.example", "198.51.100.1", kind="progress", rx_bytes=100000))
        # После progress нужно снова набрать полный порог из 3 сбоев
        self.assertIsNone(ag.on_observation("a.example", "198.51.100.1", kind="silent_drop"))
        self.assertIsNone(ag.on_observation("a.example", "198.51.100.1", kind="silent_drop"))
        self.assertEqual(self.memory.get_slot("home", "198.51.100.0/24", now=self.wall.now), 3)

    def test_subnet_cooldown_and_min_restart_interval(self):
        pe = self._make_engine()
        ag = AutoGuardian(
            memory=self.memory,
            packet_engine=pe,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            failure_threshold=2,
            subnet_cooldown_sec=180.0,
            reseed_debounce_sec=0.05,
            min_restart_interval_sec=90.0,
            clock=self.clock,
            wall_clock=self.wall,
        )
        ag.start()
        self.addCleanup(ag.stop)

        ag.on_observation("a.example", "198.51.100.1", kind="silent_drop")
        self.assertEqual(ag.on_observation("a.example", "198.51.100.1", kind="silent_drop"), 2)
        # Пока подсеть в cooldown, повторные сбои игнорируются
        ag.on_observation("a.example", "198.51.100.1", kind="silent_drop")
        self.assertIsNone(ag.on_observation("a.example", "198.51.100.1", kind="silent_drop"))

        deadline = time.monotonic() + 2.0
        while pe.reload_seeds.call_count == 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(pe.reload_seeds.call_count, 1)

        # Другая подсеть адаптируется, но перезапуск отложен min_restart_interval_sec
        ag.on_observation("b.example", "203.0.113.2", kind="silent_drop")
        self.assertEqual(ag.on_observation("b.example", "203.0.113.2", kind="silent_drop"), 2)
        time.sleep(0.15)
        self.assertEqual(pe.reload_seeds.call_count, 1)
        self.assertEqual(ag.adaptations_count, 2)

    def test_external_winws2_updates_seeds_without_restart(self):
        pe = self._make_engine(managed=False)
        ag = AutoGuardian(
            memory=self.memory,
            packet_engine=pe,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            failure_threshold=2,
            reseed_debounce_sec=0.05,
            min_restart_interval_sec=0.0,
            clock=self.clock,
            wall_clock=self.wall,
        )
        ag.start()
        self.addCleanup(ag.stop)

        ag.on_observation("a.example", "198.51.100.5", kind="silent_drop")
        self.assertEqual(ag.on_observation("a.example", "198.51.100.5", kind="silent_drop"), 2)
        time.sleep(0.15)
        self.assertTrue(os.path.isfile(self.seeds_path))
        pe.reload_seeds.assert_not_called()

    def test_on_network_change_clears_windows_and_exports_new_network(self):
        ag = AutoGuardian(
            memory=self.memory,
            seeds_lua_path=self.seeds_path,
            network_fp="net_a",
            failure_threshold=2,
            clock=self.clock,
            wall_clock=self.wall,
        )
        self.memory.promote_slot("net_b", "203.0.113.0/24", 6, now=self.wall.now)
        ag.on_observation("a.example", "198.51.100.1", kind="silent_drop")
        ag.on_network_change("net_b")
        with open(self.seeds_path, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn('["203.0.113.0/24"] = 6,', txt)
        self.assertNotIn("198.51.100.0/24", txt)
        # Окно было сброшено, один отказ не должен переключать слот
        self.assertIsNone(ag.on_observation("a.example", "198.51.100.1", kind="silent_drop"))

    def test_proxy_notify_guardian_safe_when_none_and_forwards_events(self):
        proxy = object.__new__(DPIBypassProxy)
        proxy.auto_guardian = None
        proxy._notify_guardian("a.example", "198.51.100.1", 443, "silent_drop")

        guardian = Mock()
        proxy.auto_guardian = guardian
        proxy._notify_guardian("a.example", "198.51.100.1", 443, "progress", tx_bytes=100, rx_bytes=70000)
        guardian.on_observation.assert_called_once_with(
            "a.example", "198.51.100.1", port=443, kind="progress", tx_bytes=100, rx_bytes=70000
        )

    def test_packet_engine_winws2_args_have_inseq_16384_and_strategy_6(self):
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig", tcp_autottl=True)
        args = pe.build_winws2_args()
        self.assertIn("--in-range=-s16384", args)
        self.assertTrue(any("circular:fails=2:retrans=2:inseq=16384" in a for a in args))
        self.assertTrue(any(
            "multisplit:pos=1,midsld:seqovl=681:seqovl_pattern=flowery_tls:strategy=6" in a
            for a in args
        ))
        self.assertTrue(any(
            "hostfakesplit:midhost=midsld:repeats=4:tcp_ts:strategy=7" in a
            for a in args
        ))

    def test_default_strategy_written_when_two_subnets_fail_fake_slot_1(self):
        ag = AutoGuardian(
            memory=self.memory,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            failure_threshold=2,
            clock=self.clock,
            wall_clock=self.wall,
        )
        # Первая подсеть уходит с 1 -> 2: глобальный дефолт ещё не выставлен
        ag.on_observation("a.example", "198.51.100.1", kind="silent_drop")
        self.assertEqual(ag.on_observation("a.example", "198.51.100.1", kind="silent_drop"), 2)
        self.assertIsNone(ag.default_strategy)
        # Вторая подсеть уходит с 1 -> 2: выставляется FLOWERY_DEFAULT_STRATEGY = 2
        ag.on_observation("b.example", "203.0.113.1", kind="silent_drop")
        self.assertEqual(ag.on_observation("b.example", "203.0.113.1", kind="silent_drop"), 2)
        self.assertEqual(ag.default_strategy, 2)
        with open(self.seeds_path, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("FLOWERY_DEFAULT_STRATEGY = 2", txt)
        self.assertEqual(ag.status_summary()["default_strategy"], 2)

        # Смена сети сбрасывает default_strategy и счётчики
        ag.on_network_change("office")
        self.assertIsNone(ag.default_strategy)
        self.assertIsNone(ag.status_summary()["default_strategy"])
        with open(self.seeds_path, "r", encoding="utf-8") as f:
            self.assertNotIn("FLOWERY_DEFAULT_STRATEGY", f.read())

    def test_default_strategy_flips_when_failures_double_confirmed_fake(self):
        ag = AutoGuardian(
            memory=self.memory,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            failure_threshold=2,
            clock=self.clock,
            wall_clock=self.wall,
        )
        # 1 подсеть подтвердила slot 1, но 2 другие провалились на slot 1 -> default_strategy=2.
        ag.on_observation("ok.example", "198.51.100.1", kind="progress", rx_bytes=70000)
        ag.on_observation("a.example", "203.0.113.1", kind="silent_drop")
        ag.on_observation("a.example", "203.0.113.1", kind="silent_drop")
        self.assertIsNone(ag.default_strategy)
        ag.on_observation("b.example", "192.0.2.1", kind="silent_drop")
        ag.on_observation("b.example", "192.0.2.1", kind="silent_drop")
        self.assertEqual(ag.default_strategy, 2)
        with open(self.seeds_path, "r", encoding="utf-8") as f:
            self.assertIn("FLOWERY_DEFAULT_STRATEGY = 2", f.read())

    def test_winws2_dry_run_accepts_default_strategy_lua(self):
        import subprocess
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig", tcp_autottl=True)
        if sys.platform != "win32" or not os.path.isfile(pe.winws2_path):
            self.skipTest("winws2.exe недоступен на этой ОС")
        with open(self.seeds_path, "w", encoding="utf-8") as f:
            f.write("FLOWERY_DEFAULT_STRATEGY = 2\nFLOWERY_SUBNET_SEEDS = {\n\t[\"198.51.100.0/24\"] = 2,\n}\n")
        args = [
            pe.winws2_path,
            "--wf-tcp-out=443", "--wf-tcp-in=443",
            f"--lua-init=@{os.path.join(pe.lua_dir, 'zapret-lib.lua')}",
            f"--lua-init=@{os.path.join(pe.lua_dir, 'zapret-antidpi.lua')}",
            f"--lua-init=@{os.path.join(pe.lua_dir, 'zapret-auto.lua')}",
            f"--lua-init=@{os.path.join(pe.lua_dir, 'flowery-memory.lua')}",
            f"--lua-init=@{self.seeds_path}",
            f"--blob=flowery_tls:@{os.path.join(pe.bin_dir, 'tls_clienthello_www_google_com.bin')}",
            "--filter-tcp=443",
            "--in-range=-s16384",
            "--lua-desync=flowery_circular:fails=2:retrans=2:inseq=16384",
            "--payload=tls_client_hello",
            "--lua-desync=multidisorder:pos=1,midsld:strategy=1",
            "--lua-desync=multidisorder:pos=1,midsld:strategy=2",
            "--dry-run",
        ]
        res = subprocess.run(args, cwd=pe.bin_dir, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("command line parameters verified", res.stdout)

    def test_hostlist_scoping_boundaries_exclude_and_default_strategy(self):
        hl_main = os.path.join(self.tmp.name, "winws2_hostlist.txt")
        hl_auto = os.path.join(self.tmp.name, "winws2_auto_hostlist.txt")
        hl_excl = os.path.join(self.tmp.name, "exclude.txt")
        with open(hl_main, "w", encoding="utf-8") as f:
            f.write("# основной список\nexample.com\n*.video.example.org\n")
        with open(hl_auto, "w", encoding="utf-8") as f:
            f.write("auto.example.net\n")
        with open(hl_excl, "w", encoding="utf-8") as f:
            f.write("bypass.example.com\n")

        pe = self._make_engine()
        ag = AutoGuardian(
            memory=self.memory,
            packet_engine=pe,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            hostlist_files=[hl_main, hl_auto],
            exclude_files=[hl_excl],
            failure_threshold=2,
            clock=self.clock,
            wall_clock=self.wall,
        )

        # Домены вне hostlist, ложное совпадение по подстроке и exclude не влияют на окна и default_strategy.
        for host in (
            "yandex.ru",
            "telemetry.music.yandex.net",
            "notexample.com",
            "fake-example.com",
            "bypass.example.com",
            "sub.bypass.example.com",
            "other.example.org",
            "",
        ):
            self.assertIsNone(ag.on_observation(host, "198.51.100.1", kind="silent_drop"))
            self.assertIsNone(ag.on_observation(host, "198.51.100.1", kind="silent_drop"))
            self.assertIsNone(ag.on_observation(host, "203.0.113.1", kind="silent_drop"))
            self.assertIsNone(ag.on_observation(host, "203.0.113.1", kind="silent_drop"))
        self.assertIsNone(ag.default_strategy)
        self.assertEqual(ag.adaptations_count, 0)
        self.assertFalse(os.path.exists(self.mem_path))

        # Домены и поддомены из winws2_hostlist.txt и winws2_auto_hostlist.txt учитываются по границам имени.
        self.assertIsNone(ag.on_observation("sub.example.com", "198.51.100.10", kind="silent_drop"))
        self.assertEqual(ag.on_observation("edge.video.example.org.", "198.51.100.11", kind="silent_drop"), 2)
        self.assertIsNone(ag.default_strategy)

        self.assertIsNone(ag.on_observation("auto.example.net", "203.0.113.20", kind="silent_drop"))
        self.assertEqual(ag.on_observation("api.auto.example.net:443", "203.0.113.21", kind="silent_drop"), 2)
        self.assertEqual(ag.default_strategy, 2)
        self.assertEqual(ag.adaptations_count, 2)
        with open(self.seeds_path, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("FLOWERY_DEFAULT_STRATEGY = 2", txt)
        self.assertIn('["198.51.100.0/24"] = 2,', txt)
        self.assertIn('["203.0.113.0/24"] = 2,', txt)

    def test_hostlist_reload_detects_updated_auto_hostlist(self):
        hl_auto = os.path.join(self.tmp.name, "winws2_auto_hostlist.txt")
        ag = AutoGuardian(
            memory=self.memory,
            seeds_lua_path=self.seeds_path,
            network_fp="home",
            hostlist_files=[hl_auto],
            failure_threshold=2,
            clock=self.clock,
            wall_clock=self.wall,
        )
        # Пока файл не создан — ни один хост не попадает в область наблюдения.
        self.assertIsNone(ag.on_observation("later.example", "198.51.100.1", kind="silent_drop"))
        self.assertIsNone(ag.on_observation("later.example", "198.51.100.1", kind="silent_drop"))
        self.assertEqual(ag.adaptations_count, 0)

        with open(hl_auto, "w", encoding="utf-8") as f:
            f.write("later.example\n")
        self.assertIsNone(ag.on_observation("later.example", "198.51.100.1", kind="silent_drop"))
        self.assertEqual(ag.on_observation("later.example", "198.51.100.1", kind="silent_drop"), 2)


if __name__ == "__main__":
    unittest.main()
