"""Тесты эволюционного синтезатора winws2-стратегий, /24 памяти и восстановления запуска."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from flowguard.packet_engine import PacketEngine
from flowguard.strategy_synthesizer import (
    ProbeOutcome,
    StrategyGene,
    StrategySynthesizer,
    SubnetStrategyMemory,
    TargetSpec,
    generate_candidate_pool,
    get_canonical_circular_genes,
    ip_to_subnet_prefix,
    score_probe_result,
    select_canary_targets,
)


class TestStrategySynthesizer(unittest.TestCase):
    def test_ip_to_subnet_prefix(self):
        self.assertEqual(ip_to_subnet_prefix("198.51.100.42"), "198.51.100.0/24")
        self.assertEqual(ip_to_subnet_prefix("203.0.113.1"), "203.0.113.0/24")
        self.assertEqual(ip_to_subnet_prefix("2001:db8:abcd:1234::1"), "2001:db8:abcd::/48")
        self.assertEqual(ip_to_subnet_prefix("::ffff:198.51.100.9"), "198.51.100.0/24")
        self.assertIsNone(ip_to_subnet_prefix("not-an-ip"))

    def test_gene_validation_and_lua_rendering(self):
        fake_gene = StrategyGene(kind="fake_multidisorder", pos="1,midsld", fooling="tcp_md5:ip_autottl=2,2-12", repeats=6)
        self.assertTrue(fake_gene.validate())
        args = fake_gene.to_lua_args(strategy_index=1)
        self.assertEqual(len(args), 2)
        self.assertIn("tcp_md5", args[0])
        self.assertIn("strategy=1", args[0])
        self.assertIn("multidisorder:pos=1,midsld:strategy=1", args[1])

        ovl_gene = StrategyGene(kind="multisplit", pos="1,sniext+1,midsld", seqovl=2, seqovl_pattern="0x0000", wssize=1400)
        ovl_args = ovl_gene.to_lua_args(strategy_index=3)
        self.assertTrue(any(a.startswith("--lua-desync=wssize:wsize=1400") for a in ovl_args))
        self.assertTrue(any("multisplit:pos=1,sniext+1,midsld:seqovl=2:seqovl_pattern=0x0000:strategy=3" in a for a in ovl_args))

        bad_gene = StrategyGene(kind="unknown_kind")
        self.assertFalse(bad_gene.validate())
        with self.assertRaises(ValueError):
            bad_gene.to_lua_args()

    def test_score_prefers_full_transfer_and_penalizes_16k_stall(self):
        small_ok = score_probe_result(ProbeOutcome("a.example", "198.51.100.1", True, bytes_received=2048, ttfb_ms=100))
        big_ok = score_probe_result(ProbeOutcome("a.example", "198.51.100.1", True, bytes_received=131072, ttfb_ms=250))
        stall = score_probe_result(ProbeOutcome("a.example", "198.51.100.1", False, bytes_received=16192, stall_16k=True))
        self.assertGreater(big_ok, small_ok)
        self.assertLess(stall, 0.0)

    def test_synthesizer_greedy_set_cover_and_subnet_memory(self):
        g_primary = StrategyGene(kind="fake_multidisorder", pos="1,midsld", fooling="tcp_md5")
        g_secondary = StrategyGene(kind="multisplit", pos="1,sniext+1,midsld", seqovl=2, seqovl_pattern="0x0000")
        g_redundant = StrategyGene(kind="hostfakesplit", pos="midsld", fooling="tcp_md5")

        def evaluator(gene):
            if gene == g_primary:
                return [
                    ProbeOutcome("a.example", "198.51.100.10", True, bytes_received=100000, ttfb_ms=120),
                    ProbeOutcome("b.example", "198.51.100.20", True, bytes_received=100000, ttfb_ms=150),
                    ProbeOutcome("c.example", "203.0.113.5", False, error="timeout"),
                ]
            if gene == g_secondary:
                return [
                    ProbeOutcome("a.example", "198.51.100.10", False, stall_16k=True),
                    ProbeOutcome("b.example", "198.51.100.20", False, error="timeout"),
                    ProbeOutcome("c.example", "203.0.113.5", True, bytes_received=90000, ttfb_ms=90),
                ]
            return [
                ProbeOutcome("a.example", "198.51.100.10", True, bytes_received=50000, ttfb_ms=400),
                ProbeOutcome("b.example", "198.51.100.20", False, error="timeout"),
                ProbeOutcome("c.example", "203.0.113.5", False, error="timeout"),
            ]

        with tempfile.TemporaryDirectory() as td:
            mem_path = str(Path(td) / "subnet_memory.json")
            lua_path = str(Path(td) / "flowery-seeds.lua")
            mem = SubnetStrategyMemory(path=mem_path, ttl_seconds=60.0)
            synth = StrategySynthesizer(memory=mem, candidate_pool=[g_primary, g_secondary, g_redundant], evaluator=evaluator, max_slots=3)
            report = synth.run(network="net-home")

            self.assertEqual(report.selected_genes, (g_primary, g_secondary))
            self.assertEqual(report.subnet_assignments["198.51.100.0/24"], 1)
            self.assertEqual(report.subnet_assignments["203.0.113.0/24"], 2)

            self.assertTrue(mem.save())
            reloaded = SubnetStrategyMemory(path=mem_path, ttl_seconds=60.0)
            self.assertEqual(reloaded.get_slot("net-home", "198.51.100.99"), 1)
            self.assertEqual(reloaded.get_slot("net-home", "203.0.113.42"), 2)

            count = reloaded.write_lua_seeds(lua_path, network="net-home")
            self.assertEqual(count, 2)
            lua_text = Path(lua_path).read_text(encoding="utf-8")
            self.assertIn('["198.51.100.0/24"] = 1', lua_text)
            self.assertIn('["203.0.113.0/24"] = 2', lua_text)
            # Истечение TTL очищает запись
            self.assertIsNone(reloaded.get_slot("net-home", "203.0.113.42", now=1e12))

    def test_generate_candidate_pool_deduplicated_and_valid(self):
        pool = generate_candidate_pool(("flowery_tls", "flowery_5ka", "flowery_tls"))
        self.assertGreaterEqual(len(pool), 8)
        ids = [g.gene_id() for g in pool]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(g.validate() for g in pool))

    def test_packet_engine_retries_once_on_dll_init_failed(self):
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig")
        p_fail = MagicMock()
        p_fail.poll.return_value = 3221225794  # 0xC0000142
        p_ok = MagicMock()
        p_ok.poll.return_value = None
        p_ok.pid = 12345

        with patch("flowguard.packet_engine.cleanup_orphaned_winws"), \
             patch("flowguard.packet_engine.is_system_winws_running", side_effect=[False, True]), \
             patch("flowguard.packet_engine.is_admin", return_value=True), \
             patch("flowguard.packet_engine.subprocess.Popen", side_effect=[p_fail, p_ok]) as mock_popen, \
             patch("flowguard.packet_engine.time.sleep"), \
             patch("flowguard.packet_engine.invalidate_tcp_status_cache"):
            self.assertTrue(pe.start())
            self.assertEqual(mock_popen.call_count, 2)
            self.assertTrue(pe.managed_by_us)

    def test_packet_engine_includes_flowery_memory_lua_when_present(self):
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig")
        args = pe.build_winws2_args()
        self.assertTrue(any(a.startswith("--lua-init=@") and "flowery-memory.lua" in a for a in args))
        self.assertTrue(any("flowery_circular:fails=2:retrans=2" in a for a in args))
        self.assertTrue(any("multisplit:pos=1,sniext+1,midsld:seqovl=2:seqovl_pattern=0x0000:strategy=3" in a for a in args))

    def test_select_canary_targets_prioritizes_unique_subnets(self):
        targets = [
            TargetSpec("a1.example", "198.51.100.1"),
            TargetSpec("a2.example", "198.51.100.2"),
            TargetSpec("b1.example", "203.0.113.1"),
            TargetSpec("c1.example", "192.0.2.1"),
        ]
        canary = select_canary_targets(targets, limit=3)
        self.assertEqual([t.host for t in canary], ["a1.example", "b1.example", "c1.example"])

    def test_run_fast_residual_cuts_probes_and_uses_canonical_slots(self):
        targets = [
            TargetSpec("t1.example", "198.51.100.10"),
            TargetSpec("t2.example", "198.51.100.20"),
            TargetSpec("t3.example", "203.0.113.10"),
            TargetSpec("t4.example", "192.0.2.10"),
        ]
        pool = list(get_canonical_circular_genes())

        def eval_subset(gene, subset):
            # Слот 1 покрывает 3 из 4 целей; слот 2 покрывает оставшуюся 1 цель -> стоп без прогона слотов 3..5!
            outs = []
            for t in subset:
                if gene == pool[0] and t.host != "t3.example":
                    outs.append(ProbeOutcome(t.host, t.ip, True, bytes_received=80000, ttfb_ms=110))
                elif gene == pool[1] and t.host == "t3.example":
                    outs.append(ProbeOutcome(t.host, t.ip, True, bytes_received=70000, ttfb_ms=95))
                else:
                    outs.append(ProbeOutcome(t.host, t.ip, False, error="timeout"))
            return outs

        mem = SubnetStrategyMemory()
        synth = StrategySynthesizer(memory=mem, candidate_pool=pool, target_evaluator=eval_subset, max_slots=5)
        report = synth.run_fast(targets, network="net-fast", canonical_slots=True)
        # Вместо 5 * 4 = 20 проб выполнено ровно 4 + 1 = 5 проб (экономия 75%!)
        self.assertEqual(report.probes_executed, 5)
        self.assertEqual(mem.get_slot("net-fast", "198.51.100.10"), 1)
        self.assertEqual(mem.get_slot("net-fast", "203.0.113.10"), 2)
        self.assertEqual(mem.get_slot("net-fast", "192.0.2.10"), 1)

    def test_beta_confidence_prefers_consistent_slot_over_flaky_one(self):
        mem = SubnetStrategyMemory()
        # Слот 2: 1 победа, 2 провала (нестабильный)
        mem.record("net", "198.51.100.5", strategy_slot=2, ok=True, ttfb_ms=100)
        mem.record("net", "198.51.100.5", strategy_slot=2, ok=False, stall_16k=True)
        mem.record("net", "198.51.100.5", strategy_slot=2, ok=False)
        # Слот 3: 4 из 4 стабильно
        for _ in range(4):
            mem.record("net", "198.51.100.5", strategy_slot=3, ok=True, ttfb_ms=120)
        self.assertEqual(mem.get_slot("net", "198.51.100.99"), 3)

    def test_canonical_genes_match_packet_engine_slots_1_to_7(self):
        pe = PacketEngine(mode="hybrid", tcp_desync=True, tcp_fooling="md5sig", tcp_autottl=True, split_seqovl=16, repeats=6)
        args = pe.build_winws2_args()
        genes = get_canonical_circular_genes(split_seqovl=16, repeats=6)
        self.assertEqual(len(genes), 7)
        self.assertEqual(genes[5].seqovl, 681)
        self.assertEqual(genes[6].kind, "hostfakesplit")
        self.assertEqual(genes[6].fooling, "tcp_ts")
        for idx, gene in enumerate(genes, 1):
            for expected_arg in gene.to_lua_args(strategy_index=idx):
                self.assertIn(expected_arg, args)

    def test_compute_default_strategy_selects_non_fake_majority(self):
        from flowguard.strategy_synthesizer import compute_default_strategy

        self.assertIsNone(compute_default_strategy({"198.51.100.0/24": 1, "203.0.113.0/24": 2}))
        self.assertIsNone(compute_default_strategy({"198.51.100.0/24": 1, "203.0.113.0/24": 1, "192.0.2.0/24": 2}))
        self.assertEqual(
            compute_default_strategy({
                "198.51.100.0/24": 1,
                "203.0.113.0/24": 6,
                "192.0.2.0/24": 6,
                "10.0.0.0/24": 2,
            }),
            6,
        )


if __name__ == "__main__":
    unittest.main()
