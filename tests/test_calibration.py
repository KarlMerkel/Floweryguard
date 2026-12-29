"""Модульные тесты для модуля «Калибровка» (flowguard/calibration.py).
"""

import os
import tempfile
import unittest
from unittest.mock import patch, MagicMock
from Floweryguard.calibration import (
    FAST_CALIBRATION_DOMAINS,
    FULL_CALIBRATION_DOMAINS,
    CALIBRATION_CANDIDATE_STRATEGIES,
    StrategyCalibrator,
    probe_tls_strategy,
)
from Floweryguard.strategy import ThompsonStrategySelector


class TestCalibrationTargets(unittest.TestCase):
    """Проверка списков сайтов калибровки."""

    def test_fast_targets_present(self):
        self.assertGreaterEqual(len(FAST_CALIBRATION_DOMAINS), 10)
        self.assertIn("www.youtube.com", FAST_CALIBRATION_DOMAINS)
        self.assertIn("discord.com", FAST_CALIBRATION_DOMAINS)

    def test_full_targets_count_and_domains(self):
        self.assertGreaterEqual(len(FULL_CALIBRATION_DOMAINS), 90)
        self.assertIn("instagram.com", FULL_CALIBRATION_DOMAINS)
        self.assertIn("rutracker.org", FULL_CALIBRATION_DOMAINS)
        self.assertIn("torproject.org", FULL_CALIBRATION_DOMAINS)
        self.assertIn("proton.me", FULL_CALIBRATION_DOMAINS)
        self.assertIn("meduza.io", FULL_CALIBRATION_DOMAINS)
        # Мёртвые и битые по сертификату корневые домены удалены
        self.assertNotIn("googlevideo.com", FULL_CALIBRATION_DOMAINS)
        self.assertNotIn("waybackmachine.org", FULL_CALIBRATION_DOMAINS)
        self.assertNotIn("rr1---sn-4g5ednks.googlevideo.com", FAST_CALIBRATION_DOMAINS)
        self.assertIn("multi_tls_record_frag", CALIBRATION_CANDIDATE_STRATEGIES)


class TestStrategyCalibrator(unittest.TestCase):
    """Тесты диспетчера калибровки и обучения модели."""

    def setUp(self):
        self.mock_engine = MagicMock(spec=ThompsonStrategySelector)
        self.calibrator = StrategyCalibrator(engine=self.mock_engine, max_workers=4)

    @patch("Floweryguard.calibration.probe_http_strategy")
    def test_run_fast_calibration_success_flow(self, mock_probe):
        # Эмулируем: combo_tlsrec_tcpsplit всегда успешен, direct сбоит
        def fake_probe(domain, strategy, **kwargs):
            if strategy == "combo_tlsrec_tcpsplit":
                return True, 45.0, "HTTP 200 OK (64KB)"
            else:
                return False, 120.0, "TSPU TCP RST"

        mock_probe.side_effect = fake_probe

        report = self.calibrator.run_calibration(mode="fast")

        self.assertEqual(report["mode"], "fast")
        self.assertEqual(report["total_domains"], len(FAST_CALIBRATION_DOMAINS))
        self.assertEqual(report["winning_strategy"], "combo_tlsrec_tcpsplit")
        self.assertIn("stall_16k_count", report["ranked_strategies"][0])

        # Проверяем, что ML-движок вызывался для фиксации успехов и неудач с флагом is_calibration=True
        self.assertTrue(self.mock_engine.record_success.called)
        self.assertTrue(self.mock_engine.record_failure.called)
        # Проверяем передачу аргумента is_calibration=True
        _, last_fail_kwargs = self.mock_engine.record_failure.call_args
        self.assertTrue(last_fail_kwargs.get("is_calibration", False))
        self.assertFalse(self.mock_engine.save_scores.called)

    @patch("Floweryguard.calibration.probe_http_strategy")
    def test_cancellation(self, mock_probe):
        mock_probe.return_value = (True, 50.0, "HTTP 200 OK (64KB)")
        self.calibrator.cancel()
        report = self.calibrator.run_calibration(mode="fast")
        # При установленном флаге отмены completed_probes должен быть 0 или минимальным
        self.assertLessEqual(report["completed_probes"], 2)

    def test_tcp_overlap_sni_registered_and_dispatched(self):
        """Проверка присутствия Ptacek-Newsham tcp_overlap_sni в калибровке и диспетчере."""
        from Floweryguard.strategy import STRATEGY_DISPATCH
        self.assertIn("tcp_overlap_sni", CALIBRATION_CANDIDATE_STRATEGIES)
        self.assertIn("tcp_overlap_sni", STRATEGY_DISPATCH)
        self.assertTrue(callable(STRATEGY_DISPATCH["tcp_overlap_sni"]))

    def test_soften_calibration_priors_preserves_variance(self):
        """Проверка защиты от зацементирования: смягчение весов перед повторной калибровкой."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            selector = ThompsonStrategySelector(
                enabled=True, scores_file=os.path.join(tmp_dir, "scores.json")
            )
            domain = "test-overfit.org"
            strat = "tcp_split_sni_mid"

            # Искусственно накачиваем веса до экстремума (симулируем многократные проверки)
            for _ in range(15):
                selector.record_success(domain, strat, rtt_ms=40.0, is_calibration=False)

            scores_before = selector.get_domain_scores(domain)[strat]
            self.assertGreater(scores_before["alpha"], 10.0)

            # Вызываем смягчение
            selector.soften_calibration_priors(factor=0.75)
            scores_after = selector.get_domain_scores(domain)[strat]

            # Вес должен быть плавно уменьшен (pulling), но остаться >= 0.5
            self.assertLess(scores_after["alpha"], scores_before["alpha"])
            self.assertGreaterEqual(scores_after["alpha"], 0.5)

    def test_calibration_damping_limits_penalty(self):
        """Проверка демпфирования: штраф при калибровке в разы мягче, чем при боевом сбое."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            selector = ThompsonStrategySelector(
                enabled=True, scores_file=os.path.join(tmp_dir, "scores.json")
            )
            domain_prod = "prod-fail.org"
            domain_cal = "cal-fail.org"
            strat = "tcp_split_sni_mid"

            # Боевой сбой (браузер)
            selector.record_failure(domain_prod, strat, is_tspu=True, is_calibration=False)
            prod_beta = selector.get_domain_scores(domain_prod)[strat]["beta"]

            # Калибровочный сбой (синтетический зонд)
            selector.record_failure(domain_cal, strat, is_tspu=True, is_calibration=True)
            cal_beta = selector.get_domain_scores(domain_cal)[strat]["beta"]

            # Калибровочный штраф (2.5) значительно меньше боевого (15.0)
            self.assertLess(cal_beta, prod_beta)

    def test_warmup_harvester_skips_when_winws2_tcp_active(self):
        from Floweryguard.calibration import WarmUpHarvester
        harvester = WarmUpHarvester(self.mock_engine, delay_start=0.0, interval=0.01)
        with patch("Floweryguard.calibration.is_winws_tcp_filtering_active", return_value=True), \
             patch("Floweryguard.calibration.probe_http_strategy") as mock_probe:
            harvester._run()
            mock_probe.assert_not_called()

    def test_calibrator_packet_synthesis_wiring(self):
        fake_router = MagicMock()
        fake_router.resolve.return_value = ["198.51.100.10"]
        cal = StrategyCalibrator(engine=self.mock_engine, max_workers=2, dns_router=fake_router)
        fake_report = MagicMock(elapsed_ms=1234.0, probes_executed=18, subnet_assignments={"198.51.100.0/24": 1}, selected_genes=())
        with patch("flowguard.strategy_synthesizer.run_live_winws2_synthesis", return_value=fake_report) as mock_synth:
            res = cal.run_packet_calibration(
                domains=["a.example", "b.example"],
                bin_dir="fake_bin",
                network="home-test",
                memory_path="mem.json",
                seeds_lua_path="seeds.lua",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["subnets_learned"], 1)
            self.assertTrue(mock_synth.called)


if __name__ == "__main__":
    unittest.main()
