"""Тесты исправлений TGWSProxyServer (приоритет good IP, backoff, single-flight) и PowerWatchdog."""

import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from flowguard.config import Config
from flowguard.power_watchdog import PowerWatchdog
from flowguard.tg_ws_proxy import TGWSProxyServer


class _ListDNS:
    """Тестовый DNS-резолвер, возвращающий заранее заданный список IP."""

    def __init__(self, mapping):
        self._mapping = mapping

    def resolve(self, host):
        return list(self._mapping.get(host, ()))

    def close(self):
        pass


class _DummyApp:
    """Минимальный мок приложения для проверки PowerWatchdog."""

    def __init__(self):
        self._is_active = True
        self.config = Config()
        self.proxy_server = MagicMock()
        self.proxy_mgr = MagicMock()
        self.ttl_mgr = MagicMock()
        self.quic_blocker = MagicMock()
        self.dns_mgr = MagicMock()
        self.profile_mgr = MagicMock()
        self.profile_mgr.auto_detect_and_apply.return_value = ("default", "fp")
        self.voice_helper = MagicMock()
        self.tray_icon = MagicMock()


class TestTGWSProxyFixes(unittest.TestCase):
    def test_good_candidate_is_prioritized_and_updated(self):
        host = "kws3.web.telegram.org"
        dns = _ListDNS({host: ["198.51.100.1", "198.51.100.2", "198.51.100.3"]})
        proxy = TGWSProxyServer(port=0, dns_router=dns, fallback_tcp=True)

        self.assertEqual(
            proxy._candidate_ws_ips(host, 3),
            ["198.51.100.1", "198.51.100.2", "198.51.100.3"],
        )

        # Запоминаем успешный IP -> он ставится первым
        proxy._mark_good_candidate(3, host, "198.51.100.3")
        self.assertEqual(
            proxy._candidate_ws_ips(host, 3),
            ["198.51.100.3", "198.51.100.1", "198.51.100.2"],
        )

        # Успех на другом IP обновляет _good_candidates
        proxy._mark_good_candidate(3, host, "198.51.100.2")
        self.assertEqual(proxy._good_candidates[(3, host)], "198.51.100.2")
        self.assertEqual(proxy._candidate_ws_ips(host, 3)[0], "198.51.100.2")

        # Если good IP попал в активный backoff — он не возвращается среди fresh
        proxy._mark_bad_candidate(host, "198.51.100.2")
        self.assertEqual(
            proxy._candidate_ws_ips(host, 3),
            ["198.51.100.1", "198.51.100.3"],
        )

    def test_exponential_backoff_and_reset_on_success(self):
        host = "kws1.web.telegram.org"
        ip = "203.0.113.10"
        proxy = TGWSProxyServer(port=0, bad_ip_ttl=60.0, dns_router=_ListDNS({host: [ip]}))

        fake_now = [1000.0]
        expected_ttls = [60.0, 120.0, 240.0, 480.0, 480.0]
        with patch("flowguard.tg_ws_proxy.time.monotonic", side_effect=lambda: fake_now[0]):
            for idx, expected in enumerate(expected_ttls, start=1):
                proxy._mark_bad_candidate(host, ip)
                self.assertEqual(proxy._bad_failures[(host, ip)], idx)
                self.assertAlmostEqual(
                    proxy._bad_candidates[(host, ip)] - fake_now[0],
                    expected,
                    places=3,
                )

            # Успех сбрасывает счётчик и обновляет _good_candidates
            proxy._mark_good_candidate(1, host, ip)
            self.assertNotIn((host, ip), proxy._bad_failures)
            self.assertNotIn((host, ip), proxy._bad_candidates)
            self.assertEqual(proxy._good_candidates[(1, host)], ip)

            # Следующий сбой снова начинается с 60 с
            proxy._mark_bad_candidate(host, ip)
            self.assertEqual(proxy._bad_failures[(host, ip)], 1)
            self.assertAlmostEqual(proxy._bad_candidates[(host, ip)] - fake_now[0], 60.0, places=3)

    def test_stale_skipped_when_fallback_tcp_true_and_single_stale_when_false(self):
        host = "kws5.web.telegram.org"
        ips = ["203.0.113.51", "203.0.113.52"]
        dns = _ListDNS({host: ips})

        proxy_fast = TGWSProxyServer(port=0, bad_ip_ttl=60.0, fallback_tcp=True, dns_router=dns)
        for ip in ips:
            proxy_fast._mark_bad_candidate(host, ip)
        self.assertEqual(proxy_fast._candidate_ws_ips(host, 5), [])
        with patch("flowguard.tg_ws_proxy.open_tg_ws_tunnel") as mock_open:
            self.assertIsNone(proxy_fast._open_ws_for_dc(5, False))
            mock_open.assert_not_called()

        proxy_no_fb = TGWSProxyServer(port=0, bad_ip_ttl=60.0, fallback_tcp=False, dns_router=dns)
        for ip in ips:
            proxy_no_fb._mark_bad_candidate(host, ip)
        self.assertEqual(proxy_no_fb._candidate_ws_ips(host, 5), ["203.0.113.51"])

    def test_single_flight_probe_prevents_thundering_herd(self):
        host = "kws3.web.telegram.org"
        bad_ip = "203.0.113.40"
        good_ip = "203.0.113.41"
        dns = _ListDNS({host: [bad_ip, good_ip]})
        proxy = TGWSProxyServer(port=0, bad_ip_ttl=60.0, fallback_tcp=True, dns_router=dns)

        # Помечаем bad_ip как ранее неудачный, но с уже истёкшим backoff
        proxy._bad_failures[(host, bad_ip)] = 1
        proxy._bad_candidates[(host, bad_ip)] = time.monotonic() - 1.0

        entered_probe = threading.Event()
        release_probe = threading.Event()
        calls = []
        calls_lock = threading.Lock()

        def fake_open_ws(host, connect_ip, port=443, timeout=4.0, ssl_context=None):
            with calls_lock:
                calls.append(connect_ip)
            if connect_ip == bad_ip:
                entered_probe.set()
                release_probe.wait(timeout=3.0)
                raise TimeoutError("still dead")
            return MagicMock(), "HTTP/1.1 101 Switching Protocols"

        with patch("flowguard.tg_ws_proxy.open_tg_ws_tunnel", side_effect=fake_open_ws):
            t1 = threading.Thread(target=proxy._open_ws_for_dc, args=(3, False), daemon=True)
            t1.start()
            self.assertTrue(entered_probe.wait(timeout=2.0))

            # Пока t1 активно перепроверяет bad_ip, _candidate_ws_ips для второго потока пропускает его
            self.assertEqual(proxy._candidate_ws_ips(host, 3), [good_ip])
            ws2 = proxy._open_ws_for_dc(3, False)
            self.assertIsNotNone(ws2)

            release_probe.set()
            t1.join(timeout=2.0)

        # bad_ip был перепроверен ровно один раз, а после завершения снят из _probing_stale
        self.assertEqual(calls.count(bad_ip), 1)
        self.assertNotIn((host, bad_ip), proxy._probing_stale)
        self.assertEqual(proxy._good_candidates[(3, host)], good_ip)

    def test_single_flight_returns_empty_when_only_candidate_probing_and_fallback_true(self):
        host = "kws1.web.telegram.org"
        ip = "203.0.113.11"
        dns = _ListDNS({host: [ip]})
        proxy = TGWSProxyServer(port=0, bad_ip_ttl=60.0, fallback_tcp=True, dns_router=dns)
        proxy._bad_failures[(host, ip)] = 2
        proxy._bad_candidates[(host, ip)] = time.monotonic() - 1.0
        proxy._probing_stale.add((host, ip))
        self.assertEqual(proxy._candidate_ws_ips(host, 1), [])

        # При fallback_tcp=False, если это единственный кандидат, допускается попытка
        proxy.fallback_tcp = False
        self.assertEqual(proxy._candidate_ws_ips(host, 1), [ip])


class TestPowerWatchdogFixes(unittest.TestCase):
    def setUp(self):
        self.app = _DummyApp()
        self.watchdog = PowerWatchdog(self.app, check_interval=0.1, time_jump_threshold=0.5)

    def tearDown(self):
        self.watchdog.stop()

    def test_cooldown_blocks_rapid_double_recovery_and_in_progress_flag(self):
        self.assertGreaterEqual(self.watchdog._recovery_cooldown, 8.0)
        entered = threading.Event()
        release = threading.Event()

        def slow_recover(_reason):
            entered.set()
            release.wait(timeout=3.0)

        with patch.object(self.watchdog, "_recover", side_effect=slow_recover):
            self.assertTrue(self.watchdog.trigger_recovery("Time Jump Detected"))
            self.assertTrue(entered.wait(timeout=2.0))
            self.assertTrue(self.watchdog._recovery_in_progress)

            # Пока восстановление активно — даже если cooldown уже прошёл, повторный запуск запрещён
            self.watchdog._last_recovery_time = time.time() - (self.watchdog._recovery_cooldown + 10.0)
            self.assertFalse(self.watchdog.trigger_recovery("Win32 Power Event 0x0012"))
            self.assertEqual(self.watchdog.recoveries_count, 1)

            release.set()
            # Ждём снятия флага _recovery_in_progress после завершения
            deadline = time.time() + 2.0
            while self.watchdog._recovery_in_progress and time.time() < deadline:
                time.sleep(0.01)

            self.assertFalse(self.watchdog._recovery_in_progress)
            # Сразу после завершения действует cooldown (отсчитывается от момента завершения)
            self.assertFalse(self.watchdog.trigger_recovery("Win32 Power Event 0x0012"))
            self.assertEqual(self.watchdog.recoveries_count, 1)

            # После истечения cooldown восстановление снова разрешено
            self.watchdog._last_recovery_time = time.time() - (self.watchdog._recovery_cooldown + 1.0)
            self.assertTrue(self.watchdog.trigger_recovery("After Cooldown"))
            self.assertEqual(self.watchdog.recoveries_count, 2)


if __name__ == "__main__":
    unittest.main()
