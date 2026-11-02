"""Рабочий резерв должен находиться без второго вызова и обновления страницы."""
from concurrent.futures import ThreadPoolExecutor
import threading
import unittest

from flowguard.route_recovery import RecoveryRoutes


class RecoverySingleAttemptTests(unittest.TestCase):
    def test_reaches_third_pair_within_one_request(self):
        pairs = [('192.0.2.%s' % i, 'direct') for i in (1, 2, 3)]
        calls = []
        def probe(host, port, ip, strategy, timeout):
            calls.append(ip)
            return ip == pairs[-1][0]
        manager = RecoveryRoutes(probe=probe)
        self.addCleanup(manager.close)
        self.assertEqual(manager.find('wifi', 'discord.com', 443, pairs, 1), pairs[-1])
        self.assertEqual(set(calls), {ip for ip, _ in pairs})

    def test_cached_other_technique_does_not_prevent_manual_search(self):
        manager = RecoveryRoutes(probe=lambda *args: True)
        self.addCleanup(manager.close)
        direct = ('192.0.2.1', 'direct')
        manual = ('192.0.2.1', 'tls_record_frag')
        self.assertEqual(manager.find('wifi', 'discord.com', 443, [direct], 1), direct)
        self.assertEqual(manager.find('wifi', 'discord.com', 443, [manual], 1), manual)

    def test_rejected_generation_cannot_be_published_by_late_probe(self):
        entered, release = threading.Event(), threading.Event()
        def probe(*args):
            entered.set()
            release.wait(2)
            return True
        manager = RecoveryRoutes(probe=probe)
        self.addCleanup(manager.close)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(manager.find, 'wifi', 'discord.com', 443,
                                 [('192.0.2.1', 'direct')], 1)
            self.assertTrue(entered.wait(1))
            manager.reject('wifi', 'discord.com', 443, '192.0.2.1')
            release.set()
            self.assertIsNone(future.result(1))
        self.assertIsNone(manager.get('wifi', 'discord.com', 443))

    def test_failed_automatic_search_does_not_cool_down_disjoint_manual_choice(self):
        manager = RecoveryRoutes(probe=lambda host, port, ip, strategy, timeout: strategy == 'direct')
        self.addCleanup(manager.close)
        self.assertIsNone(manager.find('wifi', 'discord.com', 443,
                                       [('192.0.2.1', 'tls_record_frag')], 1))
        self.assertEqual(manager.find('wifi', 'discord.com', 443,
                                       [('192.0.2.1', 'direct')], 1), ('192.0.2.1', 'direct'))

    def test_failure_on_unrelated_ip_does_not_cancel_useful_search(self):
        entered, release = threading.Event(), threading.Event()
        def probe(*args):
            entered.set()
            release.wait(2)
            return True
        manager = RecoveryRoutes(probe=probe)
        self.addCleanup(manager.close)
        pair = ('192.0.2.1', 'direct')
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(manager.find, 'wifi', 'discord.com', 443, [pair], 1)
            self.assertTrue(entered.wait(1))
            manager.reject('wifi', 'discord.com', 443, '192.0.2.99')
            release.set()
            self.assertEqual(future.result(1), pair)
