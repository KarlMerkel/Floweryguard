"""Голосовые TLS-шлюзы сохраняют запрошенный порт при поиске резерва."""
import unittest
from unittest.mock import Mock, patch

from flowguard.proxy import DPIBypassProxy
from flowguard.route_recovery import probe_tls_route


class VoiceRecoveryPortTests(unittest.TestCase):
    def test_observed_voice_ports_enter_recovery(self):
        proxy = object.__new__(DPIBypassProxy)
        proxy.is_running = True
        proxy.config = None
        proxy.route_recovery = Mock()
        for port in (443, 2053, 2083, 2087):
            with self.subTest(port=port):
                self.assertTrue(proxy._recovery_enabled_for(
                    'C-AMS20-1c91c1e8.DISCORD.MEDIA.', port))
        for host, port in (('discord.media.example', 2087),
                           ('discord.com', 2087), ('example.org', 443),
                           ('voice.discord.media', 80), ('voice.discord.media', 50000)):
            with self.subTest(host=host, port=port):
                self.assertFalse(proxy._recovery_enabled_for(host, port))

    def test_probe_validates_certificate_on_original_voice_port(self):
        for port in (2053, 2083, 2087):
            with self.subTest(port=port):
                context, sock = Mock(), Mock()
                sock.__enter__ = Mock(return_value=sock)
                sock.__exit__ = Mock(return_value=False)
                with patch('flowguard.route_recovery.ssl.create_default_context', return_value=context), \
                        patch('flowguard.route_recovery.socket.create_connection', return_value=sock) as connect:
                    result = probe_tls_route('voice.discord.media', port, '1.1.1.1', 'direct', 1)
                self.assertTrue(result.verified, result)
                self.assertEqual(connect.call_args.args[0], ('1.1.1.1', port))
                self.assertEqual(context.wrap_bio.call_args.kwargs['server_hostname'], 'voice.discord.media')

    def test_probe_rejects_unrelated_ports_and_private_addresses(self):
        for host, port, ip in (('voice.discord.media', 50000, '1.1.1.1'),
                                ('voice.discord.media.example', 2087, '1.1.1.1'),
                                ('discord.com', 2087, '1.1.1.1'),
                                ('voice.discord.media', 2087, '127.0.0.1')):
            with self.subTest(host=host, port=port, ip=ip), \
                    patch('flowguard.route_recovery.socket.create_connection') as connect:
                self.assertFalse(probe_tls_route(host, port, ip, 'direct', 1).verified)
                connect.assert_not_called()
