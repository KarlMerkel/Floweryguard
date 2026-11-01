"""Собственная TLS-проба сохраняет стадию ошибки и не становится загрузкой клиента."""
import socket
import ssl
import unittest
from unittest.mock import Mock, patch

from flowguard.route_evidence import RouteEvidence, RouteKey
from flowguard.route_recovery import RecoveryRoutes, probe_tls_route, verify_tls_route


class ProbeEvidenceTests(unittest.TestCase):
    def probe_error(self, error):
        context = Mock()
        context.wrap_bio.return_value.do_handshake.side_effect = error
        sock = Mock()
        sock.__enter__ = Mock(return_value=sock)
        sock.__exit__ = Mock(return_value=False)
        with patch('flowguard.route_recovery.ssl.create_default_context', return_value=context), \
                patch('flowguard.route_recovery.socket.create_connection', return_value=sock):
            return probe_tls_route('discord.com', 443, '1.1.1.1', 'direct', 1)

    def test_certificate_error_and_tls_timeout_are_distinct(self):
        certificate = self.probe_error(ssl.SSLCertVerificationError('private error text'))
        timeout = self.probe_error(socket.timeout('private timeout text'))
        self.assertEqual(certificate.outcome, 'certificate_error')
        self.assertEqual(timeout.outcome, 'tls_timeout')
        self.assertFalse(certificate.verified)
        self.assertNotIn('private', repr(certificate))
        self.assertEqual(certificate.stage, 'tls')

    def test_tcp_error_is_separate(self):
        with patch('flowguard.route_recovery.socket.create_connection', side_effect=socket.timeout):
            result = probe_tls_route('discord.com', 443, '1.1.1.1', 'direct', 1)
        self.assertEqual(result.outcome, 'tcp_error')
        self.assertEqual(result.stage, 'tcp')

    def test_boolean_interface_remains_compatible(self):
        with patch('flowguard.route_recovery.probe_tls_route') as probe:
            probe.return_value.verified = False
            self.assertIs(verify_tls_route('discord.com', 443, '1.1.1.1', 'direct', 1), False)

    def test_manager_records_probe_without_claiming_full_http_or_client_progress(self):
        evidence = RouteEvidence()
        manager = RecoveryRoutes(probe=lambda *args: True, evidence=evidence)
        self.addCleanup(manager.close)
        route = RouteKey('wifi', 'discord.com', 443, '1.1.1.1', 'direct')
        result = manager.find('wifi', route.host, 443, [(route.ip, route.strategy)], 1)
        self.assertEqual(result, (route.ip, route.strategy))
        summary = evidence.summary(route)
        self.assertEqual(summary.tls_verified, 1)
        self.assertEqual(summary.completed_controls, 0)
        self.assertEqual(summary.progress, 0)

    def test_default_probe_keeps_reason_in_evidence(self):
        evidence = RouteEvidence()
        manager = RecoveryRoutes(evidence=evidence)
        self.addCleanup(manager.close)
        with patch('flowguard.route_recovery.socket.create_connection', side_effect=ConnectionRefusedError):
            result = manager.find('wifi', 'discord.com', 443, [('1.1.1.1', 'direct')], 1)
        self.assertIsNone(result)
        summary = evidence.summary(RouteKey('wifi', 'discord.com', 443, '1.1.1.1', 'direct'))
        self.assertEqual(summary.probe_failures, 1)
