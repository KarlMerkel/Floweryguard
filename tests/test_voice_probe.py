"""Тесты транспортной диагностики Discord Voice уровня 1 (flowguard/voice_probe.py)."""
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from unittest.mock import patch

from flowguard.voice_probe import (
    STUN_ATTR_XOR_MAPPED_ADDRESS,
    STUN_BINDING_SUCCESS,
    STUN_MAGIC_COOKIE,
    _BufferedSocket,
    _compute_ws_accept,
    _read_ws_frame,
    build_stun_binding_request,
    check_discord_discovery_blob,
    parse_stun_binding_response,
    run_voice_diagnostics,
)


def _encode_stun_xor_response(tx_id: bytes, ip: str = "198.51.100.7", port: int = 54321, cookie: int = STUN_MAGIC_COOKIE) -> bytes:
    xor_port = port ^ (STUN_MAGIC_COOKIE >> 16)
    cookie_bytes = struct.pack("!I", STUN_MAGIC_COOKIE)
    ip_bytes = socket.inet_pton(socket.AF_INET, ip)
    xor_ip = bytes(ip_bytes[i] ^ cookie_bytes[i] for i in range(4))
    attr_val = struct.pack("!BBH", 0, 1, xor_port) + xor_ip
    attr = struct.pack("!HH", STUN_ATTR_XOR_MAPPED_ADDRESS, len(attr_val)) + attr_val
    return struct.pack("!HHI12s", STUN_BINDING_SUCCESS, len(attr), cookie, tx_id) + attr


class TestVoiceProbe(unittest.TestCase):
    def test_stun_build_and_parse_valid_and_invalid(self):
        req, tx_id = build_stun_binding_request()
        self.assertEqual(len(req), 20)
        self.assertEqual(len(tx_id), 12)
        resp = _encode_stun_xor_response(tx_id, ip="203.0.113.42", port=41234)
        self.assertEqual(parse_stun_binding_response(resp, tx_id), "203.0.113.42:41234")
        # Несовпадающий transaction_id должен отвергаться
        self.assertIsNone(parse_stun_binding_response(resp, b"\x00" * 12))
        # Неверный magic cookie должен отвергаться
        bad_cookie = _encode_stun_xor_response(tx_id, cookie=0xDEADBEEF)
        self.assertIsNone(parse_stun_binding_response(bad_cookie, tx_id))

    def test_ws_accept_and_frame_parsing_7bit_and_16bit(self):
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        self.assertEqual(_compute_ws_accept(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

        small_payload = json.dumps({"op": 10, "d": {"heartbeat_interval": 41250}}).encode("utf-8")
        frame_small = bytes([0x81, len(small_payload)]) + small_payload
        opcode, body = _read_ws_frame(_BufferedSocket(None, frame_small))  # type: ignore[arg-type]
        self.assertEqual(opcode, 1)
        self.assertEqual(json.loads(body.decode("utf-8"))["op"], 10)

        large_payload = b"x" * 200
        frame_large = bytes([0x81, 126]) + struct.pack("!H", len(large_payload)) + large_payload
        opcode, body = _read_ws_frame(_BufferedSocket(None, frame_large))  # type: ignore[arg-type]
        self.assertEqual(opcode, 1)
        self.assertEqual(len(body), 200)

    def test_check_discord_discovery_blob_real_and_corrupt(self):
        res_real = check_discord_discovery_blob(bin_dir=os.path.join(os.path.dirname(__file__), "..", "zapret_bin"))
        self.assertTrue(res_real.ok)
        self.assertIn("74 Б", res_real.detail)

        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "ACTIVE_DISCORD_UDP.bin")
            with open(bad, "wb") as f:
                f.write(b"\x00\x02\x00\x10" + b"\x00" * 16)
            res_bad = check_discord_discovery_blob(bin_dir=td)
            self.assertFalse(res_bad.ok)

    def test_run_voice_diagnostics_contract_and_honest_note(self):
        from flowguard.voice_probe import VoiceCheckResult

        fake_gw = VoiceCheckResult("gateway_ws", "gateway.discord.gg:443", True, 50, "HTTP 101 + Hello")
        fake_media = [VoiceCheckResult("media_tls", "discord.media:443", True, 40, "TLSv1.3")]
        fake_stun = [VoiceCheckResult("stun_udp", "stun.l.google.com:19302", True, 30, "Binding OK")]
        fake_ecmp = VoiceCheckResult("udp_ecmp", "stun.l.google.com:19302", True, 32, "4/4 OK, RTT 30-35 мс")
        fake_blob = VoiceCheckResult("udp_artifact", "ACTIVE_DISCORD_UDP.bin", True, 1, "74 Б OK")

        with patch("flowguard.voice_probe.probe_discord_gateway_ws", return_value=fake_gw), \
             patch("flowguard.voice_probe.probe_discord_media_tls", return_value=fake_media), \
             patch("flowguard.voice_probe.probe_stun_servers", return_value=fake_stun), \
             patch("flowguard.voice_probe.probe_stun_ecmp_stability", return_value=fake_ecmp), \
             patch("flowguard.voice_probe.check_discord_discovery_blob", return_value=fake_blob):
            report = run_voice_diagnostics()
        self.assertTrue(report["transport_ready"])
        self.assertEqual(report["ok_count"], 5)
        self.assertEqual(report["total_count"], 5)
        self.assertIn("SRTP/DAVE", report["note"])

    def test_probe_stun_ecmp_stability_detects_multi_pool(self):
        from flowguard.voice_probe import probe_stun_ecmp_stability

        class _FakeRouter:
            def resolve(self, _host):
                return ["198.51.100.10"]

            def close(self):
                pass

        ports = iter([5381, 8712, 5383, 8714])

        class _FakeSock:
            def settimeout(self, _t):
                pass

            def sendto(self, data, _addr):
                self._tx_id = data[8:20]

            def recvfrom(self, _n):
                return _encode_stun_xor_response(self._tx_id, ip="198.51.100.7", port=next(ports)), ("198.51.100.10", 19302)

            def close(self):
                pass

        with patch("flowguard.voice_probe.socket.socket", side_effect=lambda *a, **kw: _FakeSock()):
            res = probe_stun_ecmp_stability(servers=(("stun.example", 19302),), samples=4, dns_router=_FakeRouter())
        self.assertTrue(res.ok)
        self.assertIn("5xxx/8xxx", res.detail)
        self.assertIn("CGNAT/ECMP", res.detail)


if __name__ == "__main__":
    unittest.main()
