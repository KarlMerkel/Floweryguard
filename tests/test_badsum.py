"""Тесты безопасного отключения прямого WinDivert-инжектора и аргументов VoiceHelper."""

import unittest
from unittest.mock import MagicMock
from Floweryguard.sni_spoofer import SNISpoofer
from Floweryguard.voice_helper import VoiceHelper
from Floweryguard.config import Config


class TestSniSpooferNoDirectWinDivert(unittest.TestCase):
    """Прямой WinDivert-инжектор badsum_injector удалён во избежание конфликтов WinDivert64.sys."""

    def test_badsum_injector_removed(self):
        with self.assertRaises(ModuleNotFoundError):
            __import__("flowguard.badsum_injector")

    def test_sni_spoofer_returns_false_without_touching_socket(self):
        spoofer = SNISpoofer(whitelisted_sni="gosuslugi.ru", delay=0)
        mock_sock = MagicMock()
        res = spoofer.send_with_fake_sni_desync(mock_sock, b"\x16\x03\x01\x00\x10REAL_CLIENT_HELLO")
        self.assertFalse(res)
        mock_sock.sendall.assert_not_called()
        """Проверка аргументов winws с fooling=badsum."""
        helper = VoiceHelper(fooling="badsum", autottl=False, ttl=0, repeats=4)
        args = helper.build_winws_args()
        self.assertIn("--dpi-desync-fooling=badsum", args)
        self.assertIn("--dpi-desync-repeats=4", args)

    def test_build_args_badsum_and_autottl(self):
        """Проверка комбинации badsum + autottl."""
        helper = VoiceHelper(fooling="badsum", autottl=True, autottl_delta=3, repeats=6)
        args = helper.build_winws_args()
        self.assertIn("--dpi-desync-fooling=badsum", args)
        self.assertIn("--dpi-desync-autottl=3", args)

    def test_build_args_hybrid_fooling_string(self):
        """Проверка гибридной строки fooling='badsum,autottl'."""
        helper = VoiceHelper(fooling="badsum,autottl", autottl_delta=2)
        args = helper.build_winws_args()
        self.assertIn("--dpi-desync-fooling=badsum", args)
        self.assertIn("--dpi-desync-autottl=2", args)

    def test_build_args_ttl(self):
        """Проверка аргументов с жестким TTL."""
        helper = VoiceHelper(fooling="badsum", autottl=False, ttl=7)
        args = helper.build_winws_args()
        self.assertIn("--dpi-desync-fooling=badsum", args)
        self.assertIn("--dpi-desync-ttl=7", args)

    def test_config_desync_properties(self):
        """Проверка чтения настроек [desync] из Config."""
        cfg = Config("config.ini")
        self.assertTrue(hasattr(cfg, "packet_desync_fooling"))
        self.assertTrue(hasattr(cfg, "packet_desync_autottl"))
        self.assertTrue(hasattr(cfg, "packet_desync_ttl"))
        self.assertEqual(cfg.packet_desync_fooling, "badsum")
        self.assertTrue(cfg.packet_desync_autottl)


if __name__ == "__main__":
    unittest.main()
