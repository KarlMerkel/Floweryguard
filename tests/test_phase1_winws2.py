"""Тесты Фазы 1: переход VoiceHelper, zapret_bin и упаковки на Zapret 2 (winws2.exe)."""
import base64
import hashlib
import os
import pathlib
import re
import unittest
from unittest.mock import patch

from flowguard.voice_helper import VoiceHelper, cleanup_orphaned_winws


ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestPhase1Winws2(unittest.TestCase):
    def test_zapret_bin_contains_winws2_lua_filters_and_real_discord_blob(self):
        zb = ROOT / "zapret_bin"
        self.assertTrue((zb / "winws2.exe").is_file())
        self.assertTrue((zb / "cygwin1.dll").is_file())
        self.assertTrue((zb / "WinDivert.dll").is_file())
        self.assertTrue((zb / "WinDivert64.sys").is_file())
        for lua_name in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua"):
            self.assertTrue((zb / "lua" / lua_name).is_file(), lua_name)
        for flt_name in ("windivert_part.discord_media.txt", "windivert_part.stun.txt"):
            self.assertTrue((zb / "windivert.filter" / flt_name).is_file(), flt_name)

        # ACTIVE_DISCORD_UDP.bin обязан быть реальным 74-байтным Discord IP Discovery, а не QUIC 1200 Б
        active_bytes = (zb / "ACTIVE_DISCORD_UDP.bin").read_bytes()
        self.assertEqual(len(active_bytes), 74)
        self.assertTrue(active_bytes.startswith(b"\x00\x01\x00\x46"))
        self.assertEqual(
            hashlib.sha256(active_bytes).hexdigest(),
            hashlib.sha256((zb / "discord-ip-discovery-with-port.bin").read_bytes()).hexdigest(),
        )
        # stun.bin — 100-байтный STUN с magic cookie 0x2112A442
        stun_bytes = (zb / "stun.bin").read_bytes()
        self.assertEqual(len(stun_bytes), 100)
        self.assertEqual(stun_bytes[4:8], b"\x21\x12\xa4\x42")

        # Динамический L7-фильтр Discord IP Discovery (без привязки к ручным портам)
        dm_filter = (zb / "windivert.filter" / "windivert_part.discord_media.txt").read_text(encoding="utf-8")
        self.assertNotIn("DstPort", dm_filter)
        self.assertIn("0x00010046", dm_filter)
        self.assertIn("0x00020046", dm_filter)
        self.assertIn("udp.PayloadLength=74", dm_filter)

    def test_voice_helper_selects_winws2_and_builds_valid_udp_args(self):
        vh = VoiceHelper(mode="proxy", fooling="badsum", autottl=True, autottl_delta=2, repeats=4, udp_voice_mode="blob")
        self.assertTrue(vh.is_v2)
        self.assertTrue(vh.is_available())
        self.assertTrue(vh.fake_stun.endswith("stun.bin"))

        args = vh.build_args()
        self.assertEqual(args[0], vh.winws2_path)
        self.assertTrue(any(a.startswith("--wf-raw-part=@") and "discord_media" in a for a in args))
        self.assertTrue(any(a.startswith("--wf-raw-part=@") and "stun" in a for a in args))
        self.assertFalse(any(a.startswith("--wf-tcp") for a in args))
        self.assertTrue(any(a.startswith("--lua-init=@") and "zapret-lib.lua" in a for a in args))
        self.assertTrue(any(a.startswith("--lua-init=@") and "zapret-antidpi.lua" in a for a in args))
        self.assertTrue(any(a.startswith("--lua-init=@") and "zapret-auto.lua" in a for a in args))
        self.assertIn("--payload=discord_ip_discovery", args)
        self.assertIn("--payload=stun", args)
        self.assertTrue(any(
            "--lua-desync=fake:blob=flowery_quic_udp:repeats=4" in a
            or "--lua-desync=fake:blob=flowery_discord_udp:repeats=4" in a
            for a in args
        ))
        self.assertTrue(any("--lua-desync=fake:blob=flowery_stun_udp:repeats=4" in a for a in args))
        # badsum НЕ должен утекать в UDP-профиль (дропается NAT мобильного тетеринга)
        self.assertFalse(any(":badsum" in a for a in args))

    def test_voice_helper_winws2_hybrid_puts_global_wf_tcp_before_new(self):
        vh = VoiceHelper(
            mode="hybrid",
            tcp_desync=True,
            fooling="none",
            tcp_fooling="badseq",
            tcp_autottl=True,
            repeats=6,
            split_seqovl=20,
        )
        args = vh.build_args()
        self.assertIn("--new", args)
        new_idx = args.index("--new")
        self.assertIn("--wf-tcp-out=80,443,2053,2083,2087,2096,8443", args[:new_idx])
        self.assertIn("--wf-tcp-in=80,443,2053,2083,2087,2096,8443", args[:new_idx])
        tcp_part = args[new_idx:]
        self.assertIn("--payload=tls_client_hello", tcp_part)
        self.assertTrue(any("circular:fails=2:retrans=2" in a for a in tcp_part))
        self.assertIn("--payload=http_req", tcp_part)
        self.assertTrue(any("tls_mod=rnd,dupsid" in a and "tcp_seq=-10000" in a and "repeats=6" in a and "strategy=1" in a for a in tcp_part))
        self.assertTrue(any("multidisorder:pos=1,midsld:strategy=1" in a for a in tcp_part))
        self.assertTrue(any("multidisorder:pos=1,midsld:strategy=2" in a for a in tcp_part))
        self.assertTrue(any("multisplit:pos=1,sniext+1,midsld:seqovl=2:seqovl_pattern=0x0000:strategy=3" in a for a in tcp_part))
        self.assertTrue(any("multisplit:pos=1,sniext+1,midsld:seqovl=20:seqovl_pattern=flowery_tls:strategy=4" in a for a in tcp_part))
        self.assertTrue(any("hostfakesplit:midhost=midsld" in a and "strategy=5" in a for a in tcp_part))
        self.assertTrue(any("hostfakesplit:midhost=midsld" in a and "strategy=1" in a for a in tcp_part))

    def test_cleanup_orphaned_winws_includes_winws2_and_flowery_blob_marker(self):
        with patch("subprocess.run") as mock_run:
            cleanup_orphaned_winws()
        ps_script = mock_run.call_args[0][0][-1]
        self.assertIn("winws2.exe", ps_script)
        self.assertIn("flowery_discord_udp", ps_script)

    def test_stop_bat_handles_winws2_without_generic_filters(self):
        for bat in (ROOT / "stop.bat", ROOT / "Flowery_Release" / "stop.bat"):
            content = bat.read_text(encoding="utf-8")
            b64 = re.findall(r"-EncodedCommand\s+([A-Za-z0-9+/=]+)", content)
            stop_ps = next(
                base64.b64decode(t).decode("utf-16le")
                for t in b64
                if "Stop-Process" in base64.b64decode(t).decode("utf-16le")
            )
            self.assertIn("winws2.exe", stop_ps)
            self.assertIn("flowery_discord_udp", stop_ps)
            self.assertIn("ACTIVE_DISCORD_UDP.bin", stop_ps)
            self.assertNotIn("50000-65535", stop_ps)
            self.assertNotIn("fake-discord", stop_ps)

    def test_build_and_spec_include_lua_and_filter_subdirectories(self):
        checked = 0
        for name in ("Flowery.spec", "build_local.py", "prepare_release.py"):
            path = ROOT / name
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIn(".lua", text, name)
            self.assertIn(".txt", text, name)
            self.assertIn("rglob", text, name)
            checked += 1
        if checked == 0:
            self.skipTest("Изолированный каталог tests/run.py не включает сборочные скрипты")


if __name__ == "__main__":
    unittest.main()
