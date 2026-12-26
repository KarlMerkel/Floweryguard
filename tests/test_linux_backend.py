"""Тесты Linux-бэкенда Flowery (nfqws2, nftables/iptables, sysctl TTL)."""
import os
import tempfile
import unittest
from unittest.mock import patch

from flowguard.linux_backend import (
    DEFAULT_DESYNC_MARK,
    DEFAULT_NFQ_NUM,
    apply_linux_ttl,
    build_nfqws2_args,
    build_nft_nfqws2_ruleset,
    build_nft_quic_ruleset,
    install_linux_quic_block,
    install_nfqws2_rules,
    remove_linux_quic_block,
    remove_nfqws2_rules,
    restore_linux_ttl,
)


class TestLinuxBackend(unittest.TestCase):
    def test_nft_rulesets_isolate_tables_and_avoid_mark_loop(self):
        quic = build_nft_quic_ruleset()
        self.assertIn("table inet flowery_quic", quic)
        self.assertIn("udp dport 443 reject", quic)

        nfq = build_nft_nfqws2_ruleset(qnum=200, fwmark=0x40000000, enable_tcp=True)
        self.assertIn("table inet flowery_nfq", nfq)
        self.assertIn("meta mark and 0x40000000 != 0 return", nfq)
        self.assertIn("queue num 200 bypass", nfq)
        self.assertIn("19294-19344", nfq)
        self.assertIn("8443", nfq)

    def test_build_nfqws2_args_includes_qnum_fwmark_lua_and_blobs(self):
        with tempfile.TemporaryDirectory() as td:
            lua_dir = os.path.join(td, "lua")
            os.makedirs(lua_dir, exist_ok=True)
            for name in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "flowery-memory.lua", "flowery-seeds.lua"):
                with open(os.path.join(lua_dir, name), "w", encoding="utf-8"):
                    pass
            for name in ("ACTIVE_DISCORD_UDP.bin", "stun.bin", "quic_initial_www_google_com.bin", "tls_clienthello_www_google_com.bin"):
                with open(os.path.join(td, name), "wb") as f:
                    f.write(b"\x00" * 16)

            args = build_nfqws2_args(
                nfqws2_path="/opt/zapret2/nfqws2",
                bin_dir=td,
                lua_dir=lua_dir,
                qnum=DEFAULT_NFQ_NUM,
                fwmark=DEFAULT_DESYNC_MARK,
                enable_tcp=True,
                seeds_lua_path=os.path.join(lua_dir, "flowery-seeds.lua"),
            )
            self.assertEqual(args[0], "/opt/zapret2/nfqws2")
            self.assertIn("--qnum=200", args)
            self.assertIn("--fwmark=0x40000000", args)
            self.assertTrue(any("flowery-memory.lua" in a for a in args))
            self.assertTrue(any("flowery-seeds.lua" in a for a in args))
            self.assertTrue(any("fake:blob=flowery_quic_udp:repeats=6" in a for a in args))
            self.assertTrue(any("fake:blob=flowery_stun_udp:repeats=6" in a for a in args))
            self.assertTrue(any("flowery_circular:fails=2:retrans=2" in a for a in args))

    def test_sysctl_ttl_apply_and_restore_with_backup(self):
        calls = []

        def fake_run(args, input_text=None, timeout=10.0):
            calls.append(args)
            if args == ["sysctl", "-n", "net.ipv4.ip_default_ttl"]:
                return 0, "64", ""
            if args == ["sysctl", "-n", "net.ipv6.conf.default.hop_limit"]:
                return 0, "64", ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as td:
            bpath = os.path.join(td, "ttl.json")
            with patch("flowguard.linux_backend.is_linux_root", return_value=True), \
                 patch("flowguard.linux_backend._run_cmd", side_effect=fake_run):
                self.assertTrue(apply_linux_ttl(65, backup_path=bpath))
                self.assertTrue(os.path.exists(bpath))
                self.assertIn(["sysctl", "-w", "net.ipv4.ip_default_ttl=65"], calls)
                self.assertTrue(restore_linux_ttl(backup_path=bpath))
                self.assertFalse(os.path.exists(bpath))
                self.assertIn(["sysctl", "-w", "net.ipv4.ip_default_ttl=64"], calls)

    def test_firewall_install_and_remove_nft_and_iptables(self):
        calls = []

        def fake_run(args, input_text=None, timeout=10.0):
            calls.append((args, input_text))
            if "-C" in args:
                return 1, "", ""
            if "-D" in args:
                return 1, "", ""
            return 0, "", ""

        with patch("flowguard.linux_backend.is_linux_root", return_value=True), \
             patch("flowguard.linux_backend._run_cmd", side_effect=fake_run):
            self.assertTrue(install_linux_quic_block(tool="nft"))
            self.assertEqual(install_nfqws2_rules(tool="nft"), "nft")
            self.assertTrue(remove_linux_quic_block(tool="nft"))
            self.assertTrue(remove_nfqws2_rules(tool="nft"))
            self.assertTrue(install_linux_quic_block(tool="iptables"))
            self.assertEqual(install_nfqws2_rules(tool="iptables"), "iptables")
            self.assertTrue(remove_linux_quic_block(tool="iptables"))
            self.assertTrue(remove_nfqws2_rules(tool="iptables"))


if __name__ == "__main__":
    unittest.main()
