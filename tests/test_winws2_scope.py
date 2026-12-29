"""Тесты ограничения области действия TCP-профиля winws2/nfqws2 через hostlist."""
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from flowguard.linux_backend import build_nfqws2_args
from flowguard.packet_engine import PacketEngine, build_winws2_hostlist


def _create_fake_zapret_bin(root: str):
    """Создаёт минимальный набор файлов lua/ и blob-файлов во временной директории."""
    lua_dir = os.path.join(root, "lua")
    os.makedirs(lua_dir, exist_ok=True)
    for name in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "flowery-memory.lua"):
        with open(os.path.join(lua_dir, name), "w", encoding="utf-8"):
            pass
    for name in (
        "ACTIVE_DISCORD_UDP.bin",
        "stun.bin",
        "quic_initial_www_google_com.bin",
        "tls_clienthello_www_google_com.bin",
    ):
        with open(os.path.join(root, name), "wb") as f:
            f.write(b"\x00" * 16)
    return lua_dir


class TestWinws2Scope(unittest.TestCase):
    def test_build_winws2_hostlist_normalizes_wildcards_comments_bom_and_dedups(self):
        with tempfile.TemporaryDirectory() as td:
            wl = os.path.join(td, "whitelist.txt")
            out = os.path.join(td, "nested", "winws2_hostlist.txt")
            raw_content = (
                "\ufeff# Комментарий\n"
                "\n"
                "   \n"
                "Example.COM\n"
                "*.example.com\n"
                "*.sub.example.org.\n"
                "rotterdam*.discord.media\n"
                "bad?host.test\n"
                "alpha.example.net\n"
                "ALPHA.EXAMPLE.NET\n"
                "*.\n"
            )
            with open(wl, "w", encoding="utf-8", newline="\n") as f:
                f.write(raw_content)

            result = build_winws2_hostlist(wl, out)
            self.assertEqual(result, out)
            raw_bytes = open(out, "rb").read()
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"))
            self.assertEqual(
                raw_bytes.decode("utf-8").splitlines(),
                ["example.com", "sub.example.org", "alpha.example.net"],
            )

    def test_build_winws2_hostlist_returns_none_when_empty_or_missing(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out.txt")
            self.assertIsNone(build_winws2_hostlist(os.path.join(td, "missing.txt"), out))
            self.assertFalse(os.path.exists(out))

            only_comments = os.path.join(td, "comments.txt")
            with open(only_comments, "w", encoding="utf-8") as f:
                f.write("# только комментарии\n\nrotterdam*.discord.media\n")
            self.assertIsNone(build_winws2_hostlist(only_comments, out))
            self.assertFalse(os.path.exists(out))

    def test_default_packet_engine_has_no_hostlist_flags(self):
        with tempfile.TemporaryDirectory() as td:
            lua_dir = _create_fake_zapret_bin(td)
            pe = PacketEngine(bin_dir=td, mode="hybrid", tcp_desync=True, tcp_fooling="md5sig")
            win_args = pe.build_winws2_args()
            self.assertFalse(any(a.startswith("--hostlist") for a in win_args))

            lin_args = build_nfqws2_args(
                nfqws2_path="/opt/zapret2/nfqws2",
                bin_dir=td,
                lua_dir=lua_dir,
                enable_tcp=True,
            )
            self.assertFalse(any(a.startswith("--hostlist") for a in lin_args))

    def test_winws2_and_nfqws2_emit_hostlist_flags_inside_tcp_profile(self):
        with tempfile.TemporaryDirectory() as td:
            lua_dir = _create_fake_zapret_bin(td)
            hl = os.path.join(td, "winws2_hostlist.txt")
            ahl = os.path.join(td, "winws2_auto_hostlist.txt")
            ex = os.path.join(td, "exclude.txt")
            with open(hl, "w", encoding="utf-8") as f:
                f.write("example.com\n")
            with open(ex, "w", encoding="utf-8") as f:
                f.write("local.example\n")

            pe = PacketEngine(
                bin_dir=td,
                mode="hybrid",
                tcp_desync=True,
                tcp_fooling="md5sig",
                hostlist_file=hl,
                auto_hostlist_file=ahl,
                hostlist_exclude_file=ex,
            )
            win_args = pe.build_winws2_args()
            new_idx = win_args.index("--new")
            self.assertFalse(any(a.startswith("--hostlist") for a in win_args[:new_idx]))
            tcp_part = win_args[new_idx:]
            filter_idx = next(i for i, a in enumerate(tcp_part) if a.startswith("--filter-tcp="))
            self.assertEqual(
                tcp_part[filter_idx + 1 : filter_idx + 7],
                [
                    f"--hostlist={hl}",
                    f"--hostlist-auto={ahl}",
                    "--hostlist-auto-fail-threshold=2",
                    "--hostlist-auto-fail-time=60",
                    "--hostlist-auto-retrans-threshold=2",
                    f"--hostlist-exclude={ex}",
                ],
            )

            lin_args = build_nfqws2_args(
                nfqws2_path="/opt/zapret2/nfqws2",
                bin_dir=td,
                lua_dir=lua_dir,
                enable_tcp=True,
                hostlist_file=hl,
                auto_hostlist_file=ahl,
                hostlist_exclude_file=ex,
            )
            lnew_idx = lin_args.index("--new")
            self.assertFalse(any(a.startswith("--hostlist") for a in lin_args[:lnew_idx]))
            ltcp = lin_args[lnew_idx:]
            lfilter_idx = next(i for i, a in enumerate(ltcp) if a.startswith("--filter-tcp="))
            self.assertEqual(
                ltcp[lfilter_idx + 1 : lfilter_idx + 7],
                [
                    f"--hostlist={hl}",
                    f"--hostlist-auto={ahl}",
                    "--hostlist-auto-fail-threshold=2",
                    "--hostlist-auto-fail-time=60",
                    "--hostlist-auto-retrans-threshold=2",
                    f"--hostlist-exclude={ex}",
                ],
            )

    def test_empty_hostlist_and_missing_exclude_are_omitted(self):
        with tempfile.TemporaryDirectory() as td:
            lua_dir = _create_fake_zapret_bin(td)
            empty_hl = os.path.join(td, "empty.txt")
            with open(empty_hl, "w", encoding="utf-8"):
                pass
            missing_ex = os.path.join(td, "no_exclude.txt")
            ahl = os.path.join(td, "auto.txt")

            pe = PacketEngine(
                bin_dir=td,
                mode="hybrid",
                tcp_desync=True,
                hostlist_file=empty_hl,
                auto_hostlist_file=ahl,
                hostlist_exclude_file=missing_ex,
            )
            win_args = pe.build_winws2_args()
            self.assertFalse(any(a.startswith("--hostlist=") for a in win_args))
            self.assertFalse(any(a.startswith("--hostlist-exclude=") for a in win_args))
            self.assertIn(f"--hostlist-auto={ahl}", win_args)

            lin_args = build_nfqws2_args(
                nfqws2_path="/opt/zapret2/nfqws2",
                bin_dir=td,
                lua_dir=lua_dir,
                enable_tcp=True,
                hostlist_file=empty_hl,
                auto_hostlist_file=ahl,
                hostlist_exclude_file=missing_ex,
            )
            self.assertFalse(any(a.startswith("--hostlist=") for a in lin_args))
            self.assertFalse(any(a.startswith("--hostlist-exclude=") for a in lin_args))
            self.assertIn(f"--hostlist-auto={ahl}", lin_args)

    def test_main_wires_hostlist_and_respects_only_target_domains(self):
        from flowguard.main import FloweryApp

        with tempfile.TemporaryDirectory() as td:
            wl = os.path.join(td, "whitelist.txt")
            with open(wl, "w", encoding="utf-8") as f:
                f.write("*.example.com\nexample.org\n")
            ex = os.path.join(td, "exclude.txt")
            with open(ex, "w", encoding="utf-8") as f:
                f.write("intranet.local\n")

            def make_app(only_targets: bool):
                cfg = MagicMock()
                cfg.proxy_host = "127.0.0.1"
                cfg.proxy_port = 8080
                cfg.proxy_discord = True
                cfg.proxy_youtube = True
                cfg.default_ttl = 65
                cfg.enable_timestamps = True
                cfg.target_mtu = 1420
                cfg.dns_primary = "1.1.1.1"
                cfg.dns_secondary = "8.8.8.8"
                cfg.whitelist_file = wl
                cfg.only_target_domains = only_targets
                cfg.mode_kind = "hybrid"
                cfg.packet_desync_autottl_delta = 2
                cfg.packet_desync_ttl = 8
                cfg.packet_desync_autottl = True
                cfg.packet_desync_repeats = 6
                cfg.packet_desync_tcp = True
                cfg.packet_desync_fake_tls = "tls_clienthello_www_google_com.bin"
                cfg.packet_desync_split_seqovl = 0
                cfg.packet_desync_fooling = "md5sig"
                cfg.tg_ws_host = "127.0.0.1"
                cfg.tg_ws_port = 1080
                cfg.tg_ws_dc_ip = ""
                cfg.tg_ws_fallback_tcp = True
                cfg.tg_ws_connect_timeout = 4.0

                with patch("flowguard.main.get_app_base_dir", return_value=td), \
                     patch("flowguard.main.load_whitelist_domains", return_value=({"*.example.com", "example.org"}, wl)), \
                     patch("flowguard.main.Config", return_value=cfg), \
                     patch("flowguard.main.DPIBypassProxy"), \
                     patch("flowguard.main.PowerWatchdog"), \
                     patch("flowguard.main.FloweryTrayIcon"), \
                     patch("flowguard.tg_ws_proxy.TGWSProxyServer"):
                    return FloweryApp()

            expected_hl = os.path.join(td, "winws2_hostlist.txt")
            expected_ahl = os.path.join(td, "winws2_auto_hostlist.txt")

            app_auto = make_app(only_targets=False)
            self.assertEqual(app_auto.packet_engine.hostlist_file, expected_hl)
            self.assertEqual(app_auto.packet_engine.auto_hostlist_file, expected_ahl)
            self.assertEqual(app_auto.packet_engine.hostlist_exclude_file, ex)
            # Ленивая генерация: FloweryApp() не должен создавать winws2_hostlist.txt до запуска движка.
            self.assertFalse(os.path.exists(expected_hl))
            built_hl = app_auto._ensure_winws2_hostlist()
            self.assertEqual(built_hl, expected_hl)
            self.assertEqual(
                open(expected_hl, "r", encoding="utf-8").read().splitlines(),
                ["example.com", "example.org"],
            )

            app_only = make_app(only_targets=True)
            self.assertEqual(app_only.packet_engine.hostlist_file, expected_hl)
            self.assertIsNone(app_only.packet_engine.auto_hostlist_file)
            self.assertEqual(app_only.packet_engine.hostlist_exclude_file, ex)
            app_only._ensure_winws2_hostlist()
            only_args = app_only.packet_engine.build_winws2_args()
            self.assertIn(f"--hostlist={expected_hl}", only_args)
            self.assertFalse(any(a.startswith("--hostlist-auto") for a in only_args))
            self.assertIn(f"--hostlist-exclude={ex}", only_args)


if __name__ == "__main__":
    unittest.main()
