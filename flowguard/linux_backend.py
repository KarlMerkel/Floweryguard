"""Системный бэкенд Flowery для Linux (nfqws2 + nftables/iptables + sysctl + desktop proxy).

Чистая стандартная библиотека Python 3.8+ (без pip-зависимостей).
Применяется автоматически на sys.platform.startswith('linux'); на Windows не активен.

Особенности безопасности:
- Все правила nftables размещаются в изолированных таблицах `inet flowery_quic`
  и `inet flowery_nfq`, чтобы никогда не сбрасывать пользовательский фаервол.
- Исходящие пакеты, сгенерированные самим `nfqws2`, помечаются `--fwmark=0x40000000`
  и исключаются из повторной постановки в NFQUEUE во избежание петель.
- При откате (`stop` / `cleanup`) удаляются только созданные Flowery таблицы/цепочки
  и восстанавливается исходный `net.ipv4.ip_default_ttl` из локального снапшота.
"""

import json
import os
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

try:
    from flowguard.logger import get_logger
except ImportError:
    from Floweryguard.logger import get_logger

logger = get_logger("LinuxBackend")

DEFAULT_NFQ_NUM = 200
DEFAULT_DESYNC_MARK = 0x40000000
NFT_QUIC_TABLE = "flowery_quic"
NFT_NFQ_TABLE = "flowery_nfq"
IPT_QUIC_CHAIN = "FLOWERY_QUIC"
IPT_NFQ_CHAIN = "FLOWERY_NFQ"
TCP_DESYNC_PORTS = "80,443,2053,2083,2087,2096,8443"
UDP_DESYNC_RANGES = "443,19294-19344,50000-65535"


def is_linux() -> bool:
    return os.name != "nt" and shutil.which is not None and os.uname().sysname.lower() == "linux" if hasattr(os, "uname") else False


def is_linux_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def _ttl_backup_path() -> str:
    base = os.environ.get("FLOWERY_HOME") or tempfile.gettempdir()
    return os.path.join(base, "flowery_linux_ttl_backup.json")


def _run_cmd(args: List[str], input_text: Optional[str] = None, timeout: float = 10.0) -> Tuple[int, str, str]:
    try:
        res = subprocess.run(
            args,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.returncode, (res.stdout or "").strip(), (res.stderr or "").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("[Linux] cmd failed %s: %s", args, exc)
        return -1, "", str(exc)


def detect_firewall_tool() -> Optional[str]:
    """Возвращает 'nft' (приоритетно), 'iptables' или None."""
    if shutil.which("nft"):
        return "nft"
    if shutil.which("iptables"):
        return "iptables"
    return None


def find_nfqws2_binary(bin_dir: Optional[str] = None) -> Optional[str]:
    """Ищет исполняемый файл nfqws2 в zapret_bin/ и системных путях."""
    candidates: List[str] = []
    if bin_dir:
        candidates.append(os.path.join(bin_dir, "nfqws2"))
    candidates.extend([
        "/opt/zapret2/nfqws2",
        "/usr/local/bin/nfqws2",
        "/usr/bin/nfqws2",
    ])
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return shutil.which("nfqws2")


# ---------------- TTL (sysctl) ----------------

def get_linux_ttl() -> Tuple[Optional[int], Optional[int]]:
    """Читает текущий TTL (IPv4) и hop_limit по умолчанию (IPv6) через sysctl."""
    v4 = None
    v6 = None
    rc, out, _ = _run_cmd(["sysctl", "-n", "net.ipv4.ip_default_ttl"])
    if rc == 0 and out.isdigit():
        v4 = int(out)
    rc6, out6, _ = _run_cmd(["sysctl", "-n", "net.ipv6.conf.default.hop_limit"])
    if rc6 == 0 and out6.isdigit():
        v6 = int(out6)
    return v4, v6


def apply_linux_ttl(target_ttl: int = 65, backup_path: Optional[str] = None) -> bool:
    """Устанавливает net.ipv4.ip_default_ttl с сохранением исходного значения."""
    if not is_linux_root():
        return False
    bpath = backup_path or _ttl_backup_path()
    orig_v4, orig_v6 = get_linux_ttl()
    if orig_v4 is not None and not os.path.exists(bpath):
        try:
            os.makedirs(os.path.dirname(bpath), exist_ok=True)
            with open(bpath, "w", encoding="utf-8") as f:
                json.dump({"ipv4": orig_v4, "ipv6": orig_v6}, f)
        except OSError as exc:
            logger.debug("[Linux] Failed to save TTL backup: %s", exc)
    rc, _, err = _run_cmd(["sysctl", "-w", f"net.ipv4.ip_default_ttl={int(target_ttl)}"])
    if rc != 0:
        logger.warning("[Linux] sysctl TTL failed: %s", err)
        return False
    _run_cmd(["sysctl", "-w", f"net.ipv6.conf.default.hop_limit={int(target_ttl)}"])
    return True


def restore_linux_ttl(backup_path: Optional[str] = None) -> bool:
    """Восстанавливает исходный TTL из сохранённого снапшота."""
    bpath = backup_path or _ttl_backup_path()
    if not os.path.exists(bpath):
        return True
    if not is_linux_root():
        return False
    try:
        with open(bpath, "r", encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        return False
    ok = True
    if isinstance(saved.get("ipv4"), int):
        rc, _, _ = _run_cmd(["sysctl", "-w", f"net.ipv4.ip_default_ttl={saved['ipv4']}"])
        ok = ok and (rc == 0)
    if isinstance(saved.get("ipv6"), int):
        _run_cmd(["sysctl", "-w", f"net.ipv6.conf.default.hop_limit={saved['ipv6']}"])
    if ok:
        try:
            os.remove(bpath)
        except OSError:
            pass
    return ok


# ---------------- QUIC block (UDP 443) ----------------

def build_nft_quic_ruleset() -> str:
    return (
        f"table inet {NFT_QUIC_TABLE} {{\n"
        f"  chain output {{\n"
        f"    type filter hook output priority 0; policy accept;\n"
        f"    udp dport 443 reject with icmp type port-unreachable\n"
        f"  }}\n"
        f"}}\n"
    )


def install_linux_quic_block(tool: Optional[str] = None) -> bool:
    if not is_linux_root():
        return False
    fw = tool or detect_firewall_tool()
    if fw == "nft":
        _run_cmd(["nft", "delete", "table", "inet", NFT_QUIC_TABLE])
        rc, _, err = _run_cmd(["nft", "-f", "-"], input_text=build_nft_quic_ruleset())
        if rc != 0:
            logger.warning("[Linux] nft QUIC block failed: %s", err)
            return False
        return True
    if fw == "iptables":
        _run_cmd(["iptables", "-N", IPT_QUIC_CHAIN])
        _run_cmd(["iptables", "-F", IPT_QUIC_CHAIN])
        _run_cmd(["iptables", "-A", IPT_QUIC_CHAIN, "-p", "udp", "--dport", "443", "-j", "REJECT"])
        rc_chk, _, _ = _run_cmd(["iptables", "-C", "OUTPUT", "-j", IPT_QUIC_CHAIN])
        if rc_chk != 0:
            rc, _, err = _run_cmd(["iptables", "-I", "OUTPUT", "1", "-j", IPT_QUIC_CHAIN])
            if rc != 0:
                logger.warning("[Linux] iptables QUIC block failed: %s", err)
                return False
        return True
    return False


def remove_linux_quic_block(tool: Optional[str] = None) -> bool:
    if not is_linux_root():
        return False
    fw = tool or detect_firewall_tool()
    if fw == "nft":
        _run_cmd(["nft", "delete", "table", "inet", NFT_QUIC_TABLE])
        return True
    if fw == "iptables":
        while _run_cmd(["iptables", "-D", "OUTPUT", "-j", IPT_QUIC_CHAIN])[0] == 0:
            pass
        _run_cmd(["iptables", "-F", IPT_QUIC_CHAIN])
        _run_cmd(["iptables", "-X", IPT_QUIC_CHAIN])
        return True
    return False


def is_linux_quic_blocked(tool: Optional[str] = None) -> bool:
    fw = tool or detect_firewall_tool()
    if fw == "nft":
        rc, _, _ = _run_cmd(["nft", "list", "table", "inet", NFT_QUIC_TABLE])
        return rc == 0
    if fw == "iptables":
        rc, _, _ = _run_cmd(["iptables", "-C", "OUTPUT", "-j", IPT_QUIC_CHAIN])
        return rc == 0
    return False


# ---------------- nfqws2 queue rules ----------------

def build_nft_nfqws2_ruleset(
    qnum: int = DEFAULT_NFQ_NUM,
    fwmark: int = DEFAULT_DESYNC_MARK,
    enable_tcp: bool = True,
) -> str:
    mark_hex = f"0x{fwmark:x}"
    tcp_out = ""
    tcp_in = ""
    if enable_tcp:
        tcp_out = (
            f"    tcp dport {{ {TCP_DESYNC_PORTS} }} ct original packets 1-12 "
            f"queue num {qnum} bypass\n"
        )
        tcp_in = (
            f"    tcp sport {{ {TCP_DESYNC_PORTS} }} ct reply packets 1-8 "
            f"queue num {qnum} bypass\n"
        )
    return (
        f"table inet {NFT_NFQ_TABLE} {{\n"
        f"  chain postrouting {{\n"
        f"    type filter hook output priority mangle; policy accept;\n"
        f"    meta mark and {mark_hex} != 0 return\n"
        f"{tcp_out}"
        f"    udp dport {{ 443, 19294-19344, 50000-65535 }} ct original packets 1-6 "
        f"queue num {qnum} bypass\n"
        f"  }}\n"
        f"  chain input {{\n"
        f"    type filter hook input priority mangle; policy accept;\n"
        f"{tcp_in}"
        f"  }}\n"
        f"}}\n"
    )


def install_nfqws2_rules(
    qnum: int = DEFAULT_NFQ_NUM,
    fwmark: int = DEFAULT_DESYNC_MARK,
    enable_tcp: bool = True,
    tool: Optional[str] = None,
) -> Optional[str]:
    """Ставит правила перехвата для nfqws2. Возвращает использованный инструмент ('nft'/'iptables') или None."""
    if not is_linux_root():
        return None
    fw = tool or detect_firewall_tool()
    mark_hex = f"0x{fwmark:x}"
    if fw == "nft":
        _run_cmd(["nft", "delete", "table", "inet", NFT_NFQ_TABLE])
        rc, _, err = _run_cmd(["nft", "-f", "-"], input_text=build_nft_nfqws2_ruleset(qnum, fwmark, enable_tcp))
        if rc != 0:
            logger.warning("[Linux] nft nfqws2 rules failed: %s", err)
            return None
        return "nft"
    if fw == "iptables":
        _run_cmd(["iptables", "-t", "mangle", "-N", IPT_NFQ_CHAIN])
        _run_cmd(["iptables", "-t", "mangle", "-F", IPT_NFQ_CHAIN])
        _run_cmd(["iptables", "-t", "mangle", "-A", IPT_NFQ_CHAIN, "-m", "mark", "--mark", f"{mark_hex}/{mark_hex}", "-j", "RETURN"])
        if enable_tcp:
            _run_cmd([
                "iptables", "-t", "mangle", "-A", IPT_NFQ_CHAIN,
                "-p", "tcp", "-m", "multiport", "--dports", TCP_DESYNC_PORTS,
                "-m", "connbytes", "--connbytes", "1:12", "--connbytes-mode", "packets", "--connbytes-dir", "original",
                "-j", "NFQUEUE", "--queue-num", str(qnum), "--queue-bypass",
            ])
        for port_range in ("443", "19294:19344", "50000:65535"):
            _run_cmd([
                "iptables", "-t", "mangle", "-A", IPT_NFQ_CHAIN,
                "-p", "udp", "--dport", port_range,
                "-m", "connbytes", "--connbytes", "1:6", "--connbytes-mode", "packets", "--connbytes-dir", "original",
                "-j", "NFQUEUE", "--queue-num", str(qnum), "--queue-bypass",
            ])
        rc_chk, _, _ = _run_cmd(["iptables", "-t", "mangle", "-C", "OUTPUT", "-j", IPT_NFQ_CHAIN])
        if rc_chk != 0:
            rc, _, err = _run_cmd(["iptables", "-t", "mangle", "-I", "OUTPUT", "1", "-j", IPT_NFQ_CHAIN])
            if rc != 0:
                logger.warning("[Linux] iptables nfqws2 rules failed: %s", err)
                return None
        return "iptables"
    return None


def remove_nfqws2_rules(tool: Optional[str] = None) -> bool:
    if not is_linux_root():
        return False
    fw = tool or detect_firewall_tool()
    if fw == "nft":
        _run_cmd(["nft", "delete", "table", "inet", NFT_NFQ_TABLE])
        return True
    if fw == "iptables":
        while _run_cmd(["iptables", "-t", "mangle", "-D", "OUTPUT", "-j", IPT_NFQ_CHAIN])[0] == 0:
            pass
        _run_cmd(["iptables", "-t", "mangle", "-F", IPT_NFQ_CHAIN])
        _run_cmd(["iptables", "-t", "mangle", "-X", IPT_NFQ_CHAIN])
        return True
    return False


# ---------------- nfqws2 command builder ----------------

def build_nfqws2_args(
    nfqws2_path: str,
    bin_dir: str,
    lua_dir: str,
    qnum: int = DEFAULT_NFQ_NUM,
    fwmark: int = DEFAULT_DESYNC_MARK,
    enable_tcp: bool = True,
    tcp_fooling: str = "md5sig",
    tcp_autottl: bool = True,
    autottl_delta: int = 2,
    split_seqovl: int = 16,
    repeats: int = 6,
    seeds_lua_path: Optional[str] = None,
    hostlist_file: Optional[str] = None,
    auto_hostlist_file: Optional[str] = None,
    hostlist_exclude_file: Optional[str] = None,
) -> List[str]:
    """Формирует аргументы запуска nfqws2 (Zapret 2 для Linux)."""
    args: List[str] = [
        nfqws2_path,
        f"--qnum={int(qnum)}",
        f"--fwmark=0x{int(fwmark):x}",
        f"--lua-init=@{os.path.join(lua_dir, 'zapret-lib.lua')}",
        f"--lua-init=@{os.path.join(lua_dir, 'zapret-antidpi.lua')}",
        f"--lua-init=@{os.path.join(lua_dir, 'zapret-auto.lua')}",
    ]
    memory_lua = os.path.join(lua_dir, "flowery-memory.lua")
    use_mem = os.path.exists(memory_lua)
    if use_mem:
        args.append(f"--lua-init=@{memory_lua}")
        if seeds_lua_path and os.path.exists(seeds_lua_path):
            args.append(f"--lua-init=@{seeds_lua_path}")

    discord_blob = os.path.join(bin_dir, "ACTIVE_DISCORD_UDP.bin")
    stun_blob = os.path.join(bin_dir, "stun.bin")
    quic_blob = os.path.join(bin_dir, "quic_initial_www_google_com.bin")
    tls_blob = os.path.join(bin_dir, "tls_clienthello_www_google_com.bin")
    if os.path.exists(discord_blob):
        args.append(f"--blob=flowery_discord_udp:@{discord_blob}")
    if os.path.exists(stun_blob):
        args.append(f"--blob=flowery_stun_udp:@{stun_blob}")
    if os.path.exists(quic_blob):
        args.append(f"--blob=flowery_quic_udp:@{quic_blob}")
    if enable_tcp and os.path.exists(tls_blob):
        args.append(f"--blob=flowery_tls:@{tls_blob}")

    udp_repeats = min(6, max(2, int(repeats)))
    discord_blob_name = "flowery_quic_udp" if os.path.exists(quic_blob) else "flowery_discord_udp"
    stun_blob_name = "flowery_stun_udp" if os.path.exists(stun_blob) else "flowery_discord_udp"
    args.extend([
        "--filter-l7=discord,stun",
        "--out-range=-n4",
        "--payload=discord_ip_discovery",
        f"--lua-desync=fake:blob={discord_blob_name}:repeats={udp_repeats}",
        "--payload=stun",
        f"--lua-desync=fake:blob={stun_blob_name}:repeats={udp_repeats}",
    ])

    if enable_tcp and os.path.exists(tls_blob):
        fool: List[str] = []
        raw_fool = (tcp_fooling or "").lower()
        if "md5sig" in raw_fool:
            fool.append("tcp_md5")
        elif "badseq" in raw_fool:
            fool.append("tcp_seq=-10000")
        elif "ts" in raw_fool:
            fool.append("tcp_ts=-1000")
        if tcp_autottl:
            fool.append(f"ip_autottl={max(1, int(autottl_delta))},2-12")
        fake_rep = min(6, max(1, int(repeats)))
        host_rep = min(4, fake_rep)
        orch = "flowery_circular" if use_mem else "circular"
        fake_opts = ["blob=flowery_tls", "tls_mod=rnd,dupsid", f"repeats={fake_rep}"] + fool + ["strategy=1"]
        split_opts = ["pos=1,sniext+1,midsld"]
        if split_seqovl and int(split_seqovl) > 0:
            split_opts.extend([f"seqovl={int(split_seqovl)}", "seqovl_pattern=flowery_tls"])
        split_opts.append("strategy=4")
        host_opts = ["midhost=midsld", f"repeats={host_rep}"] + fool + ["strategy=5"]
        http_host_opts = ["midhost=midsld", f"repeats={host_rep}"] + fool + ["strategy=1"]
        tcp_profile_args: List[str] = [
            "--new",
            f"--filter-tcp={TCP_DESYNC_PORTS}",
        ]
        # Ограничение области действия TCP-профиля (в zapret2 --hostlist и --hostlist-auto объединяются по OR).
        if hostlist_file and os.path.isfile(hostlist_file) and os.path.getsize(hostlist_file) > 0:
            tcp_profile_args.append(f"--hostlist={hostlist_file}")
        if auto_hostlist_file:
            tcp_profile_args.extend([
                f"--hostlist-auto={auto_hostlist_file}",
                "--hostlist-auto-fail-threshold=2",
                "--hostlist-auto-fail-time=60",
                "--hostlist-auto-retrans-threshold=2",
            ])
        if hostlist_exclude_file and os.path.isfile(hostlist_exclude_file):
            tcp_profile_args.append(f"--hostlist-exclude={hostlist_exclude_file}")
        tcp_profile_args.extend([
            "--out-range=-s34228",
            "--in-range=-s16384",
            f"--lua-desync={orch}:fails=2:retrans=2:inseq=16384",
            "--payload=tls_client_hello",
            f"--lua-desync=fake:{':'.join(fake_opts)}",
            "--lua-desync=multidisorder:pos=1,midsld:strategy=1",
            "--lua-desync=multidisorder:pos=1,midsld:strategy=2",
            "--lua-desync=multisplit:pos=1,sniext+1,midsld:seqovl=2:seqovl_pattern=0x0000:strategy=3",
            f"--lua-desync=multisplit:{':'.join(split_opts)}",
            f"--lua-desync=hostfakesplit:{':'.join(host_opts)}",
            "--lua-desync=multisplit:pos=1,midsld:seqovl=681:seqovl_pattern=flowery_tls:strategy=6",
            f"--lua-desync=hostfakesplit:midhost=midsld:repeats={host_rep}:tcp_ts:strategy=7",
            f"--lua-desync=fakedsplit:pos=midsld:{':'.join(fool) if fool else 'tcp_md5'}:strategy=8",
            "--payload=http_req",
            f"--lua-desync=hostfakesplit:{':'.join(http_host_opts)}",
            "--lua-desync=multisplit:pos=host+1:strategy=2",
            "--lua-desync=multidisorder:pos=host+1:strategy=3",
        ])
        args.extend(tcp_profile_args)
    return args


# ---------------- Desktop proxy (GNOME gsettings) ----------------

def set_linux_desktop_proxy(host: str, port: int) -> bool:
    """Настраивает системный прокси в GNOME (gsettings), если доступно."""
    if not shutil.which("gsettings"):
        return False
    checks = [
        ["gsettings", "set", "org.gnome.system.proxy.http", "host", host],
        ["gsettings", "set", "org.gnome.system.proxy.http", "port", str(int(port))],
        ["gsettings", "set", "org.gnome.system.proxy.https", "host", host],
        ["gsettings", "set", "org.gnome.system.proxy.https", "port", str(int(port))],
        ["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"],
    ]
    return all(_run_cmd(cmd)[0] == 0 for cmd in checks)


def clear_linux_desktop_proxy() -> bool:
    if not shutil.which("gsettings"):
        return False
    return _run_cmd(["gsettings", "set", "org.gnome.system.proxy", "mode", "none"])[0] == 0


def get_linux_desktop_proxy() -> Tuple[bool, str, str]:
    if not shutil.which("gsettings"):
        return False, "", ""
    rc, mode, _ = _run_cmd(["gsettings", "get", "org.gnome.system.proxy", "mode"])
    if rc != 0 or "manual" not in mode:
        return False, "", ""
    _, host, _ = _run_cmd(["gsettings", "get", "org.gnome.system.proxy.http", "host"])
    _, port, _ = _run_cmd(["gsettings", "get", "org.gnome.system.proxy.http", "port"])
    return True, f"{host.strip(chr(39))}:{port.strip()}", ""


__all__ = [
    "DEFAULT_DESYNC_MARK",
    "DEFAULT_NFQ_NUM",
    "TCP_DESYNC_PORTS",
    "UDP_DESYNC_RANGES",
    "apply_linux_ttl",
    "build_nfqws2_args",
    "build_nft_nfqws2_ruleset",
    "build_nft_quic_ruleset",
    "clear_linux_desktop_proxy",
    "detect_firewall_tool",
    "find_nfqws2_binary",
    "get_linux_desktop_proxy",
    "get_linux_ttl",
    "install_linux_quic_block",
    "install_nfqws2_rules",
    "is_linux",
    "is_linux_quic_blocked",
    "is_linux_root",
    "remove_linux_quic_block",
    "remove_nfqws2_rules",
    "restore_linux_ttl",
    "set_linux_desktop_proxy",
]
