"""Пакетный движок Flowery v2.0 (Packet-first: Zapret 2 winws2.exe + Lua).

Управляет жизненным циклом winws2.exe (или резервного winws.exe v72.13):
- TCP 80/443 (режимы hybrid/packet): оркестратор Lua `circular`
  1) TLS: fake(tls_mod=rnd,dupsid,repeats<=6,<fooling>) + multidisorder:pos=1,midsld
  2) TLS: multisplit:pos=1,sniext+1,midsld (с pattern-seqovl при наличии)
  3) TLS: hostfakesplit:midhost=midsld
  4) HTTP 80: hostfakesplit:midhost=midsld -> multisplit:pos=host+1 -> multidisorder:pos=host+1
- UDP Discord Voice & STUN: точечные WinDivert-фильтры discord_media и stun
  с поддержкой режимов `blob` (ACTIVE_DISCORD_UDP.bin) и `zero_blob` (официальный
  формат zapret2: fake:blob=0x0000...0000:repeats=2).
- Мгновенный сброс кэша детекции TCP-фильтрации при start/stop/restart/crash.
"""

from dataclasses import dataclass
import os
import subprocess
import sys
import tempfile
import threading
import time
from typing import Dict, List, Optional, Tuple

try:
    from Floweryguard.ttl_fix import is_admin
    from Floweryguard.config import get_app_base_dir
    from Floweryguard.logger import get_logger
except ImportError:
    from flowguard.ttl_fix import is_admin
    from flowguard.config import get_app_base_dir
    from flowguard.logger import get_logger

logger = get_logger("PacketEngine")

_DEFAULT_PID_FILE = os.path.join(tempfile.gettempdir(), "flowery_winws.pid")
_DEFAULT_STDERR_LOG_FILE = os.path.join(tempfile.gettempdir(), "flowery_winws_stderr.log")
PID_FILE = _DEFAULT_PID_FILE
STDERR_LOG_FILE = _DEFAULT_STDERR_LOG_FILE


def get_pid_file() -> str:
    """Возвращает путь к PID-файлу winws/winws2 с учётом изоляции FLOWERY_HOME."""
    base = os.environ.get("FLOWERY_HOME") or tempfile.gettempdir()
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, "flowery_winws.pid")


def get_stderr_log_file() -> str:
    """Возвращает путь к stderr-логу winws/winws2 с учётом изоляции FLOWERY_HOME."""
    base = os.environ.get("FLOWERY_HOME") or tempfile.gettempdir()
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, "flowery_winws_stderr.log")


def _resolve_pid_file() -> str:
    if PID_FILE != _DEFAULT_PID_FILE:
        return PID_FILE
    return get_pid_file()


def _resolve_stderr_log_file() -> str:
    if STDERR_LOG_FILE != _DEFAULT_STDERR_LOG_FILE:
        return STDERR_LOG_FILE
    return get_stderr_log_file()
ZERO_UDP_BLOB = "0x00000000000000000000000000000000"
ZERO_256_BLOB = "0x" + ("00" * 256)

_ACTIVE_PACKET_ENGINE: Optional["PacketEngine"] = None
_WINWS_TCP_STATUS_CACHE: Dict[bool, Tuple[float, bool]] = {}
_WINWS_TCP_STATUS_LOCK = threading.Lock()


def build_winws2_hostlist(whitelist_path: str, output_path: str) -> Optional[str]:
    """Строит нормализованный hostlist для winws2/nfqws2 из whitelist.txt (UTF-8 без BOM).

    Отбрасывает пустые строки, #-комментарии и не-префиксные glob-маски,
    нормализует ``*.example.com`` -> ``example.com`` (поддомены включаются автоматически)
    и удаляет дубликаты с сохранением порядка. Возвращает ``output_path`` при >=1 домене, иначе ``None``.
    """
    if not whitelist_path or not os.path.isfile(whitelist_path) or not output_path:
        return None

    domains: List[str] = []
    seen = set()
    try:
        with open(whitelist_path, "r", encoding="utf-8-sig", errors="ignore") as f:
            for raw_line in f:
                entry = raw_line.strip().lower()
                if not entry or entry.startswith("#"):
                    continue
                while entry.startswith("*."):
                    entry = entry[2:]
                entry = entry.strip(".")
                # winws2/nfqws2 --hostlist не поддерживает glob-символы '*' и '?'
                if not entry or "*" in entry or "?" in entry:
                    continue
                if entry in seen:
                    continue
                seen.add(entry)
                domains.append(entry)
    except OSError as exc:
        logger.warning("[PacketEngine] Не удалось прочитать whitelist %s: %s", whitelist_path, exc)
        return None

    if not domains:
        return None

    try:
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_path = f"{output_path}.{os.getpid()}.tmp"
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as out:
            out.write("\n".join(domains) + "\n")
        os.replace(tmp_path, output_path)
    except OSError as exc:
        logger.warning("[PacketEngine] Не удалось записать hostlist %s: %s", output_path, exc)
        return None

    return output_path


@dataclass(frozen=True)
class PacketProfile:
    """Декларативный профиль работы пакетного движка."""

    mode: str = "hybrid"
    tcp_desync: bool = True
    tcp_fooling: str = "md5sig"
    tcp_autottl: bool = True
    tcp_ttl: int = 8
    split_seqovl: int = 16
    repeats: int = 6
    udp_voice_mode: str = "blob"  # "blob" | "zero_blob"


@dataclass(frozen=True)
class PacketEngineStatus:
    """Снимок текущего состояния пакетного движка для диагностики и watchdog."""

    engine: str  # "winws2" | "winws" | "none"
    running: bool
    managed_by_us: bool
    pid: Optional[int]
    mode: str
    tcp_active: bool
    udp_active: bool
    last_stderr: str = ""


def invalidate_tcp_status_cache() -> None:
    """Мгновенно сбрасывает кэш активности TCP-фильтрации WinDivert."""
    global _WINWS_TCP_STATUS_CACHE
    with _WINWS_TCP_STATUS_LOCK:
        if isinstance(_WINWS_TCP_STATUS_CACHE, dict):
            _WINWS_TCP_STATUS_CACHE.clear()
        else:
            _WINWS_TCP_STATUS_CACHE = {}


def get_active_voice_helper() -> Optional["PacketEngine"]:
    """Возвращает текущий активный экземпляр PacketEngine (совместимый алиас)."""
    return _ACTIVE_PACKET_ENGINE


def set_active_voice_helper(helper: Optional["PacketEngine"]) -> None:
    """Устанавливает текущий активный экземпляр PacketEngine (совместимый алиас)."""
    global _ACTIVE_PACKET_ENGINE
    _ACTIVE_PACKET_ENGINE = helper


def get_active_packet_engine() -> Optional["PacketEngine"]:
    return _ACTIVE_PACKET_ENGINE


def set_active_packet_engine(engine: Optional["PacketEngine"]) -> None:
    set_active_voice_helper(engine)


def is_system_winws_running() -> bool:
    """Проверяет, запущен ли процесс winws.exe или winws2.exe в системе."""
    try:
        creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        for image_name in ("winws.exe", "winws2.exe"):
            output = subprocess.check_output(
                ["tasklist", "/FI", f"IMAGENAME eq {image_name}", "/NH"],
                creationflags=creationflags,
            )
            low = output.lower()
            if b"winws.exe" in low or b"winws2.exe" in low:
                return True
        return False
    except Exception as e:
        logger.debug("is_system_winws_running check failed: %s", e)
        return False


def get_winws_command_lines() -> List[str]:
    """Возвращает список командных строк запущенных процессов winws/winws2."""
    cmdlines: List[str] = []
    if sys.platform != "win32":
        return cmdlines
    try:
        import base64
        creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        ps_script = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$ProgressPreference = 'SilentlyContinue'; "
            "(Get-CimInstance Win32_Process -Filter \"Name LIKE '%winws%'\").CommandLine"
        )
        encoded = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            creationflags=creationflags,
            timeout=2.5,
        ).decode("utf-8", errors="ignore")
        for line in out.splitlines():
            line = line.strip()
            if line:
                cmdlines.append(line)
    except Exception as e:
        logger.debug("get_winws_command_lines failed: %s", e)
    return cmdlines


def is_windivert_driver_running() -> bool:
    """Проверяет, запущен ли драйвер WinDivert в системе (WinDivert / WinDivert14)."""
    if sys.platform != "win32":
        return False
    try:
        creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        for svc in ("WinDivert", "WinDivert14"):
            try:
                out = subprocess.check_output(
                    ["sc.exe", "query", svc],
                    creationflags=creationflags,
                    timeout=1.5,
                ).decode("utf-8", errors="ignore")
                out_up = out.upper()
                if "RUNNING" in out_up or " 4 " in out or "РАБОТАЕТ" in out_up:
                    return True
            except Exception:
                continue
    except Exception as e:
        logger.debug("is_windivert_driver_running failed: %s", e)
    return False


def is_winws_tcp_filtering_active(
    voice_helper: Optional["PacketEngine"] = None,
    force_refresh: bool = False,
    cache_ttl: float = 30.0,
    strict: bool = False,
) -> bool:
    """Проверяет, активен ли winws/winws2 с перехватом TCP (порты 80, 443)."""
    global _WINWS_TCP_STATUS_CACHE
    now = time.time()
    with _WINWS_TCP_STATUS_LOCK:
        if isinstance(_WINWS_TCP_STATUS_CACHE, tuple) and len(_WINWS_TCP_STATUS_CACHE) == 2:
            last_t, last_val = _WINWS_TCP_STATUS_CACHE
        elif isinstance(_WINWS_TCP_STATUS_CACHE, dict):
            last_t, last_val = _WINWS_TCP_STATUS_CACHE.get(strict, (0.0, False))
        else:
            last_t, last_val = 0.0, False
        if not force_refresh and (now - last_t < cache_ttl):
            return last_val

    if not is_system_winws_running():
        active = False
    else:
        vh = voice_helper or get_active_voice_helper()
        is_flowery_proc = False
        if vh is not None:
            is_flowery_proc = getattr(vh, "managed_by_us", False)
        elif os.path.exists(_resolve_pid_file()):
            try:
                with open(_resolve_pid_file(), "r", encoding="utf-8") as f:
                    content = f.read().strip()
                if content.isdigit():
                    saved_pid = int(content)
                    if sys.platform == "win32":
                        import ctypes
                        kernel32 = ctypes.windll.kernel32
                        h_proc = kernel32.OpenProcess(0x1000, False, saved_pid)
                        if h_proc:
                            kernel32.CloseHandle(h_proc)
                            is_flowery_proc = True
                    else:
                        os.kill(saved_pid, 0)
                        is_flowery_proc = True
            except Exception:
                pass

        if is_flowery_proc:
            is_mode_tcp_allowed = str(getattr(vh, "mode", "proxy")).lower() in ("packet", "hybrid") if vh else False
            active = bool(getattr(vh, "tcp_desync", False) and is_mode_tcp_allowed) if vh else False
        else:
            cmdlines = get_winws_command_lines()
            if cmdlines:
                has_tcp = False
                for cmd in cmdlines:
                    cmd_low = cmd.lower()
                    if any(flag in cmd_low for flag in (
                        "--wf-tcp", "--filter-tcp", "filter-l7=http", "filter-l7=tls",
                        "filter-tcp", "--wf-l3", "--wf-raw-part", "tls_client_hello", "http_req",
                    )):
                        has_tcp = True
                        break
                active = has_tcp
            else:
                active = False if strict else is_windivert_driver_running()

    with _WINWS_TCP_STATUS_LOCK:
        if isinstance(_WINWS_TCP_STATUS_CACHE, dict):
            _WINWS_TCP_STATUS_CACHE[strict] = (now, active)
        else:
            _WINWS_TCP_STATUS_CACHE = {strict: (now, active)}
    return active


def cleanup_orphaned_winws() -> None:
    """Завершает зависшие процессы winws/winws2 от Flowery, не затрагивая внешние zapret."""
    if sys.platform != "win32":
        return

    pid_path = _resolve_pid_file()
    if os.path.exists(pid_path):
        pid_handled = False
        try:
            with open(pid_path, "r", encoding="utf-8") as f:
                content = f.read().strip()
            if content.isdigit():
                pid = int(content)
                ps_pid = (
                    f"$proc = Get-CimInstance Win32_Process -Filter \"ProcessId = {pid}\"; "
                    f"if ($proc -and ($proc.Name -eq 'winws.exe' -or $proc.Name -eq 'winws2.exe')) "
                    f"{{ Stop-Process -Id {pid} -Force }}"
                )
                creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
                subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_pid],
                    capture_output=True,
                    creationflags=creationflags,
                    timeout=5,
                )
                pid_handled = True
        except Exception as e:
            logger.debug("cleanup_orphaned_winws by PID failed: %s", e)
        finally:
            try:
                if os.path.exists(pid_path):
                    os.remove(pid_path)
            except Exception:
                pass
        if pid_handled:
            return

    try:
        ps_cmd = (
            "$p = Get-CimInstance Win32_Process -Filter \"Name = 'winws.exe' OR Name = 'winws2.exe'\"; "
            "foreach ($proc in $p) { "
            "if ($proc.CommandLine -like '*flowery_discord_udp*' -or "
            "$proc.CommandLine -like '*ACTIVE_DISCORD_UDP.bin*' -or "
            "$proc.ExecutablePath -like '*\\_MEI*\\zapret_bin\\winws*.exe*') { "
            "Stop-Process -Id $proc.ProcessId -Force } }"
        )
        creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            creationflags=creationflags,
            timeout=5,
        )
    except Exception as e:
        logger.debug("cleanup_orphaned_winws fallback failed: %s", e)


class PacketEngine:
    """Основной пакетный движок Flowery (Zapret 2 winws2.exe + резервный winws.exe)."""

    def __init__(
        self,
        bin_dir: Optional[str] = None,
        fooling: str = "none",
        autottl: bool = False,
        autottl_delta: int = 2,
        ttl: int = 0,
        repeats: int = 6,
        tcp_desync: bool = False,
        fake_tls_file: Optional[str] = "tls_clienthello_www_google_com.bin",
        split_seqovl: int = 0,
        mode: str = "proxy",
        tcp_fooling: Optional[str] = None,
        tcp_autottl: Optional[bool] = None,
        tcp_ttl: Optional[int] = None,
        udp_filter: Optional[str] = None,
        udp_voice_mode: str = "blob",
        enable_quic_desync: bool = False,
        block_quic_windivert: bool = False,
        hostlist_file: Optional[str] = None,
        auto_hostlist_file: Optional[str] = None,
        hostlist_exclude_file: Optional[str] = None,
        hostlist_source_path: Optional[str] = None,
        seeds_lua_path: Optional[str] = None,
    ):
        base_dir = get_app_base_dir()
        candidate = os.path.join(base_dir, "zapret_bin")
        if not os.path.exists(candidate) and hasattr(sys, "_MEIPASS"):
            meipass_candidate = os.path.join(sys._MEIPASS, "zapret_bin")
            if os.path.exists(meipass_candidate):
                candidate = meipass_candidate
        self.bin_dir = bin_dir or candidate
        self.winws_path = os.path.join(self.bin_dir, "winws.exe")
        self.winws2_path = os.path.join(self.bin_dir, "winws2.exe")
        self.nfqws2_path = os.path.join(self.bin_dir, "nfqws2")
        self.lua_dir = os.path.join(self.bin_dir, "lua")
        self._linux_fw_tool: Optional[str] = None
        self.filter_dir = os.path.join(self.bin_dir, "windivert.filter")
        discord_fake = os.path.join(self.bin_dir, "ACTIVE_DISCORD_UDP.bin")
        if not os.path.exists(discord_fake):
            alt_with_port = os.path.join(self.bin_dir, "discord-ip-discovery-with-port.bin")
            alt_plain = os.path.join(self.bin_dir, "discord-ip-discovery.bin")
            discord_fake = alt_with_port if os.path.exists(alt_with_port) else alt_plain
        self.fake_discord = discord_fake
        stun_fake = os.path.join(self.bin_dir, "stun.bin")
        self.fake_stun = stun_fake if os.path.exists(stun_fake) else discord_fake
        self.fake_tls_file = fake_tls_file or "tls_clienthello_www_google_com.bin"
        self.fooling = fooling or "none"
        self.autottl = autottl
        self.autottl_delta = autottl_delta
        self.ttl = ttl
        self.repeats = repeats
        self.tcp_desync = tcp_desync
        self.split_seqovl = split_seqovl
        self.mode = mode
        self.tcp_fooling = tcp_fooling
        self.tcp_autottl = tcp_autottl
        self.tcp_ttl = tcp_ttl
        self.udp_filter = udp_filter
        self.udp_voice_mode = udp_voice_mode or "blob"
        self.enable_quic_desync = bool(enable_quic_desync)
        self.block_quic_windivert = bool(block_quic_windivert)
        self.hostlist_file = hostlist_file
        self.auto_hostlist_file = auto_hostlist_file
        self.hostlist_exclude_file = hostlist_exclude_file
        self.hostlist_source_path = hostlist_source_path
        self.seeds_lua_path = seeds_lua_path

        self._lifecycle_lock = threading.RLock()
        self._reloading = False
        self.process: Optional[subprocess.Popen] = None
        self.managed_by_us = False
        self._stderr_handle = None
        self._last_stderr = ""
        self._last_args: Optional[List[str]] = None
        set_active_voice_helper(self)

    @property
    def is_v2(self) -> bool:
        """True, если доступен комплект Zapret 2 (winws2.exe на Windows или nfqws2 на Linux + lua)."""
        has_lua = (
            os.path.exists(os.path.join(self.lua_dir, "zapret-lib.lua"))
            and os.path.exists(os.path.join(self.lua_dir, "zapret-antidpi.lua"))
            and os.path.exists(os.path.join(self.lua_dir, "zapret-auto.lua"))
        )
        if not has_lua:
            return False
        if sys.platform == "win32":
            return os.path.exists(self.winws2_path)
        try:
            from flowguard.linux_backend import find_nfqws2_binary
            found = find_nfqws2_binary(self.bin_dir)
            if found:
                self.nfqws2_path = found
                return True
        except Exception:
            pass
        return os.path.isfile(self.nfqws2_path)

    def is_available(self) -> bool:
        if sys.platform != "win32":
            return self.is_v2
        has_bin = self.is_v2 or os.path.exists(self.winws_path)
        return has_bin and (
            os.path.exists(self.fake_discord)
            or os.path.exists(os.path.join(self.bin_dir, "ACTIVE_DISCORD_UDP.bin"))
        )

    def is_running(self) -> bool:
        if self.process is not None and self.process.poll() is None:
            return True
        return is_system_winws_running()

    def status(self) -> PacketEngineStatus:
        """Возвращает структурированный статус движка для диагностики и watchdog."""
        running = self.is_running()
        engine = "winws2" if self.is_v2 else ("winws" if os.path.exists(self.winws_path) else "none")
        pid = self.process.pid if (self.process is not None and self.process.poll() is None) else None
        tcp_allowed = str(self.mode).lower() in ("packet", "hybrid")
        tcp_active = bool(running and self.tcp_desync and tcp_allowed) if self.managed_by_us else bool(
            running and is_winws_tcp_filtering_active(voice_helper=self, strict=True)
        )
        return PacketEngineStatus(
            engine=engine if running else "none",
            running=running,
            managed_by_us=self.managed_by_us,
            pid=pid,
            mode=self.mode,
            tcp_active=tcp_active,
            udp_active=running,
            last_stderr=self._last_stderr,
        )

    def apply_profile(
        self,
        mode: Optional[str] = None,
        tcp_desync: Optional[bool] = None,
        tcp_fooling: Optional[str] = None,
        tcp_autottl: Optional[bool] = None,
        tcp_ttl: Optional[int] = None,
        split_seqovl: Optional[int] = None,
        udp_voice_mode: Optional[str] = None,
        block_quic_windivert: Optional[bool] = None,
    ) -> bool:
        """Применяет параметры профиля; перезапускает winws2 только при реальном изменении аргументов."""
        prev_args = self._last_args if self._last_args is not None else self.build_args()
        if mode is not None:
            self.mode = mode
        if tcp_desync is not None:
            self.tcp_desync = tcp_desync
        if tcp_fooling is not None:
            self.tcp_fooling = tcp_fooling
        if tcp_autottl is not None:
            self.tcp_autottl = tcp_autottl
        if tcp_ttl is not None:
            self.tcp_ttl = tcp_ttl
        if split_seqovl is not None:
            self.split_seqovl = split_seqovl
        if udp_voice_mode is not None:
            self.udp_voice_mode = udp_voice_mode
        if block_quic_windivert is not None:
            self.block_quic_windivert = bool(block_quic_windivert)
        new_args = self.build_args()
        if new_args == prev_args:
            return False
        invalidate_tcp_status_cache()
        if self.is_running() and self.managed_by_us:
            logger.info(
                "Перезапуск %s при смене профиля: mode=%s tcp_desync=%s tcp_fooling=%s",
                "winws2" if self.is_v2 else "winws",
                self.mode,
                self.tcp_desync,
                self.tcp_fooling,
            )
            self.stop()
            return self.start()
        return True

    def build_winws_args(
        self,
        fooling: Optional[str] = None,
        autottl: Optional[bool] = None,
        autottl_delta: Optional[int] = None,
        ttl: Optional[int] = None,
        repeats: Optional[int] = None,
        split_seqovl: Optional[int] = None,
        tcp_desync: Optional[bool] = None,
        tcp_fooling: Optional[str] = None,
        tcp_autottl: Optional[bool] = None,
        tcp_ttl: Optional[int] = None,
        udp_filter: Optional[str] = None,
    ) -> List[str]:
        """Формирует аргументы резервного winws (Zapret 1)."""
        effective_fooling = self.fooling if fooling is None else fooling
        effective_autottl = self.autottl if autottl is None else autottl
        effective_autottl_delta = self.autottl_delta if autottl_delta is None else autottl_delta
        effective_ttl = self.ttl if ttl is None else ttl
        effective_repeats = self.repeats if repeats is None else repeats
        effective_split_seqovl = self.split_seqovl if split_seqovl is None else split_seqovl
        effective_tcp_desync = self.tcp_desync if tcp_desync is None else tcp_desync
        effective_tcp_fooling = self.tcp_fooling if tcp_fooling is None else tcp_fooling
        effective_tcp_autottl = self.tcp_autottl if tcp_autottl is None else tcp_autottl
        effective_tcp_ttl = self.tcp_ttl if tcp_ttl is None else tcp_ttl

        effective_udp_filter = (
            udp_filter
            if udp_filter is not None
            else (self.udp_filter if self.udp_filter is not None else "19294-19344,50000-52811,52841-57607,57609-65535")
        )
        fake_unknown = os.path.join(self.bin_dir, "ACTIVE_DISCORD_UDP.bin")
        if not os.path.exists(fake_unknown):
            fake_unknown = self.fake_discord

        args = [
            self.winws_path,
            f"--wf-udp={effective_udp_filter}",
            f"--filter-udp={effective_udp_filter}",
            "--filter-l7=discord,stun,unknown",
            "--dpi-desync=fake",
            "--dpi-desync-any-protocol=1",
            "--dpi-desync-cutoff=n4",
            f"--dpi-desync-fake-discord={self.fake_discord}",
            f"--dpi-desync-fake-stun={self.fake_stun}",
            f"--dpi-desync-fake-unknown-udp={fake_unknown}",
        ]

        fool_modes = []
        if effective_fooling and str(effective_fooling).lower() != "none":
            for mode in str(effective_fooling).split(","):
                m = mode.strip().lower()
                if m in ("badsum", "md5sig", "badseq", "datanoack", "hopbyhop", "hopbyhop2"):
                    fool_modes.append(m)

        if not effective_tcp_desync:
            if fool_modes:
                args.append(f"--dpi-desync-fooling={','.join(fool_modes)}")
            if effective_autottl or ("autottl" in str(effective_fooling).lower()):
                args.append(f"--dpi-desync-autottl={effective_autottl_delta}")
            elif effective_ttl > 0:
                args.append(f"--dpi-desync-ttl={effective_ttl}")
            if effective_split_seqovl > 0:
                args.append(f"--dpi-desync-split-seqovl={effective_split_seqovl}")

        args.append(f"--dpi-desync-repeats={effective_repeats}")

        is_mode_tcp_allowed = str(getattr(self, "mode", "proxy")).lower() in ("packet", "hybrid")
        if effective_tcp_desync and is_mode_tcp_allowed:
            tls_path = os.path.join(self.bin_dir, self.fake_tls_file)
            if os.path.exists(tls_path):
                args.insert(2, "--wf-tcp=80,443")
                args.extend([
                    "--new",
                    "--filter-tcp=80,443",
                    "--dpi-desync=fake,split2",
                    f"--dpi-desync-fake-tls={tls_path}",
                ])
                tcp_fool_str = effective_tcp_fooling if effective_tcp_fooling is not None else effective_fooling
                tcp_fool_modes = []
                if tcp_fool_str and str(tcp_fool_str).lower() != "none":
                    for mode in str(tcp_fool_str).split(","):
                        m = mode.strip().lower()
                        if m in ("badsum", "md5sig", "badseq", "datanoack", "hopbyhop", "hopbyhop2"):
                            tcp_fool_modes.append(m)
                if tcp_fool_modes:
                    args.append(f"--dpi-desync-fooling={','.join(tcp_fool_modes)}")

                tcp_autottl_val = effective_tcp_autottl if effective_tcp_autottl is not None else effective_autottl
                tcp_ttl_val = effective_tcp_ttl if effective_tcp_ttl is not None else effective_ttl
                if tcp_autottl_val or ("autottl" in str(tcp_fool_str).lower()):
                    args.append(f"--dpi-desync-autottl={effective_autottl_delta}")
                elif tcp_ttl_val > 0:
                    args.append(f"--dpi-desync-ttl={tcp_ttl_val}")
                if effective_split_seqovl > 0:
                    args.append(f"--dpi-desync-split-seqovl={effective_split_seqovl}")
                args.append(f"--dpi-desync-repeats={min(4, effective_repeats)}")

        return args

    @staticmethod
    def _format_winws2_fooling(
        fooling_str: Optional[str],
        autottl: bool,
        autottl_delta: int,
        ttl: int,
        for_udp: bool = False,
    ) -> List[str]:
        """Преобразует параметры fooling/TTL в аргументы Lua-функций zapret2."""
        opts: List[str] = []
        raw = str(fooling_str or "").lower()
        if raw and raw != "none":
            for token in raw.split(","):
                m = token.strip()
                if m == "badsum" and not for_udp:
                    opts.append("badsum")
                elif m == "md5sig" and not for_udp:
                    opts.append("tcp_md5")
                elif m == "badseq" and not for_udp:
                    opts.append("tcp_seq=-10000")
                elif m == "datanoack" and not for_udp:
                    opts.append("tcp_ack=-66000")
                elif m == "ts" and not for_udp:
                    opts.append("tcp_ts=-1000")
                elif m == "hopbyhop":
                    opts.append("ip6_hopbyhop")
                elif m == "hopbyhop2":
                    opts.append("ip6_hopbyhop2")
        if autottl or ("autottl" in raw):
            delta = max(1, int(autottl_delta or 2))
            opts.append(f"ip_autottl={delta},2-12")
        elif ttl and int(ttl) > 0:
            opts.append(f"ip_ttl={int(ttl)}")
        return opts

    def build_winws2_args(
        self,
        fooling: Optional[str] = None,
        autottl: Optional[bool] = None,
        autottl_delta: Optional[int] = None,
        ttl: Optional[int] = None,
        repeats: Optional[int] = None,
        split_seqovl: Optional[int] = None,
        tcp_desync: Optional[bool] = None,
        tcp_fooling: Optional[str] = None,
        tcp_autottl: Optional[bool] = None,
        tcp_ttl: Optional[int] = None,
        udp_filter: Optional[str] = None,
        udp_voice_mode: Optional[str] = None,
        enable_quic_desync: Optional[bool] = None,
        block_quic_windivert: Optional[bool] = None,
        hostlist_file: Optional[str] = None,
        auto_hostlist_file: Optional[str] = None,
        hostlist_exclude_file: Optional[str] = None,
    ) -> List[str]:
        """Формирует аргументы запуска Zapret 2 (winws2.exe + Lua) с точечными --wf-raw-part."""
        effective_fooling = self.fooling if fooling is None else fooling
        effective_autottl = self.autottl if autottl is None else autottl
        effective_autottl_delta = self.autottl_delta if autottl_delta is None else autottl_delta
        effective_ttl = self.ttl if ttl is None else ttl
        effective_repeats = self.repeats if repeats is None else repeats
        effective_split_seqovl = self.split_seqovl if split_seqovl is None else split_seqovl
        effective_tcp_desync = self.tcp_desync if tcp_desync is None else tcp_desync
        effective_tcp_fooling = self.tcp_fooling if tcp_fooling is None else tcp_fooling
        effective_tcp_autottl = self.tcp_autottl if tcp_autottl is None else tcp_autottl
        effective_tcp_ttl = self.tcp_ttl if tcp_ttl is None else tcp_ttl
        effective_udp_mode = (udp_voice_mode or self.udp_voice_mode or "blob").lower()
        effective_quic = self.enable_quic_desync if enable_quic_desync is None else bool(enable_quic_desync)
        effective_block_quic_wd = (
            getattr(self, "block_quic_windivert", False)
            if block_quic_windivert is None
            else bool(block_quic_windivert)
        )
        effective_hostlist = self.hostlist_file if hostlist_file is None else hostlist_file
        effective_auto_hostlist = self.auto_hostlist_file if auto_hostlist_file is None else auto_hostlist_file
        effective_hostlist_exclude = self.hostlist_exclude_file if hostlist_exclude_file is None else hostlist_exclude_file
        quic_filter = os.path.join(self.filter_dir, "windivert_part.quic_initial_ietf.txt")
        quic_blob = os.path.join(self.bin_dir, "quic_initial_www_google_com.bin")
        quic_drop_enabled = bool(effective_block_quic_wd and os.path.exists(quic_filter))
        quic_enabled = bool(
            effective_quic and not quic_drop_enabled and os.path.exists(quic_filter) and os.path.exists(quic_blob)
        )
        has_quic_blob = os.path.exists(quic_blob)

        effective_udp_filter = (
            udp_filter
            if udp_filter is not None
            else (self.udp_filter if self.udp_filter is not None else "19294-19344,50000-52811,52841-57607,57609-65535")
        )
        is_mode_tcp_allowed = str(getattr(self, "mode", "proxy")).lower() in ("packet", "hybrid")
        tls_path = os.path.join(self.bin_dir, self.fake_tls_file)
        enable_tcp_profile = bool(effective_tcp_desync and is_mode_tcp_allowed and os.path.exists(tls_path))

        # 1. Глобальные WinDivert-фильтры — строго ДО первого --new.
        # L7-правила работают по сигнатуре протокола без ручного списка портов.
        args: List[str] = [self.winws2_path]
        dm_filter = os.path.join(self.filter_dir, "windivert_part.discord_media.txt")
        stun_filter = os.path.join(self.filter_dir, "windivert_part.stun.txt")
        tls_any_filter = os.path.join(self.filter_dir, "windivert_part.tls_anyport.txt")
        if os.path.exists(dm_filter) and os.path.exists(stun_filter):
            args.extend([
                f"--wf-raw-part=@{dm_filter}",
                f"--wf-raw-part=@{stun_filter}",
            ])
        else:
            args.append(f"--wf-udp={effective_udp_filter}")

        if quic_enabled or quic_drop_enabled:
            args.append(f"--wf-raw-part=@{quic_filter}")

        if enable_tcp_profile:
            args.extend(["--wf-tcp-out=80,443,2053,2083,2087,2096,8443", "--wf-tcp-in=80,443,2053,2083,2087,2096,8443"])
            if os.path.exists(tls_any_filter):
                args.append(f"--wf-raw-part=@{tls_any_filter}")

        # 2. Инициализация Lua и блобов (имя flowery_discord_udp — маркер очистки Flowery).
        memory_lua = os.path.join(self.lua_dir, "flowery-memory.lua")
        bundled_seeds_lua = os.path.join(self.lua_dir, "flowery-seeds.lua")
        user_seeds_lua = self.seeds_lua_path or os.path.join(get_app_base_dir(), "flowery-seeds.lua")
        seeds_lua = user_seeds_lua if os.path.exists(user_seeds_lua) else bundled_seeds_lua
        use_memory_orch = os.path.exists(memory_lua)

        args.extend([
            f"--lua-init=@{os.path.join(self.lua_dir, 'zapret-lib.lua')}",
            f"--lua-init=@{os.path.join(self.lua_dir, 'zapret-antidpi.lua')}",
            f"--lua-init=@{os.path.join(self.lua_dir, 'zapret-auto.lua')}",
        ])
        if use_memory_orch:
            args.append(f"--lua-init=@{memory_lua}")
            if os.path.exists(seeds_lua):
                args.append(f"--lua-init=@{seeds_lua}")

        args.extend([
            f"--blob=flowery_discord_udp:@{self.fake_discord}",
            f"--blob=flowery_stun_udp:@{self.fake_stun}",
        ])
        if quic_enabled or has_quic_blob:
            args.append(f"--blob=flowery_quic_udp:@{quic_blob}")
        if enable_tcp_profile:
            args.append(f"--blob=flowery_tls:@{tls_path}")

        # 3. Динамический профиль UDP (Discord IP Discovery и STUN по сигнатуре, любой порт):
        #    без вмешательства в DTLS/SRTP/DAVE. По умолчанию используем реальные блобы
        #    (quic_initial 1200 Б для discord_ip_discovery при наличии, иначе ACTIVE_DISCORD_UDP.bin,
        #    и stun.bin для STUN) с repeats=6 и --out-range=-n4 (безопасно для активного войса/стрима).
        udp_fool: List[str] = []
        if not effective_tcp_desync:
            udp_fool = self._format_winws2_fooling(
                effective_fooling, effective_autottl, effective_autottl_delta, effective_ttl, for_udp=True
            )
        if effective_udp_mode == "zero_blob":
            zero_repeats = min(2, max(1, int(effective_repeats)))
            discord_opts = [f"blob={ZERO_UDP_BLOB}", f"repeats={zero_repeats}"] + udp_fool
            stun_opts = [f"blob={ZERO_UDP_BLOB}", f"repeats={zero_repeats}"] + udp_fool
        else:
            udp_repeats = min(6, max(2, int(effective_repeats)))
            discord_blob_name = "flowery_quic_udp" if has_quic_blob else "flowery_discord_udp"
            discord_opts = [f"blob={discord_blob_name}", f"repeats={udp_repeats}"] + udp_fool
            stun_opts = ["blob=flowery_stun_udp", f"repeats={udp_repeats}"] + udp_fool

        args.extend([
            "--filter-l7=discord,stun",
            "--out-range=-n4",
            "--payload=discord_ip_discovery",
            f"--lua-desync=fake:{':'.join(discord_opts)}",
            "--payload=stun",
            f"--lua-desync=fake:{':'.join(stun_opts)}",
        ])

        if quic_drop_enabled:
            # Резервная блокировка QUIC (UDP 443) при недоступном Windows Firewall:
            # фильтр ограничен портом 443 и сигнатурой RFC 9000 QUIC Initial (>=256 Б),
            # поэтому игры, Steam, Discord Voice и STUN не затрагиваются.
            args.extend([
                "--new",
                "--filter-udp=443",
                "--filter-l7=quic",
                "--payload=quic_initial",
                "--lua-desync=drop",
            ])
        elif quic_enabled:
            quic_repeats = min(6, max(2, int(effective_repeats)))
            args.extend([
                "--new",
                "--filter-l7=quic",
                "--out-range=-n4",
                "--payload=quic_initial",
                f"--lua-desync=fake:blob=flowery_quic_udp:repeats={quic_repeats}",
            ])

        # 4. TCP-профиль (только режимы packet/hybrid) с оркестратором circular.
        if enable_tcp_profile:
            tcp_fool_str = effective_tcp_fooling if effective_tcp_fooling is not None else effective_fooling
            tcp_autottl_val = effective_tcp_autottl if effective_tcp_autottl is not None else effective_autottl
            tcp_ttl_val = effective_tcp_ttl if effective_tcp_ttl is not None else effective_ttl
            tcp_fool = self._format_winws2_fooling(
                tcp_fool_str, bool(tcp_autottl_val), effective_autottl_delta, int(tcp_ttl_val or 0), for_udp=False
            )
            fake_repeats = min(6, max(1, int(effective_repeats)))
            hostfake_repeats = min(4, fake_repeats)
            fake_tls_opts = ["blob=flowery_tls", "tls_mod=rnd,dupsid", f"repeats={fake_repeats}"] + tcp_fool + ["strategy=1"]
            disorder_opts = ["pos=1,midsld", "strategy=1"]
            pure_disorder_opts = ["pos=1,midsld", "strategy=2"]
            # Безфейковый слот seqovl=2 (0x0000): обходит узлы, которые сбрасывают tcp_md5/fake (в т.ч. часть GGC/Azure/Tor).
            ovl2_opts = ["pos=1,sniext+1,midsld", "seqovl=2", "seqovl_pattern=0x0000", "strategy=3"]
            split_opts = ["pos=1,sniext+1,midsld"]
            if effective_split_seqovl and int(effective_split_seqovl) > 0:
                split_opts.append(f"seqovl={int(effective_split_seqovl)}")
                split_opts.append("seqovl_pattern=flowery_tls")
            split_opts.append("strategy=4")
            hostfake_opts = ["midhost=midsld", f"repeats={hostfake_repeats}"] + tcp_fool + ["strategy=5"]
            # Дополнительный безфейковый слот с перекрытием 681 Б (покрывает внешние GGC без fake/tcp_md5).
            ovl681_opts = ["pos=1,midsld", "seqovl=681", "seqovl_pattern=flowery_tls", "strategy=6"]
            # Слот с RFC 1323 timestamp fooling (покрывает узлы, где tcp_md5/ip_autottl блокируются или не срабатывают).
            hostfake_ts_opts = ["midhost=midsld", f"repeats={hostfake_repeats}", "tcp_ts", "strategy=7"]
            # Ортогональный слот fakedsplit (без внешнего fake TLS blob — разделение через фейковую копию сегмента).
            fakedsplit_opts = ["pos=midsld"] + (tcp_fool if tcp_fool else ["tcp_md5"]) + ["strategy=8"]
            http_hostfake_opts = ["midhost=midsld", f"repeats={hostfake_repeats}"] + tcp_fool + ["strategy=1"]
            orch_name = "flowery_circular" if use_memory_orch else "circular"
            tcp_profile_args: List[str] = [
                "--new",
                "--filter-tcp=80,443,2053,2083,2087,2096,8443",
            ]
            # Ограничение области действия TCP-профиля (в zapret2 --hostlist и --hostlist-auto объединяются по OR).
            if effective_hostlist and os.path.isfile(effective_hostlist) and os.path.getsize(effective_hostlist) > 0:
                tcp_profile_args.append(f"--hostlist={effective_hostlist}")
            if effective_auto_hostlist:
                tcp_profile_args.extend([
                    f"--hostlist-auto={effective_auto_hostlist}",
                    "--hostlist-auto-fail-threshold=2",
                    "--hostlist-auto-fail-time=60",
                    "--hostlist-auto-retrans-threshold=2",
                ])
            if effective_hostlist_exclude and os.path.isfile(effective_hostlist_exclude):
                tcp_profile_args.append(f"--hostlist-exclude={effective_hostlist_exclude}")
            tcp_profile_args.extend([
                "--out-range=-s34228",
                "--in-range=-s16384",
                f"--lua-desync={orch_name}:fails=2:retrans=2:inseq=16384",
                "--payload=tls_client_hello",
                f"--lua-desync=fake:{':'.join(fake_tls_opts)}",
                f"--lua-desync=multidisorder:{':'.join(disorder_opts)}",
                f"--lua-desync=multidisorder:{':'.join(pure_disorder_opts)}",
                f"--lua-desync=multisplit:{':'.join(ovl2_opts)}",
                f"--lua-desync=multisplit:{':'.join(split_opts)}",
                f"--lua-desync=hostfakesplit:{':'.join(hostfake_opts)}",
                f"--lua-desync=multisplit:{':'.join(ovl681_opts)}",
                f"--lua-desync=hostfakesplit:{':'.join(hostfake_ts_opts)}",
                f"--lua-desync=fakedsplit:{':'.join(fakedsplit_opts)}",
                "--payload=http_req",
                f"--lua-desync=hostfakesplit:{':'.join(http_hostfake_opts)}",
                "--lua-desync=multisplit:pos=host+1:strategy=2",
                "--lua-desync=multidisorder:pos=host+1:strategy=3",
            ])
            args.extend(tcp_profile_args)

        return args

    def build_args(self, **kwargs) -> List[str]:
        if sys.platform != "win32":
            from flowguard.linux_backend import build_nfqws2_args
            tcp_allowed = str(getattr(self, "mode", "proxy")).lower() in ("packet", "hybrid")
            enable_tcp = bool((kwargs.get("tcp_desync") if kwargs.get("tcp_desync") is not None else self.tcp_desync) and tcp_allowed)
            user_seeds = self.seeds_lua_path or os.path.join(get_app_base_dir(), "flowery-seeds.lua")
            bundled_seeds = os.path.join(self.lua_dir, "flowery-seeds.lua")
            seeds = user_seeds if os.path.exists(user_seeds) else (bundled_seeds if os.path.exists(bundled_seeds) else None)
            return build_nfqws2_args(
                nfqws2_path=self.nfqws2_path,
                bin_dir=self.bin_dir,
                lua_dir=self.lua_dir,
                enable_tcp=enable_tcp,
                tcp_fooling=str(kwargs.get("tcp_fooling") or self.tcp_fooling or self.fooling or "md5sig"),
                tcp_autottl=bool(self.tcp_autottl if self.tcp_autottl is not None else self.autottl),
                autottl_delta=int(self.autottl_delta or 2),
                split_seqovl=int(self.split_seqovl or 0),
                repeats=int(self.repeats or 6),
                seeds_lua_path=seeds,
                hostlist_file=kwargs.get("hostlist_file") if kwargs.get("hostlist_file") is not None else self.hostlist_file,
                auto_hostlist_file=kwargs.get("auto_hostlist_file") if kwargs.get("auto_hostlist_file") is not None else self.auto_hostlist_file,
                hostlist_exclude_file=kwargs.get("hostlist_exclude_file") if kwargs.get("hostlist_exclude_file") is not None else self.hostlist_exclude_file,
            )
        if self.is_v2:
            return self.build_winws2_args(**kwargs)
        return self.build_winws_args(**kwargs)

    def ensure_hostlist(self) -> Optional[str]:
        """Лениво генерирует winws2_hostlist.txt из hostlist_source_path перед запуском движка."""
        src = getattr(self, "hostlist_source_path", None)
        dst = getattr(self, "hostlist_file", None)
        if src and dst and os.path.isfile(src):
            built = build_winws2_hostlist(src, dst)
            if built:
                self.hostlist_file = built
            return built
        return dst if (dst and os.path.isfile(dst)) else None

    def start(self) -> bool:
        """Запускает winws2 (Windows) или nfqws2 + nftables/iptables (Linux)."""
        with self._lifecycle_lock:
            self.ensure_hostlist()
            if sys.platform != "win32":
                return self._start_linux()
            return self._start_windows_unlocked()

    def _start_windows_unlocked(self) -> bool:
        cleanup_orphaned_winws()

        if is_system_winws_running():
            if not getattr(self, "_reloading", False):
                print("\033[92m[+] Обнаружен активный zapret (winws/winws2) — Discord Voice UDP защищён\033[0m")
            logger.info("[PacketEngine] Обнаружен активный zapret (winws/winws2) — управление оставлено внешнему процессу")
            self.managed_by_us = False
            invalidate_tcp_status_cache()
            return True

        if not self.is_available():
            print("\033[90m[-] Бинарники zapret_bin не найдены (пропуск автозапуска UDP войса)\033[0m")
            return False

        if not is_admin():
            print("\033[93m[!] Требуются права Администратора для загрузки драйвера WinDivert (UDP войс)\033[0m")
            return False

        args = self.build_args()
        engine_label = "winws2 (Zapret 2)" if self.is_v2 else "winws (Zapret 1)"
        stderr_handle = None
        try:
            creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            exit_code = None
            err_tail = ""
            # Одна повторная попытка при временном STATUS_DLL_INIT_FAILED (0xC0000142) после быстрого перезапуска.
            for attempt in range(2):
                try:
                    stderr_handle = open(_resolve_stderr_log_file(), "w+b")
                except OSError:
                    stderr_handle = None

                self.process = subprocess.Popen(
                    args,
                    cwd=self.bin_dir,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr_handle if stderr_handle is not None else subprocess.DEVNULL,
                    creationflags=creationflags,
                )

                for _wait in range(8):
                    if self.process.poll() is not None:
                        break
                    if is_system_winws_running():
                        break
                    time.sleep(0.25)

                exit_code = self.process.poll()
                if exit_code is None:
                    break

                err_tail = ""
                if stderr_handle is not None:
                    try:
                        stderr_handle.flush()
                        stderr_handle.seek(0)
                        raw_err = stderr_handle.read()
                        if len(raw_err) > 2048:
                            raw_err = raw_err[-2048:]
                        err_tail = raw_err.decode("utf-8", errors="replace").strip()
                    except Exception:
                        err_tail = ""
                    try:
                        stderr_handle.close()
                    except Exception:
                        pass
                    stderr_handle = None
                self.process = None
                if attempt == 0 and exit_code in (3221225794, -1073741502):
                    logger.warning("[PacketEngine] %s вернул временный код 0xC0000142 — повторный запуск через 0.5 с", engine_label)
                    time.sleep(0.5)
                    cleanup_orphaned_winws()
                    continue
                break

            if exit_code is not None:
                self.managed_by_us = False
                self._last_stderr = err_tail
                invalidate_tcp_status_cache()
                if err_tail:
                    logger.error("[PacketEngine] %s аварийно завершился (код=%s): %s", engine_label, exit_code, err_tail)
                else:
                    logger.error("[PacketEngine] %s аварийно завершился сразу после старта (код=%s)", engine_label, exit_code)
                return False

            self.managed_by_us = True
            self._stderr_handle = stderr_handle
            self._last_args = list(args)
            self._last_stderr = ""
            stderr_handle = None
            try:
                with open(_resolve_pid_file(), "w", encoding="utf-8") as f:
                    f.write(str(self.process.pid))
            except Exception as pe:
                logger.debug("Failed to write winws PID_FILE: %s", pe)

            invalidate_tcp_status_cache()
            if not getattr(self, "_reloading", False):
                print(f"\033[92m[+] WinDivert Desync запущен в фоне ({engine_label})\033[0m")
            logger.info("WinDivert %s запущен: args=%s", engine_label, " ".join(args))
            return True
        except Exception as e:
            if stderr_handle is not None:
                try:
                    stderr_handle.close()
                except Exception:
                    pass
            self.process = None
            self.managed_by_us = False
            self._last_stderr = str(e)
            invalidate_tcp_status_cache()
            if not getattr(self, "_reloading", False):
                print(f"\033[91m[!] Ошибка запуска winws UDP voice: {e}\033[0m")
            logger.error("Ошибка запуска winws: %s", e)
            return False

    def _start_linux(self) -> bool:
        """Запускает nfqws2 и ставит изолированные правила nftables/iptables на Linux."""
        if not self.is_available():
            print("\033[90m[-] nfqws2/Lua не найдены в zapret_bin — работа в режиме прокси без пакетного десинка\033[0m")
            return False
        if not is_admin():
            print("\033[93m[!] Требуются права root (sudo) для запуска nfqws2 и настройки nftables/iptables\033[0m")
            return False
        try:
            from flowguard.linux_backend import install_nfqws2_rules, remove_nfqws2_rules
            tcp_allowed = str(getattr(self, "mode", "proxy")).lower() in ("packet", "hybrid")
            enable_tcp = bool(self.tcp_desync and tcp_allowed)
            fw_tool = install_nfqws2_rules(enable_tcp=enable_tcp)
            if not fw_tool:
                logger.warning("[PacketEngine] Не удалось установить правила nftables/iptables для nfqws2")
                return False
            args = self.build_args()
            stderr_handle = open(_resolve_stderr_log_file(), "w+b")
            self.process = subprocess.Popen(
                args,
                cwd=self.bin_dir,
                stdout=subprocess.DEVNULL,
                stderr=stderr_handle,
            )
            time.sleep(0.4)
            if self.process.poll() is not None:
                rc = self.process.poll()
                stderr_handle.flush()
                stderr_handle.seek(0)
                self._last_stderr = stderr_handle.read()[-2048:].decode("utf-8", errors="replace").strip()
                stderr_handle.close()
                self.process = None
                remove_nfqws2_rules(fw_tool)
                logger.error("[PacketEngine] nfqws2 завершился (код=%s): %s", rc, self._last_stderr)
                return False
            self._linux_fw_tool = fw_tool
            self.managed_by_us = True
            self._stderr_handle = stderr_handle
            self._last_args = list(args)
            try:
                with open(_resolve_pid_file(), "w", encoding="utf-8") as f:
                    f.write(str(self.process.pid))
            except OSError:
                pass
            invalidate_tcp_status_cache()
            if not getattr(self, "_reloading", False):
                print(f"\033[92m[+] nfqws2 (Zapret 2) запущен в фоне ({fw_tool})\033[0m")
            logger.info("[PacketEngine] nfqws2 запущен (%s): %s", fw_tool, " ".join(args))
            return True
        except Exception as exc:
            self._last_stderr = str(exc)
            logger.error("[PacketEngine] Ошибка запуска nfqws2: %s", exc)
            return False

    def reload_seeds(self) -> bool:
        """Безопасно перезапускает управляемый winws2/nfqws2 для применения свежего flowery-seeds.lua."""
        with self._lifecycle_lock:
            if not (self.managed_by_us and self.is_running()):
                return False
            self._reloading = True
            try:
                logger.info("[PacketEngine] Перезапуск управляемого движка для подхвата обновлённого flowery-seeds.lua")
                self.stop()
                # Даём ядру/процессу до 1.5 с полностью исчезнуть, чтобы start() не принял
                # собственный завершающийся winws2.exe за сторонний и не сбросил managed_by_us.
                if sys.platform == "win32":
                    deadline = time.monotonic() + 1.5
                    time.sleep(0.35)
                    while is_system_winws_running() and time.monotonic() < deadline:
                        time.sleep(0.1)
                started = self.start()
                if not started:
                    logger.error("[PacketEngine] Не удалось повторно запустить движок после обновления flowery-seeds.lua")
                return started
            finally:
                self._reloading = False

    def stop(self, force: bool = False) -> None:
        """Останавливает процесс winws/winws2, если он управлялся Flowery (или при force=True)."""
        with self._lifecycle_lock:
            self._stop_unlocked(force=force)

    def _stop_unlocked(self, force: bool = False) -> None:
        if self.process and self.managed_by_us:
            if not getattr(self, "_reloading", False):
                print("  [*] Остановка фонового процесса Discord Voice (winws)...")
            logger.debug("[PacketEngine] Остановка фонового процесса winws/winws2...")
            try:
                self.process.terminate()
                self.process.wait(timeout=3)
            except Exception as e:
                logger.debug("Terminate winws failed: %s, attempting kill", e)
                try:
                    self.process.kill()
                    self.process.wait(timeout=2)
                except Exception as ke:
                    logger.debug("Kill winws failed: %s", ke)
            self.process = None
            self.managed_by_us = False
            self._last_args = None
            stderr_handle = getattr(self, "_stderr_handle", None)
            if stderr_handle is not None:
                try:
                    stderr_handle.close()
                except Exception:
                    pass
                self._stderr_handle = None
            try:
                pid_path = _resolve_pid_file()
                if os.path.exists(pid_path):
                    os.remove(pid_path)
            except Exception as pe:
                logger.debug("Failed to remove winws PID_FILE: %s", pe)
        elif force:
            cleanup_orphaned_winws()
        else:
            return

        invalidate_tcp_status_cache()

        if sys.platform != "win32":
            if self._linux_fw_tool:
                try:
                    from flowguard.linux_backend import remove_nfqws2_rules
                    remove_nfqws2_rules(self._linux_fw_tool)
                except Exception as le:
                    logger.debug("remove_nfqws2_rules failed: %s", le)
                self._linux_fw_tool = None
            return

        if sys.platform == "win32" and is_admin() and not is_system_winws_running():
            for svc in ["WinDivert", "WinDivert14"]:
                try:
                    subprocess.run(
                        ["sc", "stop", svc],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=subprocess.CREATE_NO_WINDOW,
                        check=False,
                    )
                except Exception as se:
                    logger.debug("sc stop %s failed: %s", svc, se)


# Алиас обратной совместимости
VoiceHelper = PacketEngine
