"""Автоматическая настройка прокси для Mozilla Firefox через официальный policies.json.

Чистая стандартная библиотека Python 3.8+.
Не изменяет пользовательский prefs.js и не трогает профиль напрямую:
- На Windows использует `<Firefox>\\distribution\\policies.json` (или существующий каталог установки)
  с политикой `Proxy: {"Mode": "system", "Locked": true}` — Firefox автоматически использует
  системный прокси Flowery (`127.0.0.1:8118`) даже если ранее в профиле был выбран другой режим.
- На Linux использует `/etc/firefox/policies/policies.json` (`system` при активном desktop-прокси
  или `manual` при отсутствии GNOME `gsettings`).
- При каждом запуске сохраняет исходный файл (если он был) в `firefox_policies_backup.json`
  внутри каталога Flowery; при остановке (`cleanup`) или `--clean` полностью восстанавливает
  исходное состояние.
"""

import copy
import json
import os
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from flowguard.logger import get_logger
except ImportError:
    from Floweryguard.logger import get_logger

logger = get_logger("Firefox")

BACKUP_FILENAME = "firefox_policies_backup.json"
DEFAULT_PASSTHROUGH = "localhost, 127.0.0.1, ::1, <local>"
_PREF_RE = re.compile(r'^\s*user_pref\("([^"]+)",\s*([^)]+)\)\s*;')


def _default_backup_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _win_creation_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0


def find_firefox_install_dirs() -> List[str]:
    """Находит каталоги установки Mozilla Firefox (Windows)."""
    dirs: List[str] = []
    seen = set()

    def _add(path: Optional[str]) -> None:
        if not path:
            return
        candidate = os.path.abspath(path)
        if os.path.isfile(candidate):
            candidate = os.path.dirname(candidate)
        exe = os.path.join(candidate, "firefox.exe" if sys.platform == "win32" else "firefox")
        if not os.path.isfile(exe):
            return
        norm = os.path.normcase(candidate)
        if norm not in seen:
            seen.add(norm)
            dirs.append(candidate)

    if sys.platform == "win32":
        try:
            try:
                from flowguard.quic_block import get_installed_browsers
            except ImportError:
                from Floweryguard.quic_block import get_installed_browsers
            _add(get_installed_browsers().get("firefox"))
        except Exception as exc:
            logger.debug("Не удалось получить путь Firefox из QUICBlocker: %s", exc)
        for env_path in (
            r"%ProgramFiles%\Mozilla Firefox",
            r"%ProgramFiles(x86)%\Mozilla Firefox",
            r"%LocalAppData%\Mozilla Firefox",
        ):
            _add(os.path.expandvars(env_path))
    else:
        for lin_dir in ("/usr/lib/firefox", "/usr/lib64/firefox", "/opt/firefox", "/usr/lib/firefox-esr"):
            _add(lin_dir)
    return dirs


def get_firefox_policy_paths(install_dirs: Optional[Sequence[str]] = None) -> List[str]:
    """Возвращает пути к policies.json для найденных установок Firefox."""
    if sys.platform == "win32":
        dirs = list(install_dirs) if install_dirs is not None else find_firefox_install_dirs()
        return [os.path.join(d, "distribution", "policies.json") for d in dirs]
    if install_dirs is not None:
        return [os.path.join(d, "distribution", "policies.json") for d in install_dirs]
    return ["/etc/firefox/policies/policies.json"]


def _firefox_profiles_root() -> Optional[str]:
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        return os.path.join(appdata, "Mozilla", "Firefox", "Profiles") if appdata else None
    home = os.path.expanduser("~")
    return os.path.join(home, ".mozilla", "firefox")


def inspect_firefox_profiles(profiles_root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Читает prefs.js профилей Firefox (строго read-only) и ищет конфликтующие настройки."""
    root = profiles_root if profiles_root is not None else _firefox_profiles_root()
    if not root or not os.path.isdir(root):
        return []
    results: List[Dict[str, Any]] = []
    interesting = {
        "network.proxy.type",
        "network.trr.mode",
        "network.dns.echconfig.enabled",
        "security.tls.ech.enable",
    }
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return []
    for name in entries:
        prefs_path = os.path.join(root, name, "prefs.js")
        if not os.path.isfile(prefs_path):
            continue
        parsed: Dict[str, str] = {}
        try:
            with open(prefs_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    m = _PREF_RE.match(line)
                    if m and m.group(1) in interesting:
                        parsed[m.group(1)] = m.group(2).strip()
        except OSError:
            continue
        conflicts: List[str] = []
        proxy_type = parsed.get("network.proxy.type")
        if proxy_type in ("0", "1", "2", "4"):
            conflicts.append(f"network.proxy.type={proxy_type}")
        if parsed.get("network.trr.mode") == "3":
            conflicts.append("network.trr.mode=3")
        if parsed.get("network.dns.echconfig.enabled") == "true":
            conflicts.append("ECH=вкл")
        results.append({"profile": name, "prefs": parsed, "conflicts": conflicts})
    return results


def is_firefox_running() -> bool:
    """Проверяет, запущен ли процесс Firefox."""
    try:
        if sys.platform == "win32":
            res = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq firefox.exe", "/NH"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=_win_creation_flags(),
                timeout=5.0,
                check=False,
            )
            return b"firefox.exe" in (res.stdout or b"").lower()
        res = subprocess.run(
            ["pgrep", "-x", "firefox"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def build_proxy_policy(
    mode: str = "system",
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8118,
    passthrough: str = DEFAULT_PASSTHROUGH,
) -> Dict[str, Any]:
    """Формирует объект политики Mozilla Proxy для policies.json."""
    if mode == "manual":
        addr = f"{proxy_host}:{int(proxy_port)}"
        return {
            "Mode": "manual",
            "HTTPProxy": addr,
            "SSLProxy": addr,
            "UseHTTPProxyForHTTPS": True,
            "Passthrough": passthrough,
            "Locked": True,
        }
    return {
        "Mode": "system",
        "Locked": True,
    }


def _atomic_write_text(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".flowery_ff_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _is_pure_flowery_policy(data: Any) -> bool:
    """Проверяет, содержит ли policies.json только минимальный блок Flowery без сторонних политик."""
    if not isinstance(data, dict) or set(data.keys()) != {"policies"}:
        return False
    pol = data.get("policies")
    if not isinstance(pol, dict) or not pol:
        return False
    allowed = {"Proxy", "DisableEncryptedClientHello"}
    if not set(pol.keys()).issubset(allowed):
        return False
    proxy = pol.get("Proxy")
    if proxy is not None:
        if not isinstance(proxy, dict):
            return False
        if proxy.get("Locked") is not True:
            return False
        if proxy.get("Mode") not in ("system", "manual"):
            return False
    ech = pol.get("DisableEncryptedClientHello")
    if ech is not None and ech is not True:
        return False
    return True


class FirefoxPolicyManager:
    """Управляет обратимой политикой Firefox policies.json на время работы Flowery."""

    def __init__(
        self,
        backup_dir: Optional[str] = None,
        policy_paths: Optional[Sequence[str]] = None,
        profiles_root: Optional[str] = None,
    ):
        base = backup_dir or _default_backup_dir()
        self.backup_path = os.path.join(base, BACKUP_FILENAME)
        self._explicit_policy_paths: Optional[List[str]] = list(policy_paths) if policy_paths is not None else None
        self._profiles_root = profiles_root
        self._is_active = False

    @property
    def is_active(self) -> bool:
        return self._is_active

    def _resolve_policy_paths(self) -> List[str]:
        if self._explicit_policy_paths is not None:
            return list(self._explicit_policy_paths)
        return get_firefox_policy_paths()

    def _load_backup(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.isfile(self.backup_path):
            return {}
        try:
            with open(self.backup_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            entries = raw.get("entries", {}) if isinstance(raw, dict) else {}
            return entries if isinstance(entries, dict) else {}
        except (OSError, ValueError) as exc:
            logger.warning("Не удалось прочитать резервную копию политик Firefox: %s", exc)
            return {}

    def _save_backup(self, entries: Dict[str, Dict[str, Any]]) -> None:
        if not entries:
            try:
                if os.path.isfile(self.backup_path):
                    os.remove(self.backup_path)
            except OSError:
                pass
            return
        payload = json.dumps({"version": 1, "entries": entries}, indent=2, ensure_ascii=False) + "\n"
        _atomic_write_text(self.backup_path, payload)

    def has_pending_restore(self) -> bool:
        return bool(self._load_backup())

    def enable(
        self,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 8118,
        mode: str = "system",
        disable_ech: bool = False,
        check_running: bool = True,
    ) -> Dict[str, Any]:
        """Применяет политику прокси Firefox (policies.json) с безопасным бэкапом."""
        policy_paths = self._resolve_policy_paths()
        result: Dict[str, Any] = {
            "applied": False,
            "changed": False,
            "mode": mode,
            "paths": [],
            "warnings": [],
            "firefox_running": False,
            "disable_ech": bool(disable_ech),
        }
        if not policy_paths:
            return result

        desired_keys: Dict[str, Any] = {
            "Proxy": build_proxy_policy(mode=mode, proxy_host=proxy_host, proxy_port=proxy_port),
        }
        if disable_ech:
            desired_keys["DisableEncryptedClientHello"] = True

        backup = self._load_backup()
        backup_dirty = False

        for path in policy_paths:
            norm_path = os.path.normcase(os.path.abspath(path))
            prev_entry = backup.get(norm_path)
            existed = os.path.isfile(path)
            original_text: Optional[str] = None
            data: Dict[str, Any] = {}

            if existed:
                try:
                    with open(path, "r", encoding="utf-8-sig") as f:
                        original_text = f.read()
                    parsed = json.loads(original_text) if original_text.strip() else {}
                except (OSError, ValueError) as exc:
                    msg = f"Пропуск {path}: существующий policies.json не читается или повреждён ({exc})"
                    logger.warning("[Firefox] %s", msg)
                    result["warnings"].append(msg)
                    continue
                if not isinstance(parsed, dict):
                    msg = f"Пропуск {path}: некорректная корневая структура policies.json"
                    logger.warning("[Firefox] %s", msg)
                    result["warnings"].append(msg)
                    continue
                data = parsed

            policies = data.get("policies")
            if policies is None:
                policies = {}
                data["policies"] = policies
            elif not isinstance(policies, dict):
                msg = f"Пропуск {path}: поле 'policies' не является объектом"
                logger.warning("[Firefox] %s", msg)
                result["warnings"].append(msg)
                continue

            # Не перезаписываем чужую корпоративную/пользовательскую политику.
            managed_before = set(prev_entry.get("managed_keys", [])) if prev_entry else set()
            conflicts = [k for k in desired_keys if k in policies and k not in managed_before]
            if conflicts:
                # Если файл совпадает с точным минимальным шаблоном Flowery (после жёсткого завершения
                # без бэкапа), разрешаем переиспользование вместо конфликта.
                if not (not prev_entry and _is_pure_flowery_policy(data)):
                    msg = f"Пропуск {path}: политика {', '.join(conflicts)} уже задана пользователем/администратором"
                    logger.warning("[Firefox] %s", msg)
                    result["warnings"].append(msg)
                    continue
                managed_before = set(policies.keys())

            target_policies = dict(policies)
            for k, v in desired_keys.items():
                target_policies[k] = v
            target_data = dict(data)
            target_data["policies"] = target_policies
            rendered = json.dumps(target_data, indent=2, ensure_ascii=False) + "\n"

            parent_dir = os.path.dirname(os.path.abspath(path))
            created_dir = bool(prev_entry.get("created_dir")) if prev_entry else (not os.path.isdir(parent_dir))

            prev_backup_entry = copy.deepcopy(prev_entry) if prev_entry is not None else None
            entry_changed = False
            if prev_entry is None:
                # Если бэкапа не было, но файл уже целиком создан Flowery ранее,
                # считаем что исходно файла не существовало.
                was_ours_only = existed and _is_pure_flowery_policy(data)
                backup[norm_path] = {
                    "path": path,
                    "existed": False if was_ours_only else existed,
                    "created_dir": created_dir,
                    "original_text": None if was_ours_only else original_text,
                    "managed_keys": sorted(desired_keys.keys()),
                    "written_values": desired_keys,
                }
                entry_changed = True
            else:
                new_managed = sorted(managed_before | set(desired_keys.keys()))
                new_written = dict(prev_entry.get("written_values") or {})
                new_written.update(desired_keys)
                if (
                    prev_entry.get("managed_keys") != new_managed
                    or prev_entry.get("written_values") != new_written
                ):
                    prev_entry["managed_keys"] = new_managed
                    prev_entry["written_values"] = new_written
                    entry_changed = True

            # Критично: сначала сохраняем бэкап на диск, и ТОЛЬКО после успеха меняем policies.json.
            if entry_changed:
                try:
                    self._save_backup(backup)
                except OSError as exc:
                    if prev_backup_entry is None:
                        backup.pop(norm_path, None)
                    else:
                        backup[norm_path] = prev_backup_entry
                    msg = f"Не удалось сохранить бэкап policies.json (политика не изменена): {exc}"
                    logger.warning("[Firefox] %s", msg)
                    result["warnings"].append(msg)
                    continue

            changed = (not existed) or (original_text != rendered)
            if changed:
                try:
                    _atomic_write_text(path, rendered)
                    result["changed"] = True
                    logger.info("[Firefox] Применена политика прокси (%s): %s", mode, path)
                except OSError as exc:
                    if entry_changed:
                        if prev_backup_entry is None:
                            backup.pop(norm_path, None)
                        else:
                            backup[norm_path] = prev_backup_entry
                        try:
                            self._save_backup(backup)
                        except OSError as rb_exc:
                            logger.warning("[Firefox] Не удалось откатить бэкап policies.json: %s", rb_exc)
                    msg = f"Не удалось записать {path}: {exc}"
                    logger.warning("[Firefox] %s", msg)
                    result["warnings"].append(msg)
                    continue
            else:
                logger.debug("[Firefox] Политика уже актуальна: %s", path)

            result["paths"].append(path)
            result["applied"] = True

        if result["applied"]:
            self._is_active = True
            if check_running and result["changed"]:
                result["firefox_running"] = is_firefox_running()
        return result

    def disable(self) -> bool:
        """Восстанавливает policies.json из бэкапа и удаляет созданный Flowery файл."""
        backup = self._load_backup()
        if not backup:
            self._is_active = False
            return True

        remaining: Dict[str, Dict[str, Any]] = {}
        ok = True
        for norm_path, entry in backup.items():
            path = entry.get("path") or ""
            if not path:
                continue
            try:
                if not self._restore_single(path, entry):
                    remaining[norm_path] = entry
                    ok = False
            except OSError as exc:
                logger.warning("[Firefox] Не удалось восстановить %s: %s", path, exc)
                remaining[norm_path] = entry
                ok = False

        try:
            self._save_backup(remaining)
        except OSError as exc:
            logger.warning("[Firefox] Не удалось обновить бэкап policies.json: %s", exc)
            ok = False

        self._is_active = bool(remaining)
        return ok

    def _restore_single(self, path: str, entry: Dict[str, Any]) -> bool:
        existed = bool(entry.get("existed"))
        original_text = entry.get("original_text")
        written_values = entry.get("written_values") or {}
        managed_keys = set(entry.get("managed_keys") or [])

        if not os.path.isfile(path):
            return True

        # Проверяем, не менял ли пользователь policies.json после нас.
        externally_modified = False
        current_data: Optional[Dict[str, Any]] = None
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                parsed = json.load(f)
            if isinstance(parsed, dict) and isinstance(parsed.get("policies"), dict):
                current_data = parsed
                cur_pol = parsed["policies"]
                for k in managed_keys:
                    if k in cur_pol and k in written_values and cur_pol[k] != written_values[k]:
                        externally_modified = True
                if not existed and set(cur_pol.keys()) - managed_keys:
                    externally_modified = True
            else:
                externally_modified = True
        except (OSError, ValueError):
            externally_modified = True

        if externally_modified and current_data is not None:
            # Аккуратно удаляем только ключи, значения которых по-прежнему принадлежат Flowery.
            cur_pol = dict(current_data["policies"])
            for k in managed_keys:
                if k in cur_pol and k in written_values and cur_pol[k] == written_values[k]:
                    cur_pol.pop(k, None)
            if not cur_pol and set(current_data.keys()) == {"policies"} and not existed:
                os.remove(path)
                self._remove_empty_created_dir(path, bool(entry.get("created_dir")))
            else:
                updated = dict(current_data)
                updated["policies"] = cur_pol
                _atomic_write_text(path, json.dumps(updated, indent=2, ensure_ascii=False) + "\n")
            logger.info("[Firefox] Сняты только ключи Flowery из изменённого %s", path)
            return True

        if existed and isinstance(original_text, str):
            _atomic_write_text(path, original_text)
            logger.info("[Firefox] Восстановлен исходный %s", path)
        else:
            os.remove(path)
            self._remove_empty_created_dir(path, bool(entry.get("created_dir")))
            logger.info("[Firefox] Удалён временный %s", path)
        return True

    @staticmethod
    def _remove_empty_created_dir(path: str, created_dir: bool) -> None:
        if not created_dir:
            return
        parent = os.path.dirname(os.path.abspath(path))
        try:
            if os.path.isdir(parent) and not os.listdir(parent):
                os.rmdir(parent)
        except OSError:
            pass

    def force_cleanup(self) -> bool:
        """Восстанавливает по бэкапу и удаляет остаточный минимальный policies.json Flowery."""
        ok = self.disable()
        for path in self._resolve_policy_paths():
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8-sig") as f:
                    data = json.load(f)
                if _is_pure_flowery_policy(data):
                    os.remove(path)
                    logger.info("[Firefox] Удалён остаточный %s", path)
            except (OSError, ValueError) as exc:
                logger.debug("[Firefox] Пропуск очистки %s: %s", path, exc)
        return ok

    def status_summary(self) -> Dict[str, Any]:
        """Возвращает read-only сводку по Firefox и активной политике."""
        policy_paths = self._resolve_policy_paths()
        active_modes: List[str] = []
        for path in policy_paths:
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8-sig") as f:
                    data = json.load(f)
                proxy = data.get("policies", {}).get("Proxy") if isinstance(data, dict) else None
                if isinstance(proxy, dict) and proxy.get("Mode"):
                    active_modes.append(str(proxy["Mode"]))
            except (OSError, ValueError):
                continue
        profiles = inspect_firefox_profiles(self._profiles_root)
        conflicts: List[str] = []
        for prof in profiles:
            conflicts.extend(prof.get("conflicts", []))
        return {
            "installed": bool(policy_paths),
            "policy_paths": policy_paths,
            "policy_active": bool(active_modes),
            "policy_modes": sorted(set(active_modes)),
            "profiles_count": len(profiles),
            "profile_conflicts": sorted(set(conflicts)),
        }
