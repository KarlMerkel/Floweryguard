"""Модуль автоматической настройки системного прокси Windows (WinINet / Registry).
Позволяет всем браузерам и программам мгновенно направлять трафик через локальный прокси
без необходимости ручной настройки.
"""

import sys
if sys.platform == "win32":
    import winreg
else:
    winreg = None  # type: ignore[assignment]
import ctypes
from typing import Optional, Tuple

from flowguard.logger import get_logger

logger = get_logger("SystemProxy")

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37
MAX_WININET_PROXY_OVERRIDE_LEN = 2048


def refresh_system_proxy_settings() -> None:
    """Уведомляет подсистему WinINet о смене настроек прокси."""
    if sys.platform != "win32":
        return
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
        logger.debug("Настройки WinINet успешно обновлены")
    except Exception as e:
        logger.warning(f"Не удалось обновить WinINet настройки: {e}")
        print(f"[!] Не удалось обновить WinINet настройки: {e}")


def build_proxy_override(proxy_discord: bool = True, proxy_youtube: bool = True) -> str:
    """Формирует список исключений ProxyOverride в зависимости от режима.

    Приватные/loopback адреса (RFC 1918, <local>) всегда идут первыми, а общая длина
    ограничивается лимитом WinINet (MAX_WININET_PROXY_OVERRIDE_LEN), чтобы Windows
    никогда не обрезала критические локальные исключения.
    """
    overrides = [
        # Приватные адреса локальных сетей (RFC 1918) и loopback — всегда в начале.
        # IPv6 loopback обязан быть в квадратных скобках ([::1]): голый "::1" вызывает
        # ERROR_INVALID_PARAMETER (0x80070057) в Windows cryptnet/Schannel при проверке CRL/OCSP.
        "127.0.0.1", "127.*", "localhost", "[::1]", "<local>",
        "10.*", "192.168.*",
        "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.20.*", "172.21.*",
        "172.22.*", "172.23.*", "172.24.*", "172.25.*", "172.26.*", "172.27.*",
        "172.28.*", "172.29.*", "172.30.*", "172.31.*",
    ]

    # Если Discord НЕ проксируется через Flowery, исключаем его (отдаем в zapret)
    if not proxy_discord:
        overrides.extend([
            "*.discord.com", "*.discord.gg", "*.discord.media", "*.discordapp.com", "*.discordapp.net",
            "discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net",
            "*.discord.co", "*.discordcdn.com", "*.discord.dev", "*.discord.new", "*.discord.gift",
            "*.discord-activities.com", "*.discordactivities.com", "*.dis.gd",
            "discord.co", "discordcdn.com", "discord.dev", "discord.new", "discord.gift",
            "discord-activities.com", "discordactivities.com", "dis.gd"
        ])

    # Если YouTube НЕ проксируется через Flowery, исключаем его (отдаем в zapret)
    if not proxy_youtube:
        overrides.extend([
            "*.youtube.com", "youtube.com", "*.googlevideo.com", "googlevideo.com",
            "*.ytimg.com", "ytimg.com", "youtu.be"
        ])

    # Игровые платформы, Steam, Sony PlayStation, PlayFab и GameGuard (в обход прокси)
    overrides.extend([
        "*.steampowered.com", "steampowered.com",
        "*.steamcommunity.com", "steamcommunity.com",
        "*.steamcontent.com", "steamcontent.com",
        "*.steamstatic.com", "steamstatic.com",
        "*.steamserver.net", "steamserver.net",
        "*.steam-chat.com", "steam-chat.com",
        "*.steamgames.com", "steamgames.com",
        "*.steamusercontent.com", "steamusercontent.com",
        "*.valve.net", "valve.net",
        "*.valvesoftware.com", "valvesoftware.com",
        "*.playstation.com", "playstation.com",
        "*.playstation.net", "playstation.net",
        "*.playstationnetwork.com", "playstationnetwork.com",
        "*.sony.com", "sony.com",
        "*.sonyentertainmentnetwork.com", "sonyentertainmentnetwork.com",
        "*.playfabapi.com", "playfabapi.com",
        "*.playfab.com", "playfab.com",
        "*.playfab.net", "playfab.net",
        "*.trafficmanager.net", "trafficmanager.net",
        "*.arrowheadgs.com", "arrowheadgs.com",
        "*.helldivers2.dev", "helldivers2.dev",
        "*.nprotect.net", "nprotect.net",
        "*.nprotect.com", "nprotect.com",
        "*.inca.co.kr", "inca.co.kr",
        "*.gameguard.des", "gameguard.des",
        "*.gameguard.co.kr", "gameguard.co.kr",
        "*.battleye.com", "battleye.com",
        "*.easyanticheat.net", "easyanticheat.net",
        "*.epicgames.com", "epicgames.com",
        "*.epicgames.dev", "epicgames.dev",
        "*.ea.com", "ea.com",
        "*.ubisoft.com", "ubisoft.com",
        "*.riotgames.com", "riotgames.com",
        "*.battle.net", "battle.net",
    ])

    # Telegram (MTProto DC, Web, API - не блокируется, идет напрямую без прокси)
    overrides.extend([
        "*.telegram.org", "telegram.org",
        "*.t.me", "t.me",
        "*.telegra.ph", "telegra.ph",
        "*.tdesktop.com", "tdesktop.com",
        "149.154.*", "91.108.*"
    ])

    deduped = list(dict.fromkeys(entry.strip() for entry in overrides if entry and entry.strip()))
    joined = ";".join(deduped)
    if len(joined) > MAX_WININET_PROXY_OVERRIDE_LEN:
        original_len = len(joined)
        while deduped and len(";".join(deduped)) > MAX_WININET_PROXY_OVERRIDE_LEN:
            deduped.pop()
        joined = ";".join(deduped)
        logger.warning(
            "ProxyOverride превысил лимит WinINet (%d > %d симв.); усечён с конца до %d симв. (%d записей)",
            original_len, MAX_WININET_PROXY_OVERRIDE_LEN, len(joined), len(deduped),
        )
    return joined


class SystemProxyManager:
    """Управляет состоянием системного HTTP прокси Windows."""

    def __init__(self, proxy_address: str = "127.0.0.1:8118", proxy_override: Optional[str] = None):
        self.proxy_address = proxy_address
        self.proxy_override = proxy_override or build_proxy_override(proxy_discord=True, proxy_youtube=True)
        self.original_enable: Optional[int] = None
        self.original_server: Optional[str] = None
        self.original_override: Optional[str] = None
        self._is_active = False

    def get_current_settings(self) -> Tuple[int, str, str]:
        """Считывает текущие настройки прокси."""
        if sys.platform != "win32":
            try:
                from flowguard.linux_backend import get_linux_desktop_proxy
                en, srv, ovr = get_linux_desktop_proxy()
                return (1 if en else 0), srv, ovr
            except Exception:
                return 0, "", ""
        enable = 0
        server = ""
        override = ""
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_READ) as key:
                try:
                    enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except FileNotFoundError:
                    logger.debug("Значение ProxyEnable не найдено в реестре (используется 0)")
                except Exception as e:
                    logger.debug(f"Ошибка чтения ProxyEnable: {e}")
                try:
                    server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except FileNotFoundError:
                    logger.debug("Значение ProxyServer не найдено в реестре (пустая строка)")
                except Exception as e:
                    logger.debug(f"Ошибка чтения ProxyServer: {e}")
                try:
                    override, _ = winreg.QueryValueEx(key, "ProxyOverride")
                except FileNotFoundError:
                    logger.debug("Значение ProxyOverride не найдено в реестре (пустая строка)")
                except Exception as e:
                    logger.debug(f"Ошибка чтения ProxyOverride: {e}")
        except Exception as e:
            logger.error(f"Ошибка чтения настроек прокси: {e}")
            print(f"[!] Ошибка чтения настроек прокси: {e}")
        return enable, server, override

    def _matches_proxy_address(self, server: Optional[str]) -> bool:
        """Точное сравнение адреса прокси (исключает ложное совпадение 8118 и 81180)."""
        if not server or not self.proxy_address:
            return False
        target = self.proxy_address.strip().lower()
        for raw_part in str(server).split(";"):
            part = raw_part.strip()
            if not part:
                continue
            if "=" in part:
                _, part = part.split("=", 1)
            if part.strip().lower() == target:
                return True
        return False

    def is_stale_proxy_present(self) -> bool:
        """Проверяет, остались ли настройки прокси от предыдущего некорректно завершенного сеанса."""
        enable, server, _ = self.get_current_settings()
        if enable != 1 or not self._matches_proxy_address(server):
            return False
        # Проверяем, запущен ли реальный процесс прокси на этом адресе:порту
        try:
            import socket
            host, port_str = self.proxy_address.rsplit(":", 1)
            host = host.strip("[]")
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(0.2)
            res = s.connect_ex((host, int(port_str)))
            s.close()
            if res == 0:
                # Прокси активен и принимает соединения — он не брошен!
                return False
        except Exception as e:
            logger.debug(f"is_stale_proxy_present socket check error: {e}")
        logger.warning(f"Обнаружен зависший системный прокси: {server}")
        return True

    def registry_proxy_server(self) -> str:
        """Форматирует ProxyServer для реестра WinINet с явными схемами http/https.

        Без префиксов (голый host:port) WinINet применяет адрес ко всем протоколам,
        включая SOCKS, из-за чего Java/игры шлют SOCKS5 на HTTP-порт Flowery.
        """
        addr = (self.proxy_address or "").strip()
        if "=" in addr:
            return addr
        return f"http={addr};https={addr}"

    def enable(self) -> bool:
        """Включает системный прокси и перенаправляет трафик."""
        if sys.platform != "win32":
            try:
                from flowguard.linux_backend import set_linux_desktop_proxy
                host, port_s = self.proxy_address.rsplit(":", 1)
                if set_linux_desktop_proxy(host.strip("[]"), int(port_s)):
                    self._is_active = True
                    return True
            except Exception as e:
                logger.debug("Linux desktop proxy enable failed: %s", e)
            logger.info("Linux: задайте HTTP_PROXY/HTTPS_PROXY=http://%s", self.proxy_address)
            return False
        try:
            cur_enable, cur_server, cur_override = self.get_current_settings()

            # Защита от сохранения нашего же прокси как 'оригинального' при падении прошлой сессии
            if not self._is_active:
                if self._matches_proxy_address(cur_server):
                    self.original_enable = 0
                    self.original_server = None
                    self.original_override = None
                else:
                    self.original_enable = cur_enable
                    self.original_server = cur_server
                    self.original_override = cur_override

            proxy_server_value = self.registry_proxy_server()
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE) as key:
                # Записываем ProxyOverride и ProxyServer ДО включения ProxyEnable=1,
                # а при любой ошибке сразу откатываем реестр к исходному состоянию.
                winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, self.proxy_override)
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_server_value)
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)

            refresh_system_proxy_settings()
            self._is_active = True
            logger.info(f"Системный прокси Windows включен: {proxy_server_value}")
            return True
        except Exception as e:
            self._is_active = False
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE) as key:
                    prev_enable = self.original_enable if self.original_enable is not None else 0
                    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, prev_enable)
                    if self.original_server and not self._matches_proxy_address(self.original_server):
                        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, self.original_server)
                    else:
                        try:
                            winreg.DeleteValue(key, "ProxyServer")
                        except FileNotFoundError:
                            pass
                    if self.original_override:
                        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, self.original_override)
                    else:
                        try:
                            winreg.DeleteValue(key, "ProxyOverride")
                        except FileNotFoundError:
                            pass
                refresh_system_proxy_settings()
            except Exception as rollback_exc:
                logger.error(f"Не удалось откатить системный прокси после ошибки включения: {rollback_exc}")
            logger.error(f"Ошибка включения системного прокси: {e}")
            print(f"[!] Ошибка включения системного прокси: {e}")
            return False

    def ensure_active(self) -> bool:
        """Проверяет и восстанавливает активность системного прокси, если Windows или сторонний софт отключили его (например, при выходе из сна/гибернации)."""
        enable, server, override = self.get_current_settings()
        expected = self.registry_proxy_server().lower()
        if enable != 1 or not self._matches_proxy_address(server) or (server or "").strip().lower() != expected:
            logger.info("ensure_active: прокси был отключен или имел устаревший формат, повторное включение")
            return self.enable()
        # Даже если флаг в реестре стоит, освежаем кэш WinINet после пробуждения
        refresh_system_proxy_settings()
        return True

    def disable(self, force: bool = False) -> bool:
        """Отключает системный прокси и возвращает оригинальные настройки."""
        if not self._is_active and not force:
            return False
        if sys.platform != "win32":
            ok = False
            try:
                from flowguard.linux_backend import clear_linux_desktop_proxy
                ok = bool(clear_linux_desktop_proxy())
            except Exception as e:
                logger.warning("Linux desktop proxy disable failed: %s", e)
                ok = False
            if not ok:
                logger.warning("Не удалось отключить системный прокси Linux")
                return False
            self._is_active = False
            return True

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE) as key:
                prev_enable = self.original_enable if (self.original_enable is not None and not force) else 0
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, prev_enable)

                if self.original_server and not self._matches_proxy_address(self.original_server):
                    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, self.original_server)
                else:
                    try:
                        winreg.DeleteValue(key, "ProxyServer")
                    except FileNotFoundError:
                        logger.debug("ProxyServer уже отсутствует в реестре")
                    except Exception as e:
                        logger.debug(f"Ошибка удаления ProxyServer: {e}")

                if self.original_override:
                    winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, self.original_override)
                else:
                    try:
                        winreg.DeleteValue(key, "ProxyOverride")
                    except FileNotFoundError:
                        logger.debug("ProxyOverride уже отсутствует в реестре")
                    except Exception as e:
                        logger.debug(f"Ошибка удаления ProxyOverride: {e}")

            refresh_system_proxy_settings()
            self._is_active = False
            logger.info("Системный прокси Windows успешно отключен")
            return True
        except Exception as e:
            logger.error(f"Ошибка отключения системного прокси: {e}")
            print(f"[!] Ошибка отключения системного прокси: {e}")
            return False

    def force_cleanup(self) -> bool:
        """Принудительно сбрасывает настройки прокси, только если они принадлежат Flowery."""
        if sys.platform != "win32":
            return self.disable(force=True)
        try:
            access = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
            all_ok = True
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, access) as key:
                cur_enable = 0
                cur_server = None
                cur_override = None
                try:
                    cur_enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except (FileNotFoundError, KeyError):
                    pass
                try:
                    cur_server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except (FileNotFoundError, KeyError):
                    pass
                try:
                    cur_override, _ = winreg.QueryValueEx(key, "ProxyOverride")
                except (FileNotFoundError, KeyError):
                    pass

                server_is_ours = self._matches_proxy_address(cur_server)
                override_is_ours = bool(
                    cur_override and any(m in str(cur_override).lower() for m in ("<local>", "msftconnecttest.com", "msftncsi.com"))
                )
                # Не отключаем сторонний системный прокси пользователя (VPN, корпоративный прокси и др.).
                if cur_server and not server_is_ours:
                    logger.warning(f"force_cleanup: обнаружен сторонний прокси '{cur_server}' — оставлен без изменений")
                    self._is_active = False
                    return False

                if cur_enable or server_is_ours:
                    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)

                if server_is_ours:
                    try:
                        winreg.DeleteValue(key, "ProxyServer")
                    except FileNotFoundError:
                        logger.debug("force_cleanup: ProxyServer уже отсутствует в реестре")
                    except Exception as e:
                        logger.error(f"force_cleanup: ошибка удаления ProxyServer: {e}")
                        all_ok = False

                if server_is_ours or (not cur_server and override_is_ours):
                    try:
                        winreg.DeleteValue(key, "ProxyOverride")
                    except FileNotFoundError:
                        logger.debug("force_cleanup: ProxyOverride уже отсутствует в реестре")
                    except Exception as e:
                        logger.error(f"force_cleanup: ошибка удаления ProxyOverride: {e}")
                        all_ok = False

            refresh_system_proxy_settings()
            if all_ok:
                self._is_active = False
                logger.info("Принудительный сброс настроек системного прокси выполнен успешно")
            return all_ok
        except Exception as e:
            logger.error(f"Ошибка принудительного сброса прокси: {e}")
            print(f"[!] Ошибка принудительного сброса прокси: {e}")
            return False
