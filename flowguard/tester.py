"""Модуль тестирования доступности ресурсов и проверки обхода блокировок.
"""

import socket
import sys
import time
import urllib.request
from typing import List, Dict, Any

from flowguard.http_handler import is_acceptable_http_probe_status
from flowguard.logger import get_logger

logger = get_logger("Tester")

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception as e:
        logger.debug(f"stdout.reconfigure exception: {e}")

TEST_TARGETS = [
    {"name": "Discord Web", "host": "discord.com", "port": 443},
    {"name": "Discord Gateway", "host": "gateway.discord.gg", "port": 443},
    {"name": "Discord CDN", "host": "cdn.discordapp.com", "port": 443},
    {"name": "Discord Voice", "host": "discord.media", "port": 443},
    {"name": "Discord Voice RTC", "host": "latency.discord.media", "port": 443},
    {"name": "Discord Status", "host": "status.discord.com", "port": 443},
    {"name": "YouTube", "host": "www.youtube.com", "port": 443},
    {"name": "YouTube Media", "host": "i.ytimg.com", "port": 443},
    {"name": "Twitter / X", "host": "x.com", "port": 443},
    {"name": "Rutracker", "host": "rutracker.org", "port": 443},
    {"name": "Cloudflare DNS", "host": "one.one.one.one", "port": 443},
    {"name": "NTC Party", "host": "ntc.party", "port": 443},
]


def test_proxy_connection(proxy_host: str = "127.0.0.1", proxy_port: int = 8118) -> List[Dict[str, Any]]:
    """Проверяет доступность тестовых сайтов через локальный прокси."""
    results = []
    proxy_url = f"http://{proxy_host}:{proxy_port}"
    import ssl
    ssl_ctx = ssl.create_default_context()
    proxy_handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    https_handler = urllib.request.HTTPSHandler(context=ssl_ctx)
    opener = urllib.request.build_opener(proxy_handler, https_handler)

    logger.info(f"Запуск проверки доступности ресурсов через {proxy_url}")
    print(f"\033[96m[*] Запуск проверки доступности ресурсов через {proxy_url}...\033[0m\n")

    for target in TEST_TARGETS:
        name = target["name"]
        host = target["host"]
        url = f"https://{host}"
        start_time = time.time()

        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
            )
            with opener.open(req, timeout=10) as resp:
                # Заголовки HTTP 200 приходят и при зависании после первых килобайт.
                # Читаем до 64 КиБ или конца тела; таймаут считается ошибкой загрузки.
                body = resp.read(65536)
                bytes_received = len(body) if isinstance(body, (bytes, bytearray)) else 0
                size_str = f"{bytes_received // 1024} КБ" if bytes_received >= 1024 else f"{bytes_received} Б"
                elapsed = int((time.time() - start_time) * 1000)
                code = resp.getcode()
                if code == 200 and bytes_received == 0:
                    print(f"  [\033[91m-\033[0m] {name:<20} ({host:<22}) -> \033[91mHTTP 200 (пустой ответ)\033[0m ({elapsed} мс)")
                    logger.warning(f"Тест {name} ({host}): HTTP 200 с пустым телом ({elapsed}мс)")
                    results.append({"name": name, "host": host, "status": False, "latency": elapsed, "code": code, "bytes_received": 0, "error": "empty_body"})
                else:
                    print(f"  [\033[92m+\033[0m] {name:<20} ({host:<22}) -> \033[92mHTTP {code}\033[0m ({size_str}, {elapsed} мс)")
                    logger.info(f"Тест {name} ({host}): HTTP {code} ({size_str}, {elapsed}мс)")
                    results.append({"name": name, "host": host, "status": True, "latency": elapsed, "code": code, "bytes_received": bytes_received})
        except urllib.error.HTTPError as he:
            bytes_received = 0
            try:
                if getattr(he, "fp", None) is not None and hasattr(he, "read"):
                    body = he.read(65536)
                    bytes_received = len(body) if isinstance(body, (bytes, bytearray)) else 0
            except (socket.timeout, TimeoutError) as te:
                elapsed = int((time.time() - start_time) * 1000)
                print(f"  [\033[91m-\033[0m] {name:<20} ({host:<22}) -> \033[91mТаймаут\033[0m ({elapsed} мс)")
                logger.warning(f"Тест {name} ({host}): таймаут чтения тела HTTP {he.code} — {te} ({elapsed}мс)")
                results.append({"name": name, "host": host, "status": False, "latency": elapsed, "code": he.code, "error": str(te)})
                continue
            except Exception as read_exc:
                logger.debug(f"Тест {name} ({host}): ошибка чтения тела HTTP {he.code}: {read_exc}")
            elapsed = int((time.time() - start_time) * 1000)
            code = he.code
            size_str = f"{bytes_received // 1024} КБ" if bytes_received >= 1024 else f"{bytes_received} Б"
            is_ok = is_acceptable_http_probe_status(host, code)
            if is_ok:
                print(f"  [\033[92m+\033[0m] {name:<20} ({host:<22}) -> \033[92mHTTP {code}\033[0m ({size_str}, {elapsed} мс)")
                logger.info(f"Тест {name} ({host}): HTTP {code} ({size_str}, {elapsed}мс)")
                results.append({"name": name, "host": host, "status": True, "latency": elapsed, "code": code, "bytes_received": bytes_received})
            else:
                print(f"  [\033[91m-\033[0m] {name:<20} ({host:<22}) -> \033[91mHTTP {code}\033[0m ({size_str}, {elapsed} мс)")
                logger.warning(f"Тест {name} ({host}): HTTP {code} ({size_str}, {elapsed}мс)")
                results.append({"name": name, "host": host, "status": False, "latency": elapsed, "code": code, "bytes_received": bytes_received})
        except Exception as e:
            elapsed = int((time.time() - start_time) * 1000)
            err_msg = str(e)
            if "timed out" in err_msg.lower():
                err_display = "Таймаут"
            elif "refused" in err_msg.lower():
                err_display = "Отказ соединения"
            else:
                err_display = "Ошибка"
            print(f"  [\033[91m-\033[0m] {name:<20} ({host:<22}) -> \033[91m{err_display}\033[0m ({elapsed} мс)")
            logger.warning(f"Тест {name} ({host}): {err_display} — {err_msg} ({elapsed}мс)")
            if host == "www.youtube.com":
                print(f"      \033[93m-> Для YouTube убедитесь, что proxy_youtube = true в config.ini\033[0m")
            results.append({"name": name, "host": host, "status": False, "latency": elapsed, "error": err_msg})

    # Проверка Discord Voice UDP WebRTC (IP Discovery)
    print("\033[96m[*] Проверка голосового транспорта Discord (UDP WebRTC)...\033[0m")
    import struct
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.settimeout(2.0)
    expected_ssrc = 181451
    packet = struct.pack('>HHI64sH', 1, 70, expected_ssrc, b'', 0)
    test_rtc_ip = "35.217.11.71"
    test_rtc_port = 50007
    udp_ok = False
    udp_error_code = ""
    udp_error_label = ""
    udp_error_detail = ""
    try:
        udp_start = time.time()
        udp_sock.sendto(packet, (test_rtc_ip, test_rtc_port))
        resp, _ = udp_sock.recvfrom(1024)
        udp_elapsed = int((time.time() - udp_start) * 1000)
        valid_discovery = False
        if len(resp) >= 74:
            msg_type, msg_len, resp_ssrc, raw_ip, resp_port = struct.unpack('>HHI64sH', resp[:74])
            ip_text = raw_ip.split(b'\x00', 1)[0].decode('ascii', errors='ignore')
            try:
                socket.inet_aton(ip_text)
                ip_ok = bool(ip_text)
            except OSError:
                ip_ok = False
            valid_discovery = (
                msg_type == 2
                and msg_len == 70
                and resp_ssrc == expected_ssrc
                and ip_ok
                and 1 <= resp_port <= 65535
            )
        if valid_discovery:
            udp_ok = True
            print(f"  [\033[92m+\033[0m] {'Discord Voice UDP':<20} ({test_rtc_ip}:{test_rtc_port:<17}) -> \033[92mOK (WebRTC активен)\033[0m ({udp_elapsed} мс)")
            logger.info(f"Тест Discord Voice UDP ({test_rtc_ip}:{test_rtc_port}): OK ({udp_elapsed}мс)")
            results.append({"name": "Discord Voice UDP", "host": test_rtc_ip, "status": True, "latency": udp_elapsed})
        else:
            udp_error_code = "invalid_response"
            udp_error_label = "Некорректный ответ UDP"
            udp_error_detail = f"Получено {len(resp)} Б, не является валидным ответом IP Discovery"
    except (socket.timeout, TimeoutError) as e:
        logger.debug(f"Discord Voice UDP test timeout: {e}")
        udp_error_code = "timeout"
        udp_error_label = "Таймаут UDP (нет ответа)"
        udp_error_detail = str(e) or "timeout"
    except OSError as e:
        logger.debug(f"Discord Voice UDP test OSError: {e}")
        winerr = getattr(e, "winerror", None)
        if winerr in (10051, 10065) or "unreachable" in str(e).lower():
            udp_error_code = "network_unreachable"
            udp_error_label = "Сеть/маршрут UDP недоступны"
        elif winerr == 10013 or isinstance(e, PermissionError):
            udp_error_code = "permission_denied"
            udp_error_label = "Отправка UDP запрещена системой/брандмауэром"
        elif winerr == 10054 or isinstance(e, ConnectionResetError):
            udp_error_code = "connection_reset"
            udp_error_label = "Сброс UDP (ICMP Port Unreachable / RST)"
        else:
            udp_error_code = "os_error"
            udp_error_label = f"Ошибка сокета UDP ({type(e).__name__})"
        udp_error_detail = str(e)
    except Exception as e:
        logger.debug(f"Discord Voice UDP test exception: {e}")
        udp_error_code = "error"
        udp_error_label = f"Ошибка UDP ({type(e).__name__})"
        udp_error_detail = str(e)
    finally:
        try:
            udp_sock.close()
        except Exception as e:
            logger.debug(f"udp_sock.close exception: {e}")

    if not udp_ok:
        print(f"  [\033[93m!\033[0m] {'Discord Voice UDP':<20} ({test_rtc_ip}:{test_rtc_port:<17}) -> \033[93m{udp_error_label}\033[0m")
        if udp_error_code == "timeout":
            print("      \033[90m-> Нет ответа (возможна блокировка UDP или недоступность узла); проверьте запуск от имени Администратора\033[0m")
        logger.warning(f"Тест Discord Voice UDP ({test_rtc_ip}:{test_rtc_port}): {udp_error_label} ({udp_error_detail})")
        results.append({"name": "Discord Voice UDP", "host": test_rtc_ip, "status": False, "error": udp_error_code or "udp_error", "detail": udp_error_detail})

    print()
    return results


if __name__ == "__main__":
    test_proxy_connection()
