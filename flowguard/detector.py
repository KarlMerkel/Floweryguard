"""Модуль автоматического обнаружения сетевых ограничений (Auto-Detector).
Определяет ОБА типа сетевых ограничений:
1. Ограничение мобильного оператора при раздаче (тетеринг, TTL=128, Captive Portal, блокировка раздачи)
2. Белый список / Default-Deny (Leaky L7 Whitelist, Strict L3 Whitelist, Черный список РКН)
Строго стандартная библиотека Python, 100% автономно без внешних серверов и регистраций.
"""

import socket
import ssl
import time
import urllib.request
import urllib.parse
from typing import Dict, Any, Optional, Tuple
from flowguard.http_handler import is_acceptable_http_probe_status, parse_http_status_code
from flowguard.ttl_fix import TTLManager
from flowguard.logger import get_logger

logger = get_logger("Detector")

# Проверочные цели для белого списка
WHITELIST_SNI_CANDIDATES = ["gosuslugi.ru", "vk.com", "yandex.ru", "sberbank.ru"]
BLOCKED_TARGETS = [
    {"host": "www.youtube.com", "ip": "142.250.74.78", "port": 443},
    {"host": "discord.com", "ip": "162.159.137.232", "port": 443},
    {"host": "rutracker.org", "ip": "104.21.32.39", "port": 443},
]
PUBLIC_DNS = [("1.1.1.1", 53), ("8.8.8.8", 53), ("77.88.8.8", 53)]

# Операторские домены заглушек и перехватов тетеринга
OPERATOR_PORTAL_KEYWORDS = [
    "megafon", "mts.ru", "tele2", "t2.ru", "beeline", "yota.ru", "rt.ru",
    "tinkoff", "sbermobile", "tattelecom", "motiv", "kcell", "activ"
]
TETHERING_HTML_KEYWORDS = [
    "раздач", "тетеринг", "tether", "подключите опцию", "ограничение скорости",
    "закончился трафик", "пакет интернета", "пополните баланс", "платная раздача"
]


def check_port_open(ip: str, port: int, timeout: float = 2.0) -> bool:
    """Проверяет доступность TCP порта на удаленном IP (L3/L4 маршрутизация)."""
    s = None
    try:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        logger.debug(f"check_port_open({ip}:{port}) -> True")
        return True
    except Exception as e:
        logger.debug(f"check_port_open({ip}:{port}) -> False ({e})")
        return False
    finally:
        if s:
            try:
                s.close()
            except Exception as e:
                logger.debug(f"Ошибка закрытия сокета check_port_open: {e}")


def check_dns_udp(dns_ip: str, port: int = 53, timeout: float = 2.0) -> bool:
    """Проверяет доступность внешнего UDP/53 (работает ли базовый DNS во внешний мир)."""
    sock = None
    try:
        # DNS-запрос типа A для cloudflare.com
        packet = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        for part in ["cloudflare", "com"]:
            packet += bytes([len(part)]) + part.encode("ascii")
        packet += b"\x00\x00\x01\x00\x01"

        family = socket.AF_INET6 if ":" in dns_ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(packet, (dns_ip, port))
        data, _ = sock.recvfrom(512)
        is_ok = len(data) > 12 and data[0:2] == b"\x12\x34"
        logger.debug(f"check_dns_udp({dns_ip}:{port}) -> {is_ok}")
        return is_ok
    except Exception as e:
        logger.debug(f"check_dns_udp({dns_ip}:{port}) -> False ({e})")
        return False
    finally:
        if sock:
            try:
                sock.close()
            except Exception as e:
                logger.debug(f"Ошибка закрытия сокета check_dns_udp: {e}")


class RedirectionException(Exception):
    def __init__(self, location: str):
        self.location = location


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp:
            try:
                fp.close()
            except Exception as e:
                logger.debug(f"NoRedirectHandler fp.close exception: {e}")
        raise RedirectionException(newurl)


def check_tethering_interception(timeout: float = 2.5) -> Tuple[bool, str]:
    """Проверяет перехват трафика мобильным оператором (Captive Portal / редирект тетеринга).
    
    Возвращает (is_tethering_blocked, description).
    """
    probe_urls = [
        ("http://msftconnecttest.com/connecttest.txt", "Microsoft Connect Test"),
        ("http://detectportal.firefox.com/canonical.html", "canonical"),
        ("http://cp.cloudflare.com/generate_204", ""),
    ]

    for url, expected_text in probe_urls:
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
            )
            # Запрещаем авто-переходы, чтобы поймать HTTP 302 к оператору
            opener = urllib.request.build_opener(NoRedirectHandler)
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                redirect_url = resp.headers.get("Location", "")
                
                # Если произошел редирект на операторский шлюз
                for kw in OPERATOR_PORTAL_KEYWORDS:
                    if kw in redirect_url.lower():
                        logger.warning(f"Обнаружен редирект тетеринга на портал оператора: {redirect_url}")
                        return True, f"Редирект на портал оператора: {redirect_url}"

                # Читаем тело ответа
                body = resp.read().decode("utf-8", errors="ignore").lower()
                for kw in TETHERING_HTML_KEYWORDS:
                    if kw in body:
                        logger.warning(f"Страница оператора сообщает об ограничении раздачи: '{kw}'")
                        return True, f"Страница оператора сообщает об ограничении раздачи: '{kw}'"

                # Если ожидали текст, но получили что-то чужое
                if expected_text and expected_text.lower() not in body:
                    # Потенциальный перехват
                    if any(op in body for op in OPERATOR_PORTAL_KEYWORDS):
                        logger.warning("Обнаружен перехват HTTP порталом оператора")
                        return True, "Обнаружен перехват HTTP порталом оператора"

        except RedirectionException as re:
            loc = re.location.lower()
            for kw in OPERATOR_PORTAL_KEYWORDS:
                if kw in loc:
                    logger.warning(f"Перехват тетеринга: редирект на {re.location}")
                    return True, f"Перехват тетеринга: редирект на {re.location}"
            try:
                parsed_orig = urllib.parse.urlparse(url)
                parsed_loc = urllib.parse.urlparse(re.location)
                if parsed_loc.netloc and parsed_loc.netloc.lower() != parsed_orig.netloc.lower():
                    logger.warning(f"Перехват порталом оператора: {parsed_orig.netloc} -> {parsed_loc.netloc}")
                    return True, f"Перехват порталом оператора: редирект с {parsed_orig.netloc} на {parsed_loc.netloc}"
            except Exception as e:
                logger.debug(f"Ошибка парсинга URL редиректа: {e}")
        except Exception as e:
            logger.debug(f"Ошибка проверки probe URL '{url}': {e}")
            continue

    logger.debug("check_tethering_interception: перехват не обнаружен")
    return False, "Перехват HTTP-трафика оператором не обнаружен"


def check_sni_behavior(target_ip: str, blocked_host: str, whitelisted_host: str) -> Tuple[bool, bool]:
    """Проверяет реакцию DPI на заблокированный SNI против разрешенного SNI на одном IP.
    
    Возвращает (blocked_sni_passes, whitelisted_sni_passes)
    """
    def send_probe(sni_domain: str) -> bool:
        s = None
        try:
            family = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(2.5)
            s.connect((target_ip, 443))

            try:
                host_b = sni_domain.encode("idna")
            except Exception as e:
                logger.debug(f"IDNA encode error for '{sni_domain}': {e}")
                host_b = sni_domain.encode("ascii", errors="ignore")
            sni_ext = b"\x00\x00" + (len(host_b) + 5).to_bytes(2, "big")
            sni_ext += (len(host_b) + 3).to_bytes(2, "big") + b"\x00" + len(host_b).to_bytes(2, "big") + host_b
            exts = len(sni_ext).to_bytes(2, "big") + sni_ext

            ch_body = b"\x03\x03" + (b"\x42" * 32) + b"\x00" + b"\x00\x02\x00\x9c" + b"\x01\x00" + exts
            ch_msg = b"\x01" + (len(ch_body)).to_bytes(3, "big") + ch_body
            pkt = b"\x16\x03\x01" + (len(ch_msg)).to_bytes(2, "big") + ch_msg

            s.sendall(pkt)
            resp = s.recv(1024)
            # Если получен валидный ответ TLS (ServerHello 0x16 или Alert 0x15)
            is_valid = len(resp) > 0 and resp[0] in [0x15, 0x16]
            logger.debug(f"send_probe(sni='{sni_domain}') -> {is_valid}")
            return is_valid
        except Exception as e:
            logger.debug(f"send_probe(sni='{sni_domain}') exception: {e}")
            return False
        finally:
            if s:
                try:
                    s.close()
                except Exception as e:
                    logger.debug(f"send_probe s.close error: {e}")

    blocked_res = send_probe(blocked_host)
    white_res = send_probe(whitelisted_host)
    logger.debug(f"check_sni_behavior on {target_ip}: blocked={blocked_res}, whitelisted={white_res}")
    return blocked_res, white_res


def check_dns_poisoning(test_host: str = "www.youtube.com", timeout: float = 2.0) -> Tuple[bool, str]:
    """Проверяет отказ/отравление системного DNS (например, заглушки или NXDOMAIN от НСДИ)."""
    try:
        from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
        from flowguard.proxy import is_bogon_or_sinkhole_ip
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(socket.getaddrinfo, test_host, 443, socket.AF_INET, socket.SOCK_STREAM)
            try:
                infos = fut.result(timeout=timeout)
            except FuturesTimeout:
                return True, f"Системный DNS не ответил за {timeout:.1f} с для {test_host}"
        if not infos:
            return True, f"Системный DNS вернул пустой ответ для {test_host}"
        ips = [info[4][0] for info in infos if info and len(info) >= 5]
        if ips and all(is_bogon_or_sinkhole_ip(ip) for ip in ips):
            return True, f"Системный DNS вернул служебный адрес {ips[0]} для {test_host}"
        return False, f"Системный DNS разрешил {test_host} -> {ips[0]}"
    except OSError as exc:
        return True, f"Системный DNS не разрешил {test_host}: {exc}"


def check_https_http(
    host: str,
    ip: Optional[str] = None,
    path: str = "/",
    timeout: float = 2.5,
    read_limit: int = 32768,
) -> Dict[str, Any]:
    """Выполняет read-only HTTPS/HTTP-проверку: TCP, TLS, GET / HTTP/1.1, статус и 16KB stall."""
    result: Dict[str, Any] = {
        "ok": False,
        "tcp_connected": False,
        "tls_ok": False,
        "http_status": 0,
        "bytes_received": 0,
        "ttfb_ms": 0.0,
        "stall_16k": False,
        "error": "",
    }
    target_ip = ip or host
    t0 = time.perf_counter()
    s = None
    try:
        s = socket.create_connection((target_ip, 443), timeout=timeout)
        s.settimeout(timeout)
        result["tcp_connected"] = True
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(s, server_hostname=host) as tls:
            s = None
            result["tls_ok"] = True
            tls.settimeout(timeout)
            req = (
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
                f"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ).encode("ascii", errors="ignore")
            tls.sendall(req)
            received = 0
            head_buf = bytearray()
            while received < read_limit:
                try:
                    chunk = tls.recv(4096)
                except (socket.timeout, TimeoutError):
                    result["bytes_received"] = received
                    result["http_status"] = parse_http_status_code(bytes(head_buf))
                    if 10240 <= received <= 26624:
                        result["stall_16k"] = True
                        result["error"] = "stall_16k"
                    else:
                        result["error"] = f"read_timeout_{received}"
                    return result
                if not chunk:
                    break
                if result["ttfb_ms"] == 0.0:
                    result["ttfb_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                if len(head_buf) < 256:
                    head_buf.extend(chunk[:256 - len(head_buf)])
                received += len(chunk)
            result["bytes_received"] = received
            code = parse_http_status_code(bytes(head_buf))
            result["http_status"] = code
            if code <= 0:
                result["error"] = "invalid_http"
            elif not is_acceptable_http_probe_status(host, code):
                result["error"] = f"http_{code}"
            else:
                result["ok"] = True
            return result
    except Exception as exc:
        result["error"] = type(exc).__name__
        return result
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def check_16kb_stall(target_ip: str, host: str, timeout: float = 3.0) -> bool:
    """Аккуратная read-only HTTPS-проба обрыва передачи на ~10–26 КБ (TCP 16-20 silent-drop)."""
    return bool(check_https_http(host, ip=target_ip, timeout=timeout, read_limit=32768)["stall_16k"])


class NetworkDetector:
    """Комплексный авто-диагност сетевых ограничений и подбор профиля обхода."""

    def __init__(self):
        self.results: Dict[str, Any] = {}
        self.ttl_mgr = TTLManager()

    def run_full_diagnosis(self) -> Dict[str, Any]:
        """Проводит комплексное сканирование обоих типов ограничений."""
        logger.info("Запуск комплексного анализа сети (Тетеринг + Белые списки / DPI)...")
        print("\033[96m[*] Запуск комплексного анализа сети (Тетеринг + Белые списки / DPI)...\033[0m")

        # -------------------------------------------------------------
        # АНАЛИЗ 1: Ограничения тетеринга (раздачи с мобильного)
        # -------------------------------------------------------------
        curr_ttl_v4, _ = self.ttl_mgr.get_current_ttl()
        ttl_vulnerable = (curr_ttl_v4 != 65)
        self.results["ttl_v4_current"] = curr_ttl_v4 or 128
        self.results["ttl_vulnerable"] = ttl_vulnerable
        logger.info(f"Диагностика TTL: current={curr_ttl_v4}, vulnerable={ttl_vulnerable}")

        tether_blocked, tether_details = check_tethering_interception()
        self.results["tethering_blocked"] = tether_blocked
        self.results["tethering_details"] = tether_details
        logger.info(f"Диагностика перехвата тетеринга: {tether_blocked} ({tether_details})")

        # -------------------------------------------------------------
        # АНАЛИЗ 2: Доступность белого списка (HTTP/HTTPS)
        # -------------------------------------------------------------
        whitelisted_ok = False
        active_whitelisted_sni = "gosuslugi.ru"
        for sni in WHITELIST_SNI_CANDIDATES:
            try:
                ip = socket.gethostbyname(sni)
                wl_res = check_https_http(sni, ip=ip, timeout=2.0, read_limit=8192)
                if wl_res["ok"]:
                    whitelisted_ok = True
                    active_whitelisted_sni = sni
                    break
            except Exception as e:
                logger.debug(f"Ошибка проверки белого списка для '{sni}': {e}")
                continue
        self.results["whitelisted_accessible"] = whitelisted_ok
        self.results["active_whitelisted_sni"] = active_whitelisted_sni
        logger.info(f"Диагностика доступности белого списка (HTTP): {whitelisted_ok} (активный SNI={active_whitelisted_sni})")

        # -------------------------------------------------------------
        # АНАЛИЗ 3: Доступность внешнего интернета и L7 фильтрация (HTTP/HTTPS)
        # -------------------------------------------------------------
        dns_open = False
        for dns_ip, port in PUBLIC_DNS:
            if check_dns_udp(dns_ip, port):
                dns_open = True
                break
        self.results["dns_udp_53_open"] = dns_open
        logger.info(f"Диагностика внешнего DNS (UDP 53): {'ОТКРЫТ' if dns_open else 'ЗАКРЫТ'}")

        ip_reachable_count = 0
        http_reachable_count = 0
        stall_detected = False
        resolved_sample_ip = None
        for t in BLOCKED_TARGETS:
            target_ip = t["ip"]
            try:
                resolved = socket.gethostbyname(t["host"])
                if resolved:
                    target_ip = resolved
            except Exception as e:
                logger.debug(f"Ошибка DNS резолва {t['host']}: {e}")
            if resolved_sample_ip is None:
                resolved_sample_ip = target_ip
            res = check_https_http(t["host"], ip=target_ip, timeout=2.5, read_limit=32768)
            if res["tcp_connected"]:
                ip_reachable_count += 1
            if res["ok"]:
                http_reachable_count += 1
            if res["stall_16k"]:
                stall_detected = True
        self.results["ip_routing_open"] = (ip_reachable_count > 0)
        self.results["reachable_ips_ratio"] = f"{ip_reachable_count}/{len(BLOCKED_TARGETS)}"
        self.results["http_reachable_ratio"] = f"{http_reachable_count}/{len(BLOCKED_TARGETS)}"
        self.results["blocked_http_ok"] = (http_reachable_count > 0)
        self.results["stall_16kb_detected"] = stall_detected
        logger.info(
            f"Диагностика внешних целей: TCP={self.results['reachable_ips_ratio']}, "
            f"HTTP={self.results['http_reachable_ratio']}, stall_16k={stall_detected}"
        )

        dns_poisoned, dns_poison_info = check_dns_poisoning(BLOCKED_TARGETS[0]["host"])
        self.results["dns_poisoning"] = dns_poisoned
        self.results["dns_poisoning_details"] = dns_poison_info
        logger.info(f"Диагностика системного DNS/НСДИ: poisoned={dns_poisoned} ({dns_poison_info})")

        # Различение L7 белого списка и обычного blacklist DPI при открытом TCP и отказе HTTP
        sample = BLOCKED_TARGETS[0]
        probe_ip = resolved_sample_ip or sample["ip"]
        if ip_reachable_count > 0 and http_reachable_count == 0:
            blocked_ok, white_ok = check_sni_behavior(probe_ip, sample["host"], active_whitelisted_sni)
        else:
            blocked_ok = (http_reachable_count > 0)
            white_ok = whitelisted_ok
        self.results["blocked_sni_passes"] = blocked_ok
        self.results["whitelisted_sni_passes"] = white_ok
        logger.info(f"Диагностика L7 SNI/HTTP: blocked={blocked_ok}, whitelisted={white_ok}")

        # -------------------------------------------------------------
        # КЛАССИФИКАЦИЯ И ВЫБОР РЕЖИМА
        # -------------------------------------------------------------
        mode = "UNKNOWN"
        summary = ""
        profile_overrides: Dict[str, Any] = {}

        is_strict_whitelist = (not self.results["ip_routing_open"] and self.results["whitelisted_accessible"])
        is_leaky_whitelist = (self.results["ip_routing_open"] and white_ok and not blocked_ok)

        # Выбираем режим
        if is_strict_whitelist:
            mode = "STRICT_WHITELIST"
            summary = "Глухой белый список (внешние IP заблокированы маршрутизатором, открыты только ресурсы РФ)"
            profile_overrides = {
                "tls_record_frag": True,
                "tcp_split": True,
                "fix_ttl": True,
                "block_quic": False,
            }
        elif is_leaky_whitelist:
            mode = "LEAKY_L7_WHITELIST"
            summary = "Частичный белый список (IP открыт, DPI режет соединения с чужим SNI)"
            profile_overrides = {
                "tls_record_frag": True,
                "tcp_split": True,
                "fix_ttl": True,
                "block_quic": False,
            }
        elif tether_blocked or ttl_vulnerable:
            mode = "TETHERING_RESTRICTION"
            summary = "Ограничение мобильного тетеринга оператором (TTL / перехват трафика) + Blacklist DPI"
            profile_overrides = {
                "fix_ttl": True,
                "default_ttl": 65,
                "enable_timestamps": True,
                "block_quic": False,
                "tls_record_frag": True,
                "tcp_split": True,
            }
        elif not blocked_ok or stall_detected:
            mode = "BLACKLIST_DPI"
            summary = (
                "Обнаружен обрыв передачи 16 КБ stall на HTTP/HTTPS"
                if stall_detected and blocked_ok
                else "Стандартный черный список DPI (РКН / блокировка отдельных доменов: Discord, YouTube)"
            )
            profile_overrides = {
                "tls_record_frag": True,
                "tcp_split": True,
                "block_quic": False,
                "fix_ttl": True,
            }
        else:
            mode = "CLEAN_INTERNET"
            summary = "Прямых ограничений на проверенных ресурсах не обнаружено"
            profile_overrides = {
                "fix_ttl": True,
                "block_quic": False,
                "tls_record_frag": True,
            }

        self.results["detected_mode"] = mode
        self.results["summary"] = summary
        self.results["profile_overrides"] = profile_overrides
        logger.info(f"Диагностический вердикт: {mode} ({summary})")
        return self.results

    def print_report(self) -> None:
        """Печатает детальный цветной отчёт для пользователя."""
        if not self.results:
            self.run_full_diagnosis()

        mode = self.results.get("detected_mode", "UNKNOWN")
        summary = self.results.get("summary", "")
        ttl_val = self.results.get("ttl_v4_current", 128)
        ttl_vuln = self.results.get("ttl_vulnerable", False)
        tether_blocked = self.results.get("tethering_blocked", False)
        tether_details = self.results.get("tethering_details", "")
        dns_open = self.results.get("dns_udp_53_open", False)
        ip_open = self.results.get("ip_routing_open", False)
        sni_chosen = self.results.get("active_whitelisted_sni", "gosuslugi.ru")

        logger.info(f"Отчет детектора сети: mode={mode}, summary={summary}, ttl={ttl_val}, tethering={tether_blocked}")

        ttl_status = "\033[91mУЯЗВИМ (128 - палится раздача)\033[0m" if ttl_vuln else "\033[92mЗАЩИЩЁН (65)\033[0m"
        tether_status = f"\033[91mОБНАРУЖЕН ({tether_details})\033[0m" if tether_blocked else "\033[92mНЕТ ПЕРЕХВАТА\033[0m"
        ip_status = "\033[92mОТКРЫТА\033[0m" if ip_open else "\033[91mЗАБЛОКИРОВАНА\033[0m"
        dns_status = "\033[92mОТКРЫТ\033[0m" if dns_open else "\033[91mЗАКРЫТ\033[0m"

        print("\n\033[1;97m" + "═" * 70 + "\033[0m")
        print("\033[1;96m [РЕЗУЛЬТАТЫ АВТО-ДИАГНОСТИКИ СЕТИ (100% АВТОНОМНО)]\033[0m")
        print("\033[1;97m" + "─" * 70 + "\033[0m")
        print(f"  [1] Тетеринг / Раздача:")
        print(f"      * Системный TTL Windows:   {ttl_status}")
        print(f"      * Перехват оператора:      {tether_status}")
        print(f"  [2] Белый список vs Доступ в мир:")
        print(f"      * Внешняя IP маршрутизация: {ip_status}")
        print(f"      * HTTP-проверка целей:      \033[93m{self.results.get('http_reachable_ratio', '—')}\033[0m")
        stall_str = "\033[91mОБНАРУЖЕН\033[0m" if self.results.get("stall_16kb_detected") else "\033[92mНЕТ\033[0m"
        print(f"      * 16 КБ stall (HTTP):       {stall_str}")
        print(f"      * Внешний DNS (UDP 53):     {dns_status}")
        print(f"      * Активный белый SNI:       \033[92m{sni_chosen}\033[0m")
        print(f"  [3] Сетевой диагноз:           \033[1;93m{summary}\033[0m")

        print("\n\033[1;94m [АВТОМАТИЧЕСКИ АКТИВИРОВАННЫЙ ПРОФИЛЬ ОБХОДА]:\033[0m")
        if mode == "STRICT_WHITELIST":
            print("  \033[91m[!] Ограничение L3 (белый список): локальный прокси и WinDivert не обходят drop до SYN-ACK.\033[0m")
            print("     Требуется внешний relay/мост в разрешённом диапазоне IP.")
        elif mode == "LEAKY_L7_WHITELIST":
            print(f"  \033[92m-> Профиль: 'L7 SNI/Host Spoofing + TLS Record Frag'\033[0m")
            print(f"     (Спуфинг SNI под {sni_chosen} + разделение TLS записей)")
        elif mode == "TETHERING_RESTRICTION":
            print("  \033[92m-> Профиль: 'Tethering Mask (TTL 65) + ByeDPI Stream Desync'\033[0m")
            print("     (Фиксация TTL=65, RFC 1323 Timestamps, TCP Split, TLS Frag, WebRTC unblocked)")
        elif mode == "BLACKLIST_DPI":
            print("  \033[92m-> Профиль: 'DPI Desync Hybrid (Split + Frag + OOB)'\033[0m")
            print("     (Обход замедлений YouTube, Discord и блокировок РКН)")
        else:
            print("  \033[92m-> Профиль: 'Full Spectrum Adaptive'\033[0m")
        print("\033[1;97m" + "═" * 70 + "\033[0m\n")
