# Flowery 1.4.0 — Packet-first (winws2), автоподбор подсетей и Telegram WS Proxy

Крупное обновление поверх **1.3.2**.

## Что нового

### 1. Переход на Zapret 2 (`winws2.exe` + Lua)
- Пакетный движок [packet_engine.py](flowguard/packet_engine.py) переведён на `winws2.exe v1.0.2` (резервный `winws.exe v72.13` сохранён).
- TCP-профиль охватывает порты `80, 443, 2053, 2083, 2087, 2096, 8443` и нестандартные TLS-порты через `windivert_part.tls_anyport.txt`.
- Оркестратор `flowery_circular:fails=2:retrans=2` ([flowery-memory.lua](zapret_bin/lua/flowery-memory.lua)) разделяет подтверждённые стратегии между поддоменами внутри одной `/24`-подсети без перезапуска и без исключений для конкретных сайтов.
- Убран устаревший `badsum_injector.py` и исключён двойной десинк (proxy + winws2) в гибридном режиме.

### 2. Автоматический подбор `flowery-seeds.lua` при запуске
- Перед стартом `winws2.exe` приложение само экспортирует `flowery-seeds.lua` из `subnet_memory.json` либо один раз выполняет быстрый канареечный автосинтез (`run_live_winws2_synthesis`).
- Свежий пользовательский `flowery-seeds.lua` рядом с `Flowery.exe` имеет приоритет над встроенным.
- Доступен ручной запуск через `Flowery.exe --synthesize` и отключение через `FLOWERY_NO_AUTO_SYNTH=1`.

### 3. Discord Voice & L7-фильтры UDP
- L7-фильтры `windivert_part.discord_media.txt` и `windivert_part.stun.txt` работают по сигнатуре протокола на любом UDP-порту (IPv4+IPv6), без ручного списка портов.
- По умолчанию используется режим `blob` с `quic_initial_www_google_com.bin` для `discord_ip_discovery` и `stun.bin` для STUN (`repeats=6`, `--out-range=-n4`), без вмешательства в активные DTLS/SRTP/AV1 пакеты.
- Добавлена диагностика транспорта Discord Voice уровня 1 (`--test-voice`): Gateway WS Hello, TLS `discord.media:443/2053/2083/2087`, STUN UDP, целостность `ACTIVE_DISCORD_UDP.bin` и детекция CGNAT/ECMP-пулов NAT (`udp_ecmp`).

### 4. Встроенный Telegram WebSocket-прокси (аналог `Flowseal/tg-ws-proxy`)
- Чистая stdlib-реализация `flowguard/tg_ws_proxy.py`: локальный SOCKS5 (`127.0.0.1:1443`) → `wss://kws{dc}.web.telegram.org/apiws` (и `kws{dc}-1` для медиа) с полной проверкой TLS-сертификата и `Sec-WebSocket-Accept`, маскированием RFC 6455, `Ping/Pong`, сохранением хвоста после `HTTP 101` и откатом на прямой TCP.
- Порядок кандидатов: явный `[tg_ws_proxy] dc_ip` → DNS через `DNSRouter` → резервный официальный адрес DC2/DC4 (`149.154.167.220`) при сбое DNS → прямой TCP.
- Пункт меню **`20. Подключить Telegram`**, пункт **«Подключить Telegram (TG WS)»** в меню системного трея и флаг `--open-tg-proxy` открывают в Telegram окно подтверждения прокси (`tg://socks?server=127.0.0.1&port=1443`).
- Проверка эндпоинтов: `Flowery.exe --test-tg-ws`.

### 5. Прокси, калибровка и стабильность
- Улучшена обработка PQC/фрагментированного `ClientHello`, детекция `16 КБ stall`, выбор маршрутов по наблюдениям и `RouteHealth`.
- В двоичный комплект `prepare_release.py` теперь включается папка `zapret_bin/` целиком (раньше она отсутствовала в `collect_portable`).
- Актуализированы лицензии (`licenses/zapret2.txt`, `THIRD_PARTY.md`).

### 6. Поддержка Linux (`nfqws2` + `nftables`/`iptables` + `sysctl`)
- Добавлен системный модуль `flowguard/linux_backend.py` (изолированные таблицы `inet flowery_nfq` и `inet flowery_quic`, метка `--fwmark=0x40000000`, очередь `--qnum=200`, `sysctl` TTL с бэкапом и откатом, GNOME `gsettings` при наличии).
- `packet_engine.py` автоматически выбирает `nfqws2` на Linux и `winws2.exe` на Windows.
- Добавлены `start.sh`, `stop.sh` и CI-workflow `.github/workflows/build-linux.yml` (собирает `Flowery-v1.4.0-linux-x64.tar.gz` с официальным `nfqws2` из `bol-van/zapret2 v1.0.2`, проверенным по SHA-256).

## Установка и обновление

**Windows x64:**
1. Скачайте `Flowery-v1.4.0-windows-x64.zip` и распакуйте в отдельную папку.
2. Закройте прежний Flowery через `0` или `Ctrl+C` (при наличии остаточного `winws2.exe` завершите его).
3. Запустите `start.bat` от имени Администратора.

**Linux x64:**
1. Скачайте `Flowery-v1.4.0-linux-x64.tar.gz` и распакуйте (`tar -xzf Flowery-v1.4.0-linux-x64.tar.gz`).
2. Запустите `sudo ./start.sh` (остановка: `Ctrl+C`, аварийная очистка правил: `sudo ./stop.sh`).
3. Для системного HTTP/HTTPS прокси при необходимости задайте `HTTP_PROXY=http://127.0.0.1:8118` и `HTTPS_PROXY=http://127.0.0.1:8118` (на GNOME настраивается через `gsettings`).

Исходники: `Flowery-v1.4.0-source.zip`. Контрольные суммы: `SHA256SUMS.txt`.

## Честные ограничения

- Flowery не является VPN и не меняет внешний IP.
- Если провайдер/CGNAT/ECMP выборочно дропает или сажает в чёрную дыру отдельные 5-tuple UDP-потоки (например, часть соединений Discord Voice/Go Live после успешного рукопожатия), локальные фейки `winws2` не меняют выбор маршрута на узле провайдера.
- Для Telegram `DC1`, `DC3`, `DC5` на резервном адресе `149.154.167.220` сертификат не совпадает по имени (TLS-проверка не ослабляется); при необходимости их адреса задаются явно в `[tg_ws_proxy] dc_ip`.
- Встроенный TG WS-прокси проверен сквозным SOCKS5→WSS тестом до `kws2`/`kws4.web.telegram.org`, но полная проверка на живом аккаунте Telegram Desktop (чаты/медиа) остаётся за пользователем.
- Отдельные сайты могут отвечать антиботом/геоблокировкой (403/капча) или резаться на уровне L3 оператора.
