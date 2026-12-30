# Flowery (Glue) 1.4.3 — Windows x64

Python для запуска этого комплекта не нужен.

1. Распакуйте ZIP в отдельную доступную для записи папку.
2. Завершите предыдущий Flowery через пункт `0` или `Ctrl+C` (при необходимости закройте старый `winws2.exe`).
3. Запустите `start.bat`, подтвердите запрос прав администратора и выберите запуск службы в меню.
4. Для завершения используйте пункт `0` или `Ctrl+C`: приложение останавливает помощник и восстанавливает применённые настройки.

## Основные возможности

- Локальный HTTP/HTTPS CONNECT-прокси: `127.0.0.1:8118` (настраивается через системный прокси Windows).
- Пакетный движок **Zapret 2 (`winws2.exe` + Lua)**:
  - TCP `80, 443, 2053, 2083, 2087, 2096, 8443` + L7-фильтр `tls_anyport.txt`, ограниченный `--hostlist` + `--hostlist-auto` (и опциональным `exclude.txt`), оркестратор `flowery_circular:fails=2:retrans=2:inseq=16384` и **8 слотов** (включая безфейковый `seqovl=681`, `hostfakesplit:tcp_ts` и `fakedsplit`).
  - Автономный **`AutoGuardian` (`/24`)**: сам отслеживает деградации подсетей, переводит их на безфейковые слоты (`3 → 2 → 6 → 4`), затем `7 → 8 → 5`, обновляет `flowery-seeds.lua` (включая глобальный `FLOWERY_DEFAULT_STRATEGY`) и мягко перезапускает управляемый `winws2.exe` без ручного вмешательства.
  - Автоматическая генерация `flowery-seeds.lua` (память `/24`-подсетей) при холодном запуске без ручных флагов.
  - Динамические L7-фильтры UDP для Discord IP Discovery и STUN без привязки к портам (`quic_initial` + `stun.bin`, `repeats=6`, `--out-range=-n4`), без модификации пакетов DTLS/SRTP/AV1.
- Встроенный **Telegram WebSocket-прокси** (аналог `Flowseal/tg-ws-proxy`, чистый stdlib):
  - Локальный SOCKS5 на `127.0.0.1:1443` → `wss://kws{dc}.web.telegram.org/apiws` с полной проверкой TLS и `Sec-WebSocket-Accept`.
  - Пункт меню **`20. Подключить Telegram`**, пункт **«Подключить Telegram (TG WS)»** в меню трея и флаг `--open-tg-proxy` открывают окно подключения в Telegram (`tg://socks?server=127.0.0.1&port=1443`), где остаётся нажать «Подключить прокси».
  - Ручное переопределение адресов DC при необходимости: секция `[tg_ws_proxy] dc_ip = 2:149.154.167.220,4:149.154.167.220` в `config.ini`.
- Диагностика:
  - `Flowery.exe --test-voice` — транспортная проверка Discord Voice уровня 1 (Gateway WS Hello, TLS `discord.media`, STUN UDP, детекция CGNAT/ECMP).
  - `Flowery.exe --test-tg-ws` — проверка Telegram WebSocket `kws2`/`kws4`.
  - `Flowery.exe --synthesize` — ручной перезапуск автосинтеза слотов `winws2`.
  - Пункт **19** открывает живой журнал в отдельном окне.

## Важно

- Flowery не является VPN и не меняет внешний IP.
- Рядом с `Flowery.exe` должна оставаться папка `zapret_bin/` из архива (нужна для `winws2.exe`, Lua-скриптов и WinDivert-фильтров).
- Настройки находятся в `config.ini`; профили — в `network_profiles.json`. Пользовательский `hosts.txt` действует только при `[targets] use_hosts_file = true`.
- Журналы находятся в папке `Flowery/logs` внутри системных «Документов».
- Известные ограничения и результаты проверок перечислены в `RELEASE_NOTES.md`. Контрольные суммы — в `SHA256SUMS.txt`, сведения о сборке — в `BUILD_INFO.json`, состав архива — в `manifest.json`, лицензии — в `LICENSE`, `THIRD_PARTY.md` и `licenses/`.
