# Flowery (Glue) 1.4.3

Flowery — инструмент для **Windows x64 и Linux x64**, который помогает открывать сайты и сервисы при ограничениях DPI или мобильного тетеринга. Объединяет пакетный движок **Zapret 2** (`winws2.exe` / `nfqws2` + Lua), автономный **`AutoGuardian` (`/24`)**, локальный HTTP/HTTPS-прокси с DoH и встроенный **Telegram WebSocket-прокси**.

**Текущая версия в разработке: `1.4.3`** · **Последний опубликованный выпуск: [Flowery 1.4.2](https://github.com/KarlMerkel/Floweryguard/releases/tag/v1.4.2)** · [Все выпуски](https://github.com/KarlMerkel/Floweryguard/releases)

## Что нового в 1.4.3 (надёжность и безопасность системы)

- **Безопасный откат Windows/Linux/Firefox:** атомарный откат при ошибке `system_proxy.enable()`, защита сторонних прокси в `force_cleanup()` и `stop.bat`, сохранение `firefox_policies_backup.json` до записи `policies.json`, откат DNS строго по снимку, честный статус Linux `disable()`.
- **Надёжный запуск и коды выхода:** `start_services()` откатывает состояние и не включает системный прокси при занятом порту или провале самопроверки; `reset_system()` и `start.bat` / `stop.bat` возвращают реальный код ошибки.
- **Изоляция тестов:** `PID_FILE` / `STDERR_LOG_FILE` учитывают `FLOWERY_HOME`; тесты не трогают общий `%TEMP%\flowery_winws.pid`.
- **Честная диагностика и конфиг:** HTTP `200` с пустым телом — ошибка; проверка формата UDP IP Discovery и различение ошибок сокета; защита повреждённого `network_profiles.json` и безопасная остановка монитора сети; секционные переопределения `(section, key)` в `config.py`.
- **Улучшенный `winws2`/`AutoGuardian`:** слот `8` (`fakedsplit`), приоритет слота `3`, передача `silent_drop` при ротации IP, до 3 попыток `direct` на `silent_drop`, быстрый выход из неподтверждённого слота (`unproven_retry_sec = 25 с`).

## Что было в 1.4.2 (багфикс)

- **Точный `AutoGuardian` по `winws2` hostlist:** наблюдение ограничено `winws2_hostlist.txt` + `winws2_auto_hostlist.txt` (с учётом `exclude.txt`) по границам имени домена; `winws2_hostlist.txt` создаётся лениво при реальном запуске движка.
- **Надёжный `reload_seeds()` и `PowerWatchdog`:** общий `RLock`, ожидание завершения `winws2.exe` перед перезапуском, `try/except` в цикле мониторинга, защита от ложного срабатывания во время `_reloading`, сброс счётчика перезапусков после `600 с` стабильной работы.
- **Fallback при падении `winws2` и тихий `SelfCheck`:** мгновенное переключение заблокированных доменов с `direct` на `combo_tlsrec_tcpsplit` при недоступности `winws2 TCP` (без порчи `strategy_scores.json`); локальная самопроверка не пишет ложный `WARNING`.
- **HTTP/HTTPS-пробы и калибровка:** `calibration.py`, `detector.py`, `strategy_synthesizer.py` и `tester.py` проверяют реальный HTTP-статус, `64 КБ` чтения и `HTTP 16KB stall` (`--in-range=-s16384`).
- **Автонастройка Mozilla Firefox без ручного вмешательства:** при запуске Flowery обратимо применяет официальный `policies.json` (`Proxy.Mode = "system"` на Windows / GNOME, `manual` на Linux без GNOME), не трогая `prefs.js`, и полностью откатывает его при выходе и `--clean` (`[proxy] auto_configure_firefox = true`).
- **Улучшенная ротация `winws2`/`nfqws2` и `RouteRecovery`:** добавлен 7-й слот `hostfakesplit:tcp_ts`, увеличена параллельность `ProbeScheduler(max_active=4)`, исправлен переход с `"direct"` в `_continue_tls_selection()` и запись реального `getpeername()[0]` вместо строки домена.

Подробные заметки и честные ограничения — в [RELEASE_NOTES.md](packaging/RELEASE_NOTES.md).

## Установка

### Windows x64

1. Скачайте **`Flowery-v1.4.2-windows-x64.zip`** со страницы [выпуска 1.4.2](https://github.com/KarlMerkel/Floweryguard/releases/tag/v1.4.2).
2. Распакуйте в отдельную папку, доступную для записи (папка `zapret_bin/` должна оставаться рядом с `Flowery.exe`).
3. Запустите `start.bat` и подтвердите запрос прав администратора.
4. Для штатного выхода используйте пункт `0` или `Ctrl+C` — приложение остановит `winws2.exe` и восстановит системные настройки.

### Linux x64

1. Скачайте **`Flowery-v1.4.2-linux-x64.tar.gz`** со страницы [выпуска 1.4.2](https://github.com/KarlMerkel/Floweryguard/releases/tag/v1.4.2).
2. Распакуйте и запустите от имени root:

```bash
tar -xzf Flowery-v1.4.2-linux-x64.tar.gz
cd Flowery-v1.4.2-linux-x64
sudo ./start.sh
```

Для остановки нажмите `Ctrl+C`; аварийная очистка таблиц `nftables`/`iptables` и `nfqws2` — `sudo ./stop.sh`. Если рабочий стол не на GNOME, укажите прокси вручную: `HTTP_PROXY=http://127.0.0.1:8118 HTTPS_PROXY=http://127.0.0.1:8118`.

Для запуска готовых комплектов Python не нужен. При запуске из исходников требуется **Python 3.8+** (строго стандартная библиотека, без `pip`-зависимостей).

## Как это работает

- **Локальный HTTP/HTTPS CONNECT-прокси:** `127.0.0.1:8118` (системный прокси на Windows, `gsettings` или env на Linux) с DoH-роутером и адаптивным выбором маршрутов.
- **Пакетный уровень (Zapret 2):** `winws2.exe` + WinDivert на Windows и `nfqws2` + `NFQUEUE` на Linux. TCP-порты `80, 443, 2053, 2083, 2087, 2096, 8443` + L7-фильтр `tls_anyport.txt`, UDP L7-фильтры `discord_ip_discovery` и `stun`.
- **Telegram WebSocket-прокси:** локальный SOCKS5 `127.0.0.1:1443` (`tg://socks?server=127.0.0.1&port=1443`). При необходимости переопределение адресов DC задаётся в `config.ini` → `[tg_ws_proxy] dc_ip = 2:149.154.167.220,4:149.154.167.220`.
- **Профили и настройки:** `config.ini` и `network_profiles.json` (`tethering`, `home_wifi`, `strict_whitelist`, `clean_gaming`). Ручные настройки имеют приоритет над профилем. Пользовательский `hosts.txt` действует только при `[targets] use_hosts_file = true`.

## Ограничения

- Flowery не является VPN и не меняет внешний IP-адрес.
- Если провайдер/CGNAT/ECMP выборочно дропает отдельные 5-tuple UDP-потоки (например, часть соединений Discord Voice/Go Live после рукопожатия), локальные фейки `winws2`/`nfqws2` не меняют выбор маршрута на узле провайдера.
- Для Telegram `DC1`, `DC3`, `DC5` на резервном адресе `149.154.167.220` сертификат не совпадает по имени (проверка TLS не ослабляется); при необходимости адреса задаются явно в `[tg_ws_proxy] dc_ip`.
- Отказы по региону, антибот-проверке, HTTP 403 или L3-блокировке оператора не всегда устраняются локальным прокси.
- Настройка DNS, TTL, брандмауэра и WinDivert/`NFQUEUE` требует прав администратора (`root`).

## Запуск из исходников и команды

```bash
git clone https://github.com/KarlMerkel/Floweryguard.git
cd Floweryguard
git checkout v1.4.2
python3 flowguard/main.py
```

Основные флаги:

```bash
python3 flowguard/main.py --help
python3 flowguard/main.py --all --profile tethering
python3 flowguard/main.py --status
python3 flowguard/main.py --detect
python3 flowguard/main.py --test
python3 flowguard/main.py --test-voice
python3 flowguard/main.py --test-tg-ws
python3 flowguard/main.py --open-tg-proxy
python3 flowguard/main.py --synthesize
python3 flowguard/main.py --calibrate quick
python3 flowguard/main.py --clean
```

## Сборка и тесты

```powershell
# Автономные тесты (внешние пакеты не нужны)
python tests/run.py

# Сборка портативного Windows EXE
python -m pip install PyInstaller==6.22.3
python build_local.py

# Подготовка и проверка ZIP-архивов
python prepare_release.py --exe dist/Flowery-v1.4.2-portable/Flowery.exe
```

Сборка Linux x64 выполняется автоматически через [.github/workflows/build-linux.yml](.github/workflows/build-linux.yml) на `ubuntu-latest`.

## Проверка загрузки

Сверяйте SHA-256 архивов с `SHA256SUMS.txt` и `Flowery-v1.4.2-linux-x64.tar.gz.sha256` на странице выпуска:

```powershell
Get-FileHash .\Flowery-v1.4.2-windows-x64.zip -Algorithm SHA256
```

```bash
sha256sum -c Flowery-v1.4.2-linux-x64.tar.gz.sha256
```

Загружайте программу только из [официального репозитория](https://github.com/KarlMerkel/Floweryguard).

## Сообщить о проблеме

Если сайт, Discord или Telegram не работает, создайте [отчёт о сбое](https://github.com/KarlMerkel/Floweryguard/issues/new?template=connection-problem.md), указав версию, ОС, оператора, профиль и время ошибки.

## Лицензия

Код Flowery распространяется по лицензии [MIT](LICENSE). Сведения о сторонних компонентах (`zapret2`/`winws2`/`nfqws2`, `WinDivert`, `Cygwin`, `Python`, `PyInstaller`) и тексты лицензий находятся в [packaging/THIRD_PARTY.md](packaging/THIRD_PARTY.md) и `packaging/licenses/`.
