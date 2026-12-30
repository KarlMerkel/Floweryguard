# Flowery 1.4.3 — Безопасное восстановление системы, изоляция тестов и честная диагностика

Багфикс-релиз поверх **1.4.2** по итогам технического аудита надёжности, восстановления настроек и изоляции тестов.

## Что исправлено в 1.4.3

### 1. Изоляция тестов и PID-файла
- [packet_engine.py](flowguard/packet_engine.py): `get_pid_file()` и `get_stderr_log_file()` учитывают `FLOWERY_HOME` (по аналогии с `dns_config.py`), а тесты больше не создают и не удаляют общий `%TEMP%\flowery_winws.pid`.
- В `winws2.exe --dry-run` тестах `OSError` с `WinError 740` (требуется повышение прав) корректно обрабатывается как `skipTest`.

### 2. Безопасный откат системного прокси, DNS, Firefox и `stop.bat`
- [system_proxy.py](flowguard/system_proxy.py): `enable()` записывает `ProxyOverride` и `ProxyServer` до `ProxyEnable=1` и при любом сбое записи реестра откатывает значения к исходным (оставляя `_is_active=False`). `force_cleanup()` не отключает сторонний прокси пользователя, а Linux `disable()` возвращает `False` при ошибке `clear_linux_desktop_proxy()`.
- [firefox_helper.py](flowguard/firefox_helper.py): резервная копия `firefox_policies_backup.json` сохраняется **до** записи `policies.json`; при ошибке сохранения бэкапа политика Firefox не меняется, а при ошибке записи `policies.json` запись в бэкапе откатывается.
- [dns_config.py](flowguard/dns_config.py): `restore_dns()` восстанавливает только адаптеры из `flowery_dns_backup.json`, не сбрасывая неотслеживаемый статический DNS пользователя в DHCP; проверяет актуальные IPv4-интерфейсы через локаленезависимый `netsh interface ipv4 show interfaces`, логирует ответ `netsh` при ошибке и автоматически очищает из `flowery_dns_backup.json` удалённые из системы адаптеры.
- [main.py](flowguard/main.py): при сбое отката DNS на существующем адаптере `start_services()` выводит сообщение с путём к снимку и возвращает `False` без необработанного `RuntimeError`.
- [stop.bat](stop.bat): завершает процесс на порту `8118` только если он принадлежит Flowery (`Flowery.exe` или `python* flowguard/main.py`), не отключает сторонний прокси, не сбрасывает DNS всех адаптеров в DHCP вслепую и честно возвращает код ошибки очистки.

### 3. Проверка запуска и коды выхода
- [main.py](flowguard/main.py): `start_services()` выставляет `_is_active = True` только после успешного старта локального прокси и прохождения `run_local_self_check()`. При сбое (в т. ч. занятый порт) выполняется откат без включения системного прокси и Firefox, а `run_all()` завершает процесс с кодом `1`. `reset_system()` (`--clean`) проверяет каждый шаг и возвращает реальный код выхода.
- [start.bat](start.bat): в `:safe_exit` пробрасывается реальный `!EXIT_CODE!` вместо безусловного `0`.

### 4. Честная диагностика, защита профилей и секционный конфиг
- [tester.py](flowguard/tester.py): HTTP `200` с пустым телом считается ошибкой (`empty_body`); проверка Discord Voice UDP валидирует формат ответа IP Discovery (`type=2`, `len=70`, `ssrc`, IPv4, порт); таймауты, сбросы и ошибки сокета различаются вместо общего «блокируется провайдером».
- [profiles.py](flowguard/profiles.py): повреждённый `network_profiles.json` не перезаписывается автоматически; `NetworkProfileMonitor` использует `threading.Event` с проверкой остановки перед применением профиля и вызовом колбэка.
- [config.py](flowguard/config.py): динамические переопределения хранятся по ключу `(section, key)`, устраняя конфликт одинаковых ключей между секциями (например, `tg_ws_proxy.port` больше не перезаписывает `proxy.port`).

### 5. Пакетный движок и `AutoGuardian` (коммит `ca15576`)
- Добавлен слот `8` (`fakedsplit:pos=midsld:...`) для Windows (`winws2`) и Linux (`nfqws2`), приоритет переключения переставлен на универсальный слот `3` (`multisplit:pos=1,sniext+1,midsld:seqovl=2:0x0000`).
- `AutoGuardian` получает `silent_drop` и при ротации IP, не засоряет память при остановленном `winws2` и не держит неподтверждённый новый слот 180 с при серии жёстких отказов (`unproven_retry_sec = 25 с`).
- В `_continue_tls_selection()` при активном `winws2` и `silent_drop` делается до 3 попыток `direct` на IP для живой ротации `flowery_circular:fails=2`.
- В [packet_engine.py](flowguard/packet_engine.py) фоновый `reload_seeds()` больше не печатает служебные строки поверх интерактивного меню (сообщения сохраняются в логе).

## Непроверенное вживую
- Живое восстановление системного прокси, DNS и `policies.json` Firefox при принудительном сбое реестра проверялось через изолированные моки/юнит-тесты; на реальной ОС с отключённым UAC не прогонялось.
- Linux `nfqws2` под `root` и резервная блокировка QUIC через WinDivert на реальном трафике требуют отдельной проверки.
- Жёсткий блок TCP:443 до зарубежных узлов Google GGC (`173.194.10.41`, `173.194.165.3`, `173.194.6.230`) на отдельных провайдерах не обходится клиентским десинком `winws2`.

---

# Flowery 1.4.2 — Надёжность `winws2`, точный `AutoGuardian` и HTTP/HTTPS-пробы

Багфикс-релиз поверх **1.4.1** по итогам живых логов использования (`2026-12-27` и `2026-12-28`).

## Что исправлено

### 1. Точная фильтрация `AutoGuardian` по `winws2` hostlist
- `AutoGuardian` ([auto_guardian.py](flowguard/auto_guardian.py)) теперь учитывает только домены из `winws2_hostlist.txt` и `winws2_auto_hostlist.txt` (с исключением `exclude.txt`) по **точным границам имени**, без подстрочного поиска.
- Незаблокированные домены и телеметрия вне `hostlist` больше не засоряют окна отказов, `subnet_memory.json` и `FLOWERY_DEFAULT_STRATEGY`.
- Кэш списков автоматически обновляется при изменении `(path, mtime_ns, size)`.
- Генерация `winws2_hostlist.txt` стала ленивой: `Flowery.exe --status`, `--self-check` и `--help` больше не создают файл в рабочей папке до реального запуска пакетного движка.

### 2. Надёжный перезапуск `reload_seeds()` и защита `PowerWatchdog`
- В `PacketEngine` ([packet_engine.py](flowguard/packet_engine.py)) операции `start()`, `stop()` и `reload_seeds()` защищены общим `RLock`, а `stop()` дожидается реального завершения процесса (`wait(timeout=3)` после `terminate()`, `wait(timeout=2)` после `kill()`).
- В `reload_seeds()` выставляется флаг `_reloading`, добавлено ожидание до `1.5 с` исчезновения собственного завершающегося `winws2.exe`, чтобы `start()` не принял его за сторонний процесс и не сбросил `managed_by_us`. Ошибки повторного запуска явно логируются как `ERROR`.
- В `PowerWatchdog` ([power_watchdog.py](flowguard/power_watchdog.py)) тело цикла мониторинга обёрнуто в `try/except` с `logger.exception(...)`, пропущено ложное срабатывание при `_reloading=True`, добавлено предупреждение о `managed_by_us=False` при неработающем движке и **сброс `_voice_restart_attempts` после 600 с стабильной работы `winws2.exe`**.

### 3. Переключение на user-space стратегии при падении `winws2` и тихий `SelfCheck`
- В `DPIBypassProxy` ([proxy.py](flowguard/proxy.py)) отслеживаются переходы состояния `winws2 TCP`. При переходе `True → False` логируется `WARNING` и для заблокированных/белых доменов (кроме игр и Telegram) вместо залипания на `direct` сразу выбирается `combo_tlsrec_tcpsplit` без изменения `strategy_scores.json`. При возврате `winws2` снова используется `direct`.
- Встроенный `run_local_self_check()` больше не пишет ложный `WARNING` о бинарной пробе `0x16` — настоящие внешние бинарные пакеты по-прежнему логируются с `WARNING`.

### 4. Пробы и калибровка переведены с голого TLS на HTTP/HTTPS
- `calibration.py`, `detector.py`, `strategy_synthesizer.py` и `tester.py` проверяют реальный HTTP-ответ (`parse_http_status_code`, `is_acceptable_http_probe_status`), чтение `64 КБ` и детектируют `HTTP 16KB stall` вместо одной лишь успешной TLS-рукопожатия.
- Порог подтверждения в `strategy_synthesizer.py` выровнен с `winws2`: `--in-range=-s16384`.
- В `tester.py` заменён устаревший `rr1---sn-4g5ednks.googlevideo.com` на `i.ytimg.com` (`YouTube Media`).

### 5. Автоматическая работа с Mozilla Firefox без ручных настроек
- Добавлен [firefox_helper.py](flowguard/firefox_helper.py): при запуске Flowery автоматически применяет официальную политику `policies.json` (`<Firefox>\distribution\policies.json` на Windows, `/etc/firefox/policies/policies.json` на Linux) с `Proxy: {"Mode": "system", "Locked": true}` (на Linux без GNOME — `manual` на `127.0.0.1:8118`).
- Пользовательский `prefs.js` не изменяется; существующие сторонние/корпоративные политики не перезаписываются; при выходе и `--clean` исходное состояние полностью восстанавливается из `firefox_policies_backup.json`.
- Явные настройки в `config.ini` (`[proxy]`): `auto_configure_firefox = true` (по умолчанию) и `firefox_disable_ech = false` (при `true` добавляет `DisableEncryptedClientHello`).

### 6. Улучшение выбора маршрутов и 7-й слот `winws2`/`nfqws2`
- В [proxy.py](flowguard/proxy.py) добавлен `_peer_ip_or_fallback()` (`getpeername()[0]`), чтобы при исключении всех IP в `route_health` / `Auto-Strategy` / `Fast-Fallback` никогда не записывалось имя хоста вместо IP.
- В `_continue_tls_selection()` при активном `winws2` после неудачного `"direct"` на том же IP теперь выполняется переход к user-space fallback-стратегиям (сохраняя `"direct"` первым и уважая ручную `fixed`-стратегию).
- В [route_recovery.py](flowguard/route_recovery.py) увеличен пул `ProbeScheduler(max_active=4)` и добавлено сохранение поздно завершённой проверенной пробы в пределах текущего `generation` (устраняет голодание параллельных хостов при `tls_timeout`).
- В [packet_engine.py](flowguard/packet_engine.py), [linux_backend.py](flowguard/linux_backend.py), [strategy_synthesizer.py](flowguard/strategy_synthesizer.py) и [auto_guardian.py](flowguard/auto_guardian.py) добавлен **7-й слот** `hostfakesplit:midhost=midsld:repeats=4:tcp_ts:strategy=7` (RFC 1323 timestamp fooling; ротация `2 → 3 → 6 → 4 → 5 → 7 → 1`).

### 7. Безопасность тестового раннера
- `tests/test_helldivers_gaming_fixes.py` замокан и больше не вызывает реальный `cleanup_orphaned_winws()`; `tests/run.py` блокирует завершение живых процессов через `powershell`/`pwsh` `Stop-Process`, `kill(` и `.terminate(`.

### 8. Резервная блокировка QUIC (UDP 443), цветной живой журнал и единая версия UI
- В [packet_engine.py](flowguard/packet_engine.py) и [main.py](flowguard/main.py) добавлен автоматический резервный сброс QUIC Initial (`windivert_part.quic_initial_ietf.txt`, `--filter-udp=443 --filter-l7=quic --payload=quic_initial --lua-desync=drop`) при сбое или недоступности Windows Firewall (например, ошибка `0x2` или сторонний антивирус). Игры, Steam, Discord Voice и STUN не затрагиваются; `--status` различает `АКТИВНА (Firewall)` и `АКТИВНА (WinDivert)`.
- В [log_viewer.py](flowguard/log_viewer.py) и встроенном живом журнале ([logger.py](flowguard/logger.py)) добавлена цветная подсветка всех типов записей (`DEBUG` серый, `INFO` зелёный/белый, `WARNING` жёлтый, `ERROR` красный, `CRITICAL` белый на красном фоне) и компонентов с поддержкой VT100 на Windows и сохранением цвета многострочных трассировок; при выводе не в терминал и при `NO_COLOR` ANSI-коды не добавляются.
- Заголовки и баннер в [main.py](flowguard/main.py) переведены на `__version__` (`v1.4.2` вместо устаревшей строки `v1.4.0`).
- В [log_sender.py](flowguard/log_sender.py) добавлен автоматический компактный откат отправки отчёта разработчику (`≤ 18 КБ` JSON с шапкой, ключевыми событиями `WARNING`/`ERROR`/`CRITICAL`/`AutoGuardian`/`QUIC`/`Firefox`/`SelfCheck`/`WinDivert` и хвостом журнала) при обрыве крупного `POST /report` (`RemoteDisconnected` / `TimeoutError`).
- В [system_proxy.py](flowguard/system_proxy.py) исправлен формат IPv6 loopback в `ProxyOverride` (`[::1]` вместо голого `::1`, который вызывал `ERROR_INVALID_PARAMETER 0x80070057` в Windows `cryptnet`/`Schannel` и `curl error 35 / status -1`, в т.ч. в Helldivers 2).
- В [proxy.py](flowguard/proxy.py) обычные HTTP/80-запросы теперь сначала идут без разрезания `Host:` (`http_split` — только при отказе, т.к. разрезанный `Host:` стопорил CRL/OCSP и ответы > 30 КБ на Cloudflare), а запросы `OCSP`/`CRL` оставляются без обфускации и split; при плановом `reload_seeds()` фоллбэк логируется как `INFO` вместо ложного `WARNING`.
- В [auto_guardian.py](flowguard/auto_guardian.py) единичный `progress` больше не сбрасывает историю уже провалившихся слотов (устраняет зацикливание `2 → 3 → 2` вместо перехода к слоту `6`).

## Установка и обновление

**Windows x64:**
1. Скачайте `Flowery-v1.4.2-windows-x64.zip` и распакуйте в отдельную папку.
2. Закройте прежний Flowery через `0` или `Ctrl+C` (при наличии остаточного `winws2.exe` завершите его).
3. Запустите `start.bat` от имени Администратора.

**Linux x64:**
1. Скачайте `Flowery-v1.4.2-linux-x64.tar.gz` и распакуйте (`tar -xzf Flowery-v1.4.2-linux-x64.tar.gz`).
2. Запустите `sudo ./start.sh` (остановка: `Ctrl+C`, аварийная очистка правил: `sudo ./stop.sh`).

Исходники: `Flowery-v1.4.2-source.zip`. Контрольные суммы: `SHA256SUMS.txt`.

## Известные ограничения и что не проверялось вживую

- Flowery не является VPN и не меняет внешний IP.
- На сетях с полным L3-блэкхолом по IP (когда дропается сам TCP SYN) пакетная десинхронизация и прокси не помогут без внешнего туннеля.
- Локальный `TG WS Proxy` обслуживает MTProto и сигнализацию звонков Telegram; сами звонки (`tgcalls`/WebRTC UDP) требуют отдельного UDP-обхода или внешнего релея.
- На сетях, где оператор выборочно дропает UDP-потоки на уровне L3/CGNAT/ECMP, локальные фейки `winws2` не гарантируют 100% стабильности всех соединений.
- **Не проверялось вживую в этом релизе:**
  - живой сброс QUIC через WinDivert (`block_quic_windivert=True`) — проверен через `winws2.exe --dry-run` и юнит-тесты; на контрольном запуске `v1.4.2` штатно сработал Windows Firewall;
  - фильтрация QUIC v2 (фильтр `windivert_part.quic_initial_ietf.txt` рассчитан на RFC 9000 QUIC v1 Initial);
  - визуальная проверка `about:policies` в интерфейсе Firefox (применение `policies.json` подтверждено по логу и `--status`);
  - живой прогон Linux-бэкенда с `root` + `nfqws2` (проверен модульными тестами и CI-сборкой).
  - отдельный вызов `--status` для `Telegram WS Proxy` проверяет локальный объект процесса и может показывать `ВЫКЛ`, пока работает основной экземпляр Flowery.
