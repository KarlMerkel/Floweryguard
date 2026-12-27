# Flowery 1.4.1 — AutoGuardian, точечный winws2 и исправления стабильности

Багфикс-релиз поверх **1.4.0** по итогам длительных живых логов и замеров.

## Что исправлено

### 1. Автономный `AutoGuardian` (`/24`) и работа «из коробки»
- Добавлен модуль [auto_guardian.py](flowguard/auto_guardian.py): отслеживает реальные исходы соединений по обезличенным `/24`-подсетям (без сайт-исключений и зашитых IP).
- При серии отказов (`silent_drop`, `post_handshake_stall`, `server_error`) автоматически переводит подсеть с фейковых слотов на безфейковые (**`2 → 3 → 6 → 4 → 5 → 1`**), обновляет `subnet_memory.json` + `flowery-seeds.lua` и делает мягкий дебаунснутый перезапуск управляемого `winws2`/`nfqws2` (сторонний `winws2` не трогается).
- Добавлен глобальный адаптивный `FLOWERY_DEFAULT_STRATEGY` в [flowery-memory.lua](zapret_bin/lua/flowery-memory.lua): когда `>= 2` разные `/24`-подсети уходят со слота `1`, новые подсети сразу стартуют с рабочего безфейкового слота без холодного простоя.
- Улучшена подсказка при повторном запуске уже работающего `Flowery.exe`; в `--status` отображается состояние `AutoGuardian` и базовый слот.

### 2. Исправлены остановки видео YouTube на внешних GGC
- По живому замеру `winws2` все `fake`-слоты (`tcp_md5`, `tcp_seq`, `badsum`, `tcp_ts`, `ip_ttl=5`, `hostfakesplit`) давали `0/9` на проблемных внешних GGC, а безфейковые `multidisorder` и `multisplit` (`seqovl=2`, `seqovl=681`) пробивали `3/3` IP и `www.youtube.com (>=64 КБ)`.
- В [packet_engine.py](flowguard/packet_engine.py), [linux_backend.py](flowguard/linux_backend.py) и [strategy_synthesizer.py](flowguard/strategy_synthesizer.py) добавлен 6-й канонический слот `multisplit:pos=1,midsld:seqovl=681:seqovl_pattern=flowery_tls:strategy=6`.
- Порог подтверждения поднят с `4096` до **`16384`** (`--in-range=-s16384`, `inseq=16384`), чтобы TLS handshake (`4–6 КБ`) не засчитывался ложным успехом до начала видеопотока.

### 3. Точечный TCP-перехват `winws2`/`nfqws2` и защита игр
- TCP-профиль `winws2`/`nfqws2` ограничен через `--hostlist` (нормализованный `whitelist.txt` без glob `*` и BOM) + `--hostlist-auto` (при `only_target_domains=false`, логическое OR в `zapret2`) + опциональный `--hostlist-exclude` (`exclude.txt`).
- Незаблокированные игры, античиты и сторонние приложения больше не получают глобальную инъекцию `tcp_md5`/`multidisorder` в обход `ProxyOverride`.
- В игровую секцию `ProxyOverride` ([system_proxy.py](flowguard/system_proxy.py)) добавлены `*.epicgames.dev`, `epicgames.dev` (EOS).

### 4. Устранены ложные 15-секундные обрывы `idle_timeout` (`suspect`)
- Уточнён `TransferProgress.stall_window` ([route_health.py](flowguard/route_health.py)): короткие ответы (`< 12288 Б`) с мелкими HTTP/2 ACK (`< 512 Б`) и долгоживущие keep-alive/long-poll соединения (`> 2` раундов или `> 20 с`) больше не обрываются на 15 с и не штрафуют здоровые IP.
- Крупные неотвеченные запросы клиента (`>= 512 Б`) после handshake/SETTINGS по-прежнему быстро обрываются на 15 с и передаются в `AutoGuardian`.

### 5. `Fast-Fallback`, `TG WS Proxy`, `PowerWatchdog` и чистка дубля
- В `Fast-Fallback` ([proxy.py](flowguard/proxy.py)) при активном `winws2` и отсутствии ротации IP повторный `direct`-дубль на уже `suspect`-адресе пропускается.
- В `TGWSProxyServer` ([tg_ws_proxy.py](flowguard/tg_ws_proxy.py)) добавлена память рабочего IP `(dc, host)`, экспоненциальный backoff (`60 → 120 → 240 → 480 с`), мгновенный пропуск `stale` при `fallback_tcp=True` и single-flight перепроверка истёкших адресов.
- В `PowerWatchdog` ([power_watchdog.py](flowguard/power_watchdog.py)) добавлен флаг `_recovery_in_progress` и увеличен `_recovery_cooldown` до `8.0 с` (устранён двойной запуск восстановления после сна).
- Удалена дублирующая копия кода `Flowery_Release/Floweryguard` и `Flowery_Release/flowguard` (−21 000 строк) — оставлено единое дерево `flowguard/`.

### 6. Совместимость с Java, играми и SOCKS5/SOCKS4a + самопроверка
- Системный `ProxyServer` в реестре Windows теперь пишется в явном формате WinINet **`http=127.0.0.1:8118;https=127.0.0.1:8118`** (без навязывания `socks=`/`ftp=` для Java и игровых TCP-сокетов), а `ensure_active()` и `PowerWatchdog` автоматически обновляют устаревший голый формат.
- В `ProxyOverride` локальные исключения (`<local>`, `localhost`, `127.*`, RFC 1918) перенесены в начало списка с дедупликацией и контролем лимита WinINet (`2048` симв.).
- Локальный прокси (`DPIBypassProxy` и `AsyncProxyServer`) переведён в mixed-режим **HTTP/CONNECT + SOCKS5 (RFC 1928) + SOCKS4/4a** на одном порту, с поддержкой TLS/non-TLS и server-first соединений, мгновенным отсечением мусорного бинарного трафика и троттленным `WARNING`-логом протокольных аномалий.
- Добавлена локальная самопроверка `--self-check` (работает без интернета и без прав администратора), встроенная в запуск прокси, `tests/smoke_frozen.py`, pre-release гейт `prepare_release.py` и Linux CI.

## Установка и обновление

**Windows x64:**
1. Скачайте `Flowery-v1.4.1-windows-x64.zip` и распакуйте в отдельную папку.
2. Закройте прежний Flowery через `0` или `Ctrl+C` (при наличии остаточного `winws2.exe` завершите его).
3. Запустите `start.bat` от имени Администратора.

**Linux x64:**
1. Скачайте `Flowery-v1.4.1-linux-x64.tar.gz` и распакуйте (`tar -xzf Flowery-v1.4.1-linux-x64.tar.gz`).
2. Запустите `sudo ./start.sh` (остановка: `Ctrl+C`, аварийная очистка правил: `sudo ./stop.sh`).

Исходники: `Flowery-v1.4.1-source.zip`. Контрольные суммы: `SHA256SUMS.txt`.

## Известные ограничения

- Flowery не является VPN и не меняет внешний IP.
- Локальный `TG WS Proxy` обслуживает MTProto и сигнализацию звонков Telegram; сами звонки (`tgcalls`/WebRTC UDP) требуют отдельного UDP-обхода или внешнего релея.
- На сетях, где оператор выборочно дропает UDP-потоки на уровне L3/CGNAT/ECMP, локальные фейки `winws2` не гарантируют 100% стабильности всех соединений.
- В `Flowery-v1.4.1` Linux-бэкенд проверен модульными тестами и CI-сборкой; живой прогон с `root` + `nfqws2` остаётся за пользователем.
