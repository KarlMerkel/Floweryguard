# Flowery (Glue) 1.4.1

Flowery — инструмент для **Windows x64 и Linux x64**, который помогает открывать сайты и сервисы при ограничениях DPI или мобильного тетеринга. Объединяет пакетный движок **Zapret 2** (`winws2.exe` / `nfqws2` + Lua), автономный **`AutoGuardian` (`/24`)**, локальный HTTP/HTTPS-прокси с DoH и встроенный **Telegram WebSocket-прокси**.

**Последний выпуск: [Flowery 1.4.1](https://github.com/KarlMerkel/Floweryguard/releases/tag/v1.4.1)** · [Все выпуски](https://github.com/KarlMerkel/Floweryguard/releases)

## Что нового в 1.4.1 (багфикс)

- **Автономный `AutoGuardian` (`/24`) и `FLOWERY_DEFAULT_STRATEGY`:** автоматическое переключение деградировавших подсетей с фейковых слотов на безфейковые (`2 → 3 → 6 → 4`), мягкая перезагрузка сидов `winws2`/`nfqws2` и общий базовый слот для новых подсетей.
- **Исправлены остановки YouTube на внешних GGC:** добавлен 6-й безфейковый слот `multisplit:pos=1,midsld:seqovl=681:seqovl_pattern=flowery_tls`, поднят порог подтверждения `--in-range=-s16384` / `inseq=16384`.
- **Точечный перехват TCP (`--hostlist` + `--hostlist-auto`):** `winws2`/`nfqws2` больше не вмешивается в незаблокированные игры и сторонние приложения; в `ProxyOverride` добавлен `epicgames.dev`.
- **Стабильность соединений и служб:** устранены ложные 15-секундные обрывы `idle_timeout` (`stall_window`), добавлен экспоненциальный backoff и память рабочего IP в `TG WS Proxy`, устранён двойной запуск восстановления после сна в `PowerWatchdog`, удалён дублирующий каталог `Flowery_Release/Floweryguard`.

Подробные заметки и честные ограничения — в [RELEASE_NOTES.md](packaging/RELEASE_NOTES.md).

## Установка

### Windows x64

1. Скачайте **`Flowery-v1.4.1-windows-x64.zip`** со страницы [выпуска 1.4.1](https://github.com/KarlMerkel/Floweryguard/releases/tag/v1.4.1).
2. Распакуйте в отдельную папку, доступную для записи (папка `zapret_bin/` должна оставаться рядом с `Flowery.exe`).
3. Запустите `start.bat` и подтвердите запрос прав администратора.
4. Для штатного выхода используйте пункт `0` или `Ctrl+C` — приложение остановит `winws2.exe` и восстановит системные настройки.

### Linux x64

1. Скачайте **`Flowery-v1.4.1-linux-x64.tar.gz`** со страницы [выпуска 1.4.1](https://github.com/KarlMerkel/Floweryguard/releases/tag/v1.4.1).
2. Распакуйте и запустите от имени root:

```bash
tar -xzf Flowery-v1.4.1-linux-x64.tar.gz
cd Flowery-v1.4.1-linux-x64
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
git checkout v1.4.1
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
python prepare_release.py --exe dist/Flowery-v1.4.1-portable/Flowery.exe
```

Сборка Linux x64 выполняется автоматически через [.github/workflows/build-linux.yml](.github/workflows/build-linux.yml) на `ubuntu-latest`.

## Проверка загрузки

Сверяйте SHA-256 архивов с `SHA256SUMS.txt` и `Flowery-v1.4.1-linux-x64.tar.gz.sha256` на странице выпуска:

```powershell
Get-FileHash .\Flowery-v1.4.1-windows-x64.zip -Algorithm SHA256
```

```bash
sha256sum -c Flowery-v1.4.1-linux-x64.tar.gz.sha256
```

Загружайте программу только из [официального репозитория](https://github.com/KarlMerkel/Floweryguard).

## Сообщить о проблеме

Если сайт, Discord или Telegram не работает, создайте [отчёт о сбое](https://github.com/KarlMerkel/Floweryguard/issues/new?template=connection-problem.md), указав версию, ОС, оператора, профиль и время ошибки.

## Лицензия

Код Flowery распространяется по лицензии [MIT](LICENSE). Сведения о сторонних компонентах (`zapret2`/`winws2`/`nfqws2`, `WinDivert`, `Cygwin`, `Python`, `PyInstaller`) и тексты лицензий находятся в [packaging/THIRD_PARTY.md](packaging/THIRD_PARTY.md) и `packaging/licenses/`.
