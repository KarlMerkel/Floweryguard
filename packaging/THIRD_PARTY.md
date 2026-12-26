# Внешние компоненты

Код Flowery распространяется по MIT (`LICENSE`). Для включённых сторонних компонентов действуют их собственные лицензии. Тексты находятся в `licenses/` двоичного комплекта и `packaging/licenses/` исходного комплекта.

| Компонент | Назначение | Исходники и сведения |
|---|---|---|
| Python 3.11.9 | Интерпретатор внутри автономного EXE | https://www.python.org/downloads/release/python-3119/ |
| PyInstaller 6.22.3 | Загрузчик автономного EXE; лицензия с исключением для создаваемых приложений | https://github.com/pyinstaller/pyinstaller |
| zapret2 / winws2 v1.0.2 | Обработка UDP Discord/STUN и дополнительные Lua-режимы пакетного обхода | https://github.com/bol-van/zapret2 (релиз `v1.0.2`, лицензия MIT — `licenses/zapret2.txt`) |
| zapret / winws v72.13 | Резервный помощник обратной совместимости | https://github.com/bol-van/zapret (лицензия MIT — `licenses/zapret.txt`) |
| WinDivert 2.2.2 | Перехват сетевых пакетов помощником | https://github.com/basil00/WinDivert (LGPLv3 / GPLv2 — `licenses/WinDivert.txt`) |
| Cygwin 3.4.10 | Среда выполнения winws / winws2 | https://cygwin.com/licensing.html и https://cygwin.com/git/newlib-cygwin.git (LGPLv3+ с linking exception) |

Точные контрольные суммы (SHA-256) бинарных файлов в `zapret_bin/` из официальных архивов `bol-van/zapret2` (`v1.0.2`) и `bol-van/zapret` (`v72.13`):

- `winws2.exe` (`zapret2 v1.0.2`, 655 360 Б): `2bd9661d857794db` (полный SHA-256 в `BUILD_INFO.json`)
- `WinDivert.dll` (`zapret2 v1.0.2`, 47 616 Б): `06c3f201b815a579`
- `WinDivert64.sys` (`zapret2 v1.0.2`, 94 144 Б): `8da085332782708d`
- `cygwin1.dll` (`zapret2 v1.0.2`, 2 954 293 Б): `103104a52e5293ce`
- `winws.exe` (`zapret v72.13`, 223 232 Б, резервный): `a14bff1df6234ea5`

`LuaJIT` статически слинкован в `winws2.exe` (дополнительная `cyglua51.dll` не требуется); Lua-библиотеки `zapret-{lib,antidpi,auto,obfs}.lua` находятся в `zapret_bin/lua/` и распространяются по MIT. Исходный ZIP Flowery содержит Python-код проекта, Lua-скрипты и используемые бинарные компоненты. Для получения полного исходного кода сторонних LGPLv3-зависимостей (раздел 4 LGPLv3 — Cygwin, WinDivert) используйте указанные официальные репозитории и теги релизов.

Тексты лицензий находятся в `packaging/licenses/` (`zapret2.txt`, `zapret.txt`, `WinDivert.txt`, `Cygwin-*.txt`, `Python.txt`, `PyInstaller.txt`).
