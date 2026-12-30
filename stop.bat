@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
title Flowery — Экстренный сброс и восстановление системы
cd /d "%~dp0"

REM 0. Немедленное отключение системного прокси ДО проверок UAC, ТОЛЬКО если он указывает на Flowery (127.0.0.1:8118)
powershell -NoProfile -NonInteractive -Command "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; $p=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue; if ($p -and $p.ProxyServer -match '(?i)(^|[;=])127\.0\.0\.1:8118($|;)') { Set-ItemProperty -Path $k -Name ProxyEnable -Value 0 -Type DWord }" >nul 2>&1
powershell -NoProfile -NonInteractive -EncodedCommand JABzAGkAZwAgAD0AIABAACcACgBbAEQAbABsAEkAbQBwAG8AcgB0ACgAIgB3AGkAbgBpAG4AZQB0AC4AZABsAGwAIgApAF0ACgBwAHUAYgBsAGkAYwAgAHMAdABhAHQAaQBjACAAZQB4AHQAZQByAG4AIABiAG8AbwBsACAASQBuAHQAZQByAG4AZQB0AFMAZQB0AE8AcAB0AGkAbwBuACgAaQBuAHQAIABoACwAIABpAG4AdAAgAG8ALAAgAGkAbgB0ACAAYgAsACAAaQBuAHQAIABsACkAOwAKACcAQAAKACQAdwAgAD0AIABBAGQAZAAtAFQAeQBwAGUAIAAtAE0AZQBtAGIAZQByAEQAZQBmAGkAbgBpAHQAaQBvAG4AIAAkAHMAaQBnACAALQBOAGEAbQBlACAAKAAnAFcAJwAgACsAIABbAGcAdQBpAGQAXQA6ADoATgBlAHcARwB1AGkAZAAoACkALgBUAG8AUwB0AHIAaQBuAGcAKAAnAE4AJwApACkAIAAtAFAAYQBzAHMAVABoAHIAdQAKAFsAdgBvAGkAZABdACQAdwA6ADoASQBuAHQAZQByAG4AZQB0AFMAZQB0AE8AcAB0AGkAbwBuACgAMAAsACAAMwA5ACwAIAAwACwAIAAwACkACgBbAHYAbwBpAGQAXQAkAHcAOgA6AEkAbgB0AGUAcgBuAGUAdABTAGUAdABPAHAAdABpAG8AbgAoADAALAAgADMANwAsACAAMAAsACAAMAApAAoA >nul 2>&1

REM Проверка прав Администратора (для завершения elevated Flowery.exe и winws.exe)
net session >nul 2>&1
if %errorlevel% equ 0 goto :admin_ok
fltmc >nul 2>&1
if %errorlevel% equ 0 goto :admin_ok
fsutil dirty query %systemdrive% >nul 2>&1
if %errorlevel% equ 0 goto :admin_ok

if "%~1"=="elevated" goto :admin_ok

echo [*] Запрос прав Администратора Windows (UAC)...
set "UAC_ARGS=elevated"
if not "%*"=="" set "UAC_ARGS=elevated %*"

REM Запуск от имени Администратора в текущей директории
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd.exe -WorkingDirectory '%~dp0.' -ArgumentList '/c', '\"\"%~dp0stop.bat\"\" %UAC_ARGS%' -Verb RunAs" >nul 2>&1
if %errorlevel% equ 0 exit /b 0

REM Резервный вызов через VBScript для систем с отключенным PowerShell
set "VBS_ELEVATE=%temp%\flowery_elevate_%random%.vbs"
(
    echo Set UAC = CreateObject^("Shell.Application"^)
    echo UAC.ShellExecute "cmd.exe", "/c " ^& Chr^(34^) ^& "%~dp0stop.bat" ^& Chr^(34^) ^& " %UAC_ARGS%", "%~dp0", "runas", 1
) > "!VBS_ELEVATE!" 2>nul
cscript //nologo "!VBS_ELEVATE!" >nul 2>&1
del "!VBS_ELEVATE!" >nul 2>&1
exit /b 0

:admin_ok

echo [*] Сброс настроек и восстановление системы Windows...

REM 1. Отключение системного прокси ТОЛЬКО если он указывает на Flowery (защита сторонних прокси)
set "CLEAN_ERR=0"
powershell -NoProfile -NonInteractive -Command "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; $p=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue; if ($p -and $p.ProxyServer -match '(?i)(^|[;=])127\.0\.0\.1:8118($|;)') { Set-ItemProperty -Path $k -Name ProxyEnable -Value 0 -Type DWord }" >nul 2>&1
if %errorlevel% neq 0 set "CLEAN_ERR=1"
powershell -NoProfile -NonInteractive -EncodedCommand JABzAGkAZwAgAD0AIABAACcACgBbAEQAbABsAEkAbQBwAG8AcgB0ACgAIgB3AGkAbgBpAG4AZQB0AC4AZABsAGwAIgApAF0ACgBwAHUAYgBsAGkAYwAgAHMAdABhAHQAaQBjACAAZQB4AHQAZQByAG4AIABiAG8AbwBsACAASQBuAHQAZQByAG4AZQB0AFMAZQB0AE8AcAB0AGkAbwBuACgAaQBuAHQAIABoACwAIABpAG4AdAAgAG8ALAAgAGkAbgB0ACAAYgAsACAAaQBuAHQAIABsACkAOwAKACcAQAAKACQAdwAgAD0AIABBAGQAZAAtAFQAeQBwAGUAIAAtAE0AZQBtAGIAZQByAEQAZQBmAGkAbgBpAHQAaQBvAG4AIAAkAHMAaQBnACAALQBOAGEAbQBlACAAKAAnAFcAJwAgACsAIABbAGcAdQBpAGQAXQA6ADoATgBlAHcARwB1AGkAZAAoACkALgBUAG8AUwB0AHIAaQBuAGcAKAAnAE4AJwApACkAIAAtAFAAYQBzAHMAVABoAHIAdQAKAFsAdgBvAGkAZABdACQAdwA6ADoASQBuAHQAZQByAG4AZQB0AFMAZQB0AE8AcAB0AGkAbwBuACgAMAAsACAAMwA5ACwAIAAwACwAIAAwACkACgBbAHYAbwBpAGQAXQAkAHcAOgA6AEkAbgB0AGUAcgBuAGUAdABTAGUAdABPAHAAdABpAG8AbgAoADAALAAgADMANwAsACAAMAAsACAAMAApAAoA >nul 2>&1

REM 2. Завершение фонового процесса Flowery
taskkill /f /im Flowery.exe >nul 2>&1

REM 3. Освобождение порта 8118 ТОЛЬКО если его занимает процесс Flowery
powershell -NoProfile -NonInteractive -Command "$conns = Get-NetTCPConnection -LocalPort 8118 -State Listen -ErrorAction SilentlyContinue; foreach ($c in $conns) { $pr = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $c.OwningProcess) -ErrorAction SilentlyContinue; if ($pr -and ($pr.Name -ieq 'Flowery.exe' -or ($pr.Name -like 'python*.exe' -and ($pr.CommandLine -like '*flowguard*main.py*' -or $pr.CommandLine -like '*Floweryguard*main.py*')))) { Stop-Process -Id $pr.ProcessId -Force -ErrorAction SilentlyContinue } }" >nul 2>&1

REM 4. Завершение winws.exe / winws2.exe ТОЛЬКО если он запущен из папки Flowery (не трогая внешний zapret)
powershell -NoProfile -NonInteractive -EncodedCommand JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAnAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAJwAKACQAcABpAGQARgBpAGwAZQAgAD0AIABKAG8AaQBuAC0AUABhAHQAaAAgACQAZQBuAHYAOgBUAEUATQBQACAAJwBmAGwAbwB3AGUAcgB5AF8AdwBpAG4AdwBzAC4AcABpAGQAJwAKACQAawBpAGwAbABlAGQAIAA9ACAAJABmAGEAbABzAGUACgBpAGYAIAAoAFQAZQBzAHQALQBQAGEAdABoACAAJABwAGkAZABGAGkAbABlACkAIAB7AAoAIAAgACAAIAB0AHIAeQAgAHsACgAgACAAIAAgACAAIAAgACAAJABzAGEAdgBlAGQAUABpAGQAIAA9ACAAKABHAGUAdAAtAEMAbwBuAHQAZQBuAHQAIAAkAHAAaQBkAEYAaQBsAGUAIAAtAFIAYQB3ACkALgBUAHIAaQBtACgAKQAKACAAIAAgACAAIAAgACAAIABpAGYAIAAoACQAcwBhAHYAZQBkAFAAaQBkACAALQBtAGEAdABjAGgAIAAnAF4AXABkACsAJAAnACkAIAB7AAoAIAAgACAAIAAgACAAIAAgACAAIAAgACAAJABwACAAPQAgAEcAZQB0AC0AQwBpAG0ASQBuAHMAdABhAG4AYwBlACAAVwBpAG4AMwAyAF8AUAByAG8AYwBlAHMAcwAgAC0ARgBpAGwAdABlAHIAIAAiAFAAcgBvAGMAZQBzAHMASQBkACAAPQAgACQAcwBhAHYAZQBkAFAAaQBkACIACgAgACAAIAAgACAAIAAgACAAIAAgACAAIABpAGYAIAAoACQAcAAgAC0AYQBuAGQAIAAoACQAcAAuAE4AYQBtAGUAIAAtAGUAcQAgACcAdwBpAG4AdwBzAC4AZQB4AGUAJwAgAC0AbwByACAAJABwAC4ATgBhAG0AZQAgAC0AZQBxACAAJwB3AGkAbgB3AHMAMgAuAGUAeABlACcAKQApACAAewAKACAAIAAgACAAIAAgACAAIAAgACAAIAAgACAAIAAgACAAUwB0AG8AcAAtAFAAcgBvAGMAZQBzAHMAIAAtAEkAZAAgACQAcAAuAFAAcgBvAGMAZQBzAHMASQBkACAALQBGAG8AcgBjAGUACgAgACAAIAAgACAAIAAgACAAIAAgACAAIAAgACAAIAAgACQAawBpAGwAbABlAGQAIAA9ACAAJAB0AHIAdQBlAAoAIAAgACAAIAAgACAAIAAgACAAIAAgACAAfQAKACAAIAAgACAAIAAgACAAIAB9AAoAIAAgACAAIAB9ACAAYwBhAHQAYwBoACAAewB9AAoAIAAgACAAIABSAGUAbQBvAHYAZQAtAEkAdABlAG0AIAAkAHAAaQBkAEYAaQBsAGUAIAAtAEYAbwByAGMAZQAgAC0ARQByAHIAbwByAEEAYwB0AGkAbwBuACAAUwBpAGwAZQBuAHQAbAB5AEMAbwBuAHQAaQBuAHUAZQAKAH0ACgBpAGYAIAAoAC0AbgBvAHQAIAAkAGsAaQBsAGwAZQBkACkAIAB7AAoAIAAgACAAIAAkAHAAIAA9ACAARwBlAHQALQBDAGkAbQBJAG4AcwB0AGEAbgBjAGUAIABXAGkAbgAzADIAXwBQAHIAbwBjAGUAcwBzACAALQBGAGkAbAB0AGUAcgAgACIATgBhAG0AZQAgAD0AIAAnAHcAaQBuAHcAcwAuAGUAeABlACcAIABPAFIAIABOAGEAbQBlACAAPQAgACcAdwBpAG4AdwBzADIALgBlAHgAZQAnACIACgAgACAAIAAgAGYAbwByAGUAYQBjAGgAIAAoACQAcAByAG8AYwAgAGkAbgAgACQAcAApACAAewAKACAAIAAgACAAIAAgACAAIABpAGYAIAAoACQAcAByAG8AYwAuAEMAbwBtAG0AYQBuAGQATABpAG4AZQAgAC0AbABpAGsAZQAgACcAKgBmAGwAbwB3AGUAcgB5AF8AZABpAHMAYwBvAHIAZABfAHUAZABwACoAJwAgAC0AbwByACAAJABwAHIAbwBjAC4AQwBvAG0AbQBhAG4AZABMAGkAbgBlACAALQBsAGkAawBlACAAJwAqAEEAQwBUAEkAVgBFAF8ARABJAFMAQwBPAFIARABfAFUARABQAC4AYgBpAG4AKgAnACAALQBvAHIAIAAkAHAAcgBvAGMALgBFAHgAZQBjAHUAdABhAGIAbABlAFAAYQB0AGgAIAAtAGwAaQBrAGUAIAAnACoAXABfAE0ARQBJACoAXAB6AGEAcAByAGUAdABfAGIAaQBuAFwAdwBpAG4AdwBzACoALgBlAHgAZQAqACcAKQAgAHsACgAgACAAIAAgACAAIAAgACAAIAAgACAAIABTAHQAbwBwAC0AUAByAG8AYwBlAHMAcwAgAC0ASQBkACAAJABwAHIAbwBjAC4AUAByAG8AYwBlAHMAcwBJAGQAIAAtAEYAbwByAGMAZQAKACAAIAAgACAAIAAgACAAIAB9AAoAIAAgACAAIAB9AAoAfQAKAA== >nul 2>&1

if exist "%~dp0Flowery.exe.old" (
    del /f /q "%~dp0Flowery.exe.old" >nul 2>&1
)

REM Повторная проверка отключения системного прокси Flowery (не затрагивая сторонние прокси)
powershell -NoProfile -NonInteractive -Command "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; $p=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue; if ($p -and $p.ProxyServer -match '(?i)(^|[;=])127\.0\.0\.1:8118($|;)') { Set-ItemProperty -Path $k -Name ProxyEnable -Value 0 -Type DWord }" >nul 2>&1
powershell -NoProfile -NonInteractive -EncodedCommand JABzAGkAZwAgAD0AIABAACcACgBbAEQAbABsAEkAbQBwAG8AcgB0ACgAIgB3AGkAbgBpAG4AZQB0AC4AZABsAGwAIgApAF0ACgBwAHUAYgBsAGkAYwAgAHMAdABhAHQAaQBjACAAZQB4AHQAZQByAG4AIABiAG8AbwBsACAASQBuAHQAZQByAG4AZQB0AFMAZQB0AE8AcAB0AGkAbwBuACgAaQBuAHQAIABoACwAIABpAG4AdAAgAG8ALAAgAGkAbgB0ACAAYgAsACAAaQBuAHQAIABsACkAOwAKACcAQAAKACQAdwAgAD0AIABBAGQAZAAtAFQAeQBwAGUAIAAtAE0AZQBtAGIAZQByAEQAZQBmAGkAbgBpAHQAaQBvAG4AIAAkAHMAaQBnACAALQBOAGEAbQBlACAAKAAnAFcAJwAgACsAIABbAGcAdQBpAGQAXQA6ADoATgBlAHcARwB1AGkAZAAoACkALgBUAG8AUwB0AHIAaQBuAGcAKAAnAE4AJwApACkAIAAtAFAAYQBzAHMAVABoAHIAdQAKAFsAdgBvAGkAZABdACQAdwA6ADoASQBuAHQAZQByAG4AZQB0AFMAZQB0AE8AcAB0AGkAbwBuACgAMAAsACAAMwA5ACwAIAAwACwAIAAwACkACgBbAHYAbwBpAGQAXQAkAHcAOgA6AEkAbgB0AGUAcgBuAGUAdABTAGUAdABPAHAAdABpAG8AbgAoADAALAAgADMANwAsACAAMAAsACAAMAApAAoA >nul 2>&1

REM Удаление правила брандмауэра для QUIC
netsh advfirewall firewall delete rule name="Flowery_Block_QUIC" >nul 2>&1

REM DNS не сбрасывается в DHCP вслепую: точный откат выполняется ниже через main.py --clean / Flowery.exe --clean по снимку.
ipconfig /flushdns >nul 2>&1

REM Быстрый и надежный поиск интерпретатора Python
set "PY_CMD="

REM 1. Проверка в реестре Windows (HKCU и HKLM \Software\Python\PythonCore)
for /f "tokens=2*" %%A in ('reg query "HKCU\Software\Python\PythonCore" /s /v "ExecutablePath" 2^>nul ^| findstr /i "ExecutablePath"') do (
    if not defined PY_CMD if exist "%%~B" set "PY_CMD=%%~B"
)
for /f "tokens=2*" %%A in ('reg query "HKLM\Software\Python\PythonCore" /s /v "ExecutablePath" 2^>nul ^| findstr /i "ExecutablePath"') do (
    if not defined PY_CMD if exist "%%~B" set "PY_CMD=%%~B"
)

REM 2. Проверка стандартных каталогов AppData текущего пользователя
if not defined PY_CMD if exist "%LocalAppData%\Programs\Python\Python311\python.exe" set "PY_CMD=%LocalAppData%\Programs\Python\Python311\python.exe"
if not defined PY_CMD if exist "%LocalAppData%\Programs\Python\Python312\python.exe" set "PY_CMD=%LocalAppData%\Programs\Python\Python312\python.exe"
if not defined PY_CMD if exist "%LocalAppData%\Programs\Python\Python310\python.exe" set "PY_CMD=%LocalAppData%\Programs\Python\Python310\python.exe"
if not defined PY_CMD if exist "%LocalAppData%\Programs\Python\Python313\python.exe" set "PY_CMD=%LocalAppData%\Programs\Python\Python313\python.exe"
if not defined PY_CMD if exist "%LocalAppData%\Programs\Python\Python39\python.exe" set "PY_CMD=%LocalAppData%\Programs\Python\Python39\python.exe"
if not defined PY_CMD if exist "%LocalAppData%\Programs\Python\Python38\python.exe" set "PY_CMD=%LocalAppData%\Programs\Python\Python38\python.exe"

REM 3. Поиск во всех пользовательских профилях C:\Users\*
if not defined PY_CMD (
    for /d %%U in (%SystemDrive%\Users\*) do (
        if not defined PY_CMD (
            for /d %%D in ("%%U\AppData\Local\Programs\Python\Python3*") do (
                if exist "%%D\python.exe" set "PY_CMD=%%D\python.exe"
            )
        )
    )
)

REM 4. Проверка системных Program Files и корня диска C:
if not defined PY_CMD (
    for /d %%D in ("%ProgramFiles%\Python3*") do (
        if exist "%%D\python.exe" set "PY_CMD=%%D\python.exe"
    )
)
if not defined PY_CMD (
    for /d %%D in ("%ProgramFiles(x86)%\Python3*") do (
        if exist "%%D\python.exe" set "PY_CMD=%%D\python.exe"
    )
)
if not defined PY_CMD (
    for /d %%D in (%SystemDrive%\Python3*) do (
        if exist "%%D\python.exe" set "PY_CMD=%%D\python.exe"
    )
)

REM 5. Проверка командной строки (py launcher / python в PATH)
if not defined PY_CMD (
    py -0 >nul 2>&1 && set "PY_CMD=py"
)
if not defined PY_CMD (
    python -V >nul 2>&1 && set "PY_CMD=python"
)
if not defined PY_CMD (
    where python >nul 2>&1 && set "PY_CMD=python"
)

if defined PY_CMD (
    "%PY_CMD%" -c "import ctypes; w=ctypes.windll.wininet; w.InternetSetOptionW(0,39,0,0); w.InternetSetOptionW(0,37,0,0)" >nul 2>&1
    if exist "%~dp0Floweryguard\main.py" (
        "%PY_CMD%" "%~dp0Floweryguard\main.py" --clean >nul 2>&1
        if !errorlevel! neq 0 set "CLEAN_ERR=1"
    ) else if exist "%~dp0flowguard\main.py" (
        "%PY_CMD%" "%~dp0flowguard\main.py" --clean >nul 2>&1
        if !errorlevel! neq 0 set "CLEAN_ERR=1"
    )
) else if exist "%~dp0Flowery.exe" (
    "%~dp0Flowery.exe" --clean >nul 2>&1
    if !errorlevel! neq 0 set "CLEAN_ERR=1"
)

if "!CLEAN_ERR!"=="0" (
    echo [+] Фоновые процессы Flowery завершены, применённые настройки восстановлены.
) else (
    echo [!] Восстановление завершилось с ошибками. Проверьте прокси, DNS и политику Firefox вручную или по логу Flowery.
)
echo.
pause
exit /b !CLEAN_ERR!
