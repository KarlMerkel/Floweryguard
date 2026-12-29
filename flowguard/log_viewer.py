"""Отдельное окно живого журнала: только чтение файла, без запуска Flowery."""
import argparse
import codecs
import os
from pathlib import Path
import re
import subprocess
import sys
import time


_window_process = None
_ANSI = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
_RESET = '\033[0m'
_TS_COLOR = '\033[90m'
_META_COLOR = '\033[36m'

LEVEL_STYLES = {
    'DEBUG': ('\033[90m', '\033[90m'),
    'INFO': ('\033[1;92m', '\033[97m'),
    'WARN': ('\033[1;93m', '\033[93m'),
    'WARNING': ('\033[1;93m', '\033[93m'),
    'ERROR': ('\033[1;91m', '\033[91m'),
    'CRITICAL': ('\033[1;97;41m', '\033[1;91m'),
}

_SOURCE_COLORS = (
    (('packetengine', 'autoguardian', 'strategy', 'synthesizer', 'calibration'), '\033[95m'),
    (('tgwsproxy', 'telegram'), '\033[94m'),
    (('firefox', 'quic', 'ttl', 'mtu', 'dns', 'systemproxy'), '\033[96m'),
    (('profiles', 'watchdog', 'detector'), '\033[33m'),
    (('proxy', 'connection', 'recovery', 'routehealth'), '\033[37m'),
)

_LOG_LINE_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:[.,]\d+)?|\d{2}:\d{2}:\d{2})\s+'
    r'\[(?P<level>DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL)\]\s*'
    r'(?P<meta>(?:\[[^\]]*\]\s*)*)'
    r'(?P<source>[^:\s]+:\s*)?'
    r'(?P<msg>.*)$'
)


def _enable_windows_ansi() -> bool:
    """Включает обработку ANSI-цветов (VT100) в отдельном окне консоли Windows."""
    if sys.platform != 'win32':
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        if not handle or handle == -1:
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _supports_color(stream=None) -> bool:
    stream = stream if stream is not None else sys.stdout
    if os.environ.get('NO_COLOR'):
        return False
    if os.environ.get('FORCE_COLOR'):
        return True
    try:
        if not stream.isatty():
            return False
    except Exception:
        return False
    if sys.platform == 'win32':
        return _enable_windows_ansi()
    return True


def _source_color(source: str) -> str:
    low = (source or '').lower()
    for keys, color in _SOURCE_COLORS:
        if any(k in low for k in keys):
            return color
    return '\033[36m'


def colorize_log_line(line: str, enable_color: bool = True, active_level: str = ''):
    """Окрашивает одну строку журнала по типу уровня и компоненту.

    Возвращает кортеж ``(formatted_line, current_level)`` для сохранения цвета
    многострочных трассировок ошибок (traceback) до следующей метки времени.
    """
    if not enable_color:
        return line, active_level
    newline = '\n' if line.endswith('\n') else ''
    body = line[:-1] if newline else line
    match = _LOG_LINE_RE.match(body)
    if not match:
        if active_level in LEVEL_STYLES and body:
            _, msg_color = LEVEL_STYLES[active_level]
            return f'{msg_color}{body}{_RESET}{newline}', active_level
        return line, active_level

    level = match.group('level')
    badge_color, msg_color = LEVEL_STYLES[level]
    if level == 'DEBUG':
        return f'{msg_color}{body}{_RESET}{newline}', level

    ts = match.group('ts')
    meta = match.group('meta') or ''
    source = match.group('source') or ''
    msg = match.group('msg') or ''
    parts = [f'{_TS_COLOR}{ts}{_RESET} {badge_color}[{level}]{_RESET}']
    if meta:
        parts.append(f' {_META_COLOR}{meta.rstrip()}{_RESET}')
    if source:
        parts.append(f' {_source_color(source)}{source.rstrip()}{_RESET}')
    if msg:
        parts.append(f' {msg_color}{msg}{_RESET}')
    return ''.join(parts) + newline, level


def format_color_legend(enable_color: bool = True) -> str:
    """Формирует компактную строку-легенду цветов уровней журнала."""
    items = [('DEBUG', 'DEBUG'), ('INFO', 'INFO'), ('WARNING', 'WARNING'), ('ERROR', 'ERROR'), ('CRITICAL', 'CRITICAL')]
    if not enable_color:
        return 'Типы: ' + ' | '.join(label for _, label in items)
    return 'Типы: ' + ' | '.join(f'{LEVEL_STYLES[k][0]}{label}{_RESET}' for k, label in items)


class LogTail:
    """Читает последние строки и продолжение UTF-8, ограничивая разовый объём."""
    def __init__(self, path, history_lines=200):
        self.stream = open(path, 'rb')
        self.history_lines = history_lines
        self.decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        self.initial = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.stream.close()

    def read_updates(self):
        size = os.fstat(self.stream.fileno()).st_size
        trimmed = False
        if self.initial:
            offset = max(0, size - 65536)
            self.stream.seek(offset)
            trimmed = offset > 0
        elif size < self.stream.tell():
            self.stream.seek(0)
            self.decoder.reset()
        data = self.stream.read(65536)
        if trimmed:
            data = data.partition(b'\n')[2]
        text = self.decoder.decode(data, final=False)
        if self.initial:
            text = ''.join(text.splitlines(keepends=True)[-self.history_lines:])
            self.initial = False
        text = _ANSI.sub('', text)
        return ''.join(c for c in text if c >= ' ' or c in '\n\t')


def open_log_window(path):
    """Немедленно возвращается в меню; повторный выбор не создаёт дубликат."""
    global _window_process
    if _window_process is not None and _window_process.poll() is None:
        return True
    if sys.platform != 'win32':
        return False
    path = str(Path(path).resolve())
    if getattr(sys, 'frozen', False):
        command = [sys.executable, '--log-window', path]
    else:
        command = [sys.executable, '-u', str(Path(__file__).resolve()), path]
    try:
        _window_process = subprocess.Popen(command, creationflags=subprocess.CREATE_NEW_CONSOLE,
                                           close_fds=True)
        return True
    except OSError:
        _window_process = None
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', help='Файл текущей сессии Flowery')
    parser.add_argument('--once', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    use_color = _supports_color(sys.stdout)
    print('Flowery — живой журнал')
    print('Закройте это окно или нажмите Ctrl+C. Прокси продолжит работу.')
    print(format_color_legend(enable_color=use_color))
    print('Файл: ' + args.path, flush=True)
    active_level = ''
    pending = ''
    try:
        with LogTail(args.path) as tail:
            while True:
                text = tail.read_updates()
                if text:
                    chunk = pending + text
                    if args.once:
                        pending = ''
                        lines = chunk.splitlines(keepends=True)
                    else:
                        lines = chunk.splitlines(keepends=True)
                        if lines and not lines[-1].endswith('\n'):
                            pending = lines.pop()
                        else:
                            pending = ''
                    if lines:
                        rendered = []
                        for ln in lines:
                            colored, active_level = colorize_log_line(
                                ln, enable_color=use_color, active_level=active_level
                            )
                            rendered.append(colored)
                        print(''.join(rendered), end='', flush=True)
                if args.once:
                    if pending:
                        colored, active_level = colorize_log_line(
                            pending, enable_color=use_color, active_level=active_level
                        )
                        print(colored, end='', flush=True)
                    return 0
                time.sleep(.2)
    except KeyboardInterrupt:
        return 0
    except OSError as error:
        print('Не удалось прочитать журнал: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
