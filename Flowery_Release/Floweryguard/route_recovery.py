"""Ограниченные TLS-пробы резервных маршрутов без повторения запросов клиента."""
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from dataclasses import dataclass
import ipaddress
import logging
import socket
import ssl
import threading
import time
import uuid
from typing import Optional

from .strategy import StrategyExecutor
from .route_evidence import Observation, RouteKey


# Резервные кандидаты CDN, не принудительные маршруты. Каждый требует проверки
# сертификата целевого имени; пользовательский трафик остаётся сквозным TLS.
CDN_RECOVERY_CANDIDATES = ('8.6.112.0', '8.47.69.0')


@dataclass(frozen=True)
class TlsProbeResult:
    outcome: str
    stage: str
    elapsed: float
    error_code: Optional[int] = None

    @property
    def verified(self):
        return self.outcome == 'tls_verified'


def probe_tls_route(host, port, ip, strategy, timeout):
    """Проверяет сертификат и сохраняет причину отказа, не делая HTTP-запросов."""
    started = time.monotonic()
    stage = 'input'

    def result(outcome, error_code=None):
        return TlsProbeResult(outcome, stage, time.monotonic() - started, error_code)

    try:
        address = ipaddress.ip_address(ip)
        if not address.is_global or port != 443 or timeout <= 0:
            return result('tcp_error')
        execute = getattr(StrategyExecutor, strategy, None)
        if execute is None:
            return result('tls_error')
        deadline = time.monotonic() + timeout
        context = ssl.create_default_context()
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = context.wrap_bio(incoming, outgoing, server_hostname=host)
        stage = 'tcp'
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            stage = 'tls'
            first = True
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return result('tls_timeout')
                sock.settimeout(remaining)
                complete = False
                try:
                    tls.do_handshake()
                    complete = True
                except ssl.SSLWantReadError:
                    pass
                data = outgoing.read()
                if data:
                    if first:
                        execute(sock, data, delay=0.001)
                        first = False
                    else:
                        sock.sendall(data)
                if complete:
                    return result('tls_verified')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return result('tls_timeout')
                sock.settimeout(remaining)
                data = sock.recv(65536)
                if not data:
                    return result('tls_error')
                incoming.write(data)
    except ssl.SSLCertVerificationError as error:
        return result('certificate_error', getattr(error, 'verify_code', None))
    except (socket.timeout, TimeoutError):
        return result('tls_timeout' if stage == 'tls' else 'tcp_error')
    except (OSError, ValueError) as error:
        return result('tcp_error' if stage in ('tcp', 'input') else 'tls_error',
                      getattr(error, 'errno', None))


def verify_tls_route(host, port, ip, strategy, timeout):
    """Совместимый булев результат для проверок доступности TLS."""
    return probe_tls_route(host, port, ip, strategy, timeout).verified


class RecoveryRoutes:
    """Не более двух проб одновременно, без очереди сетевых задач и бессрочных результатов."""

    def __init__(self, probe=None, clock=time.monotonic, evidence=None):
        self._probe = probe
        self._evidence = evidence
        self._clock = clock
        self._lock = threading.Lock()
        self._gate = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix='RouteRecovery')
        self._background_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix='RouteRecoveryControl')
        self._background = None
        self._active = []
        self._states = OrderedDict()
        self._closed = False

    def _run_probe(self, network, host, port, ip, strategy, timeout):
        started = time.monotonic()
        if self._probe is None:
            result = probe_tls_route(host, port, ip, strategy, timeout)
        else:
            valid = self._probe(host, port, ip, strategy, timeout)
            result = TlsProbeResult('tls_verified' if valid else 'tls_error',
                                    'tls', time.monotonic() - started)
        if self._evidence is not None and not self._closed:
            self._evidence.record(Observation(
                RouteKey(network, host, port, ip, strategy), uuid.uuid4().hex,
                'probe', result.outcome, started, time.monotonic()))
        logging.getLogger('Flowery.Recovery').debug(
            '[TLS-проба] %s:%s IP=%s техника=%s стадия=%s результат=%s код=%s %.3f с; '
            'полнота_HTTP=неизвестна', host, port, ip, strategy,
            result.stage, result.outcome, result.error_code, result.elapsed)
        return result.verified

    @staticmethod
    def _key(network, host, port):
        return network, host.lower().rstrip('.'), port

    def get(self, network, host, port):
        with self._lock:
            state = self._states.get(self._key(network, host, port))
            if not self._closed and state and state['expires'] > self._clock():
                return state['route']
        return None

    def reject(self, network, host, port, ip):
        with self._lock:
            state = self._states.get(self._key(network, host, port))
            if state and state['route'] and state['route'][0] == ip:
                state['route'] = None
                state['expires'] = 0

    def find(self, network, host, port, pairs, timeout, cancelled=None):
        deadline = time.monotonic() + timeout

        def stopped():
            return (self._closed or time.monotonic() >= deadline
                    or (cancelled is not None and cancelled()))

        if stopped() or not pairs:
            return None
        cached = self.get(network, host, port)
        if cached:
            return cached if cached in pairs else None
        # Ожидание входит в тот же бюджет, новых сетевых задач в очереди нет.
        while not self._gate.acquire(timeout=min(.05, max(0, deadline - time.monotonic()))):
            if stopped():
                return None
            cached = self.get(network, host, port)
            if cached and cached in pairs:
                return cached
        try:
            if stopped():
                return None
            cached = self.get(network, host, port)
            if cached and cached in pairs:
                return cached
            # Победитель предыдущего поиска мог закончиться раньше второй пробы.
            while True:
                with self._lock:
                    pending = [future for future in self._active if not future.done()]
                if stopped():
                    return None
                if not pending:
                    break
                wait(pending, timeout=min(.05, max(0, deadline - time.monotonic())),
                     return_when=FIRST_COMPLETED)
            key = self._key(network, host, port)
            with self._lock:
                if self._closed or any(not future.done() for future in self._active):
                    return None
                now = self._clock()
                state = self._states.setdefault(key, dict(route=None, expires=0, retry=0, cursor=0))
                self._states.move_to_end(key)
                while len(self._states) > 128:
                    self._states.popitem(last=False)
                if now < state['retry']:
                    return None
                state['retry'] = now + 5
                pairs = list(dict.fromkeys(pairs))
                chosen = [pairs[(state['cursor'] + i) % len(pairs)] for i in range(min(2, len(pairs)))]
                state['cursor'] += len(chosen)
                remaining = max(0, deadline - time.monotonic())
                jobs = {self._pool.submit(self._run_probe, network, host, port, ip, strategy, remaining): (ip, strategy)
                        for ip, strategy in chosen}
                self._active = list(jobs)
            pending = set(jobs)
            while pending and not stopped():
                done, pending = wait(pending, timeout=min(.05, max(0, deadline - time.monotonic())),
                                     return_when=FIRST_COMPLETED)
                for future in done:
                    try:
                        valid = future.result()
                    except Exception:
                        valid = False
                    if valid:
                        with self._lock:
                            if stopped():
                                return None
                            state['route'] = jobs[future]
                            state['expires'] = self._clock() + 60
                        return jobs[future]
            return None
        finally:
            self._gate.release()

    def schedule(self, callback):
        """Одна фоновая задача без очереди: обработчик передачи не ждёт сетевых проб."""
        with self._lock:
            if self._closed or (self._background is not None and not self._background.done()):
                return False
            self._background = self._background_pool.submit(self._run_background, callback)
            return True

    @staticmethod
    def _run_background(callback):
        try:
            callback()
        except Exception:
            logging.getLogger('Flowery.Recovery').exception('Ошибка фонового поиска маршрута')

    def close(self):
        with self._lock:
            self._closed = True
            self._states.clear()
            for future in self._active:
                future.cancel()
            if self._background is not None:
                self._background.cancel()
        # Уже начатые пробы имеют общий короткий deadline; новых задач не будет.
        self._pool.shutdown(wait=False)
        self._background_pool.shutdown(wait=False)
