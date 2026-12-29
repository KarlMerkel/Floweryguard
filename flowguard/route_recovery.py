"""Ограниченные TLS-пробы резервных маршрутов без повторения запросов клиента."""
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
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
from .probe_scheduler import ProbeScheduler


# Резервные кандидаты CDN, не принудительные маршруты. Каждый требует проверки
# сертификата целевого имени; пользовательский трафик остаётся сквозным TLS.
CDN_RECOVERY_CANDIDATES = ('8.6.112.0', '8.47.69.0')


def recovery_tls_port_allowed(host, port):
    """HTTPS и наблюдавшиеся TLS-порты голосовых шлюзов; UDP сюда не входит."""
    host = (host or '').lower().rstrip('.')
    voice_host = host == 'discord.media' or host.endswith('.discord.media')
    return port == 443 or (voice_host and port in (2053, 2083, 2087))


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
        if not address.is_global or not recovery_tls_port_allowed(host, port) or timeout <= 0:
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
    """Общий ограниченный поиск и отдельный кэш проверенных TLS-кандидатов."""

    def __init__(self, probe=None, clock=time.monotonic, evidence=None, max_pending=16):
        self._probe = probe
        self._evidence = evidence
        self._clock = clock
        self._lock = threading.Lock()
        self._scheduler = ProbeScheduler(self._scheduled_probe, max_active=4)
        self._background_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix='RouteRecoveryControl')
        self._background_tasks = {}
        self._max_pending = max(1, int(max_pending))
        self._states = OrderedDict()
        self._generation = 0
        self._closed = False

    def _scheduled_probe(self, scope, pair, timeout):
        network, host, port, generation = scope
        return self._run_probe(network, host, port, pair[0], pair[1], timeout, generation)

    def _run_probe(self, network, host, port, ip, strategy, timeout, generation=None):
        started = time.monotonic()
        if self._probe is None:
            result = probe_tls_route(host, port, ip, strategy, timeout)
        else:
            valid = self._probe(host, port, ip, strategy, timeout)
            result = TlsProbeResult('tls_verified' if valid else 'tls_error',
                                    'tls', time.monotonic() - started)
        with self._lock:
            state = self._states.get(self._key(network, host, port))
            current = not self._closed and (generation is None or
                       state is not None and state['generation'] == generation)
        if self._evidence is not None and current:
            self._evidence.record(Observation(
                RouteKey(network, host, port, ip, strategy), uuid.uuid4().hex,
                'probe', result.outcome, started, time.monotonic()))
        if result.verified and current:
            with self._lock:
                state = self._states.get(self._key(network, host, port))
                if (not self._closed and state is not None
                        and (generation is None or state['generation'] == generation)
                        and (state['route'] is None or state['expires'] <= self._clock())):
                    state['route'] = (ip, strategy)
                    state['expires'] = self._clock() + 60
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
            if state and (ip in state['pending_ips'] or
                          state['route'] is not None and state['route'][0] == ip):
                self._generation += 1
                state['generation'] = self._generation
                state['cooldowns'].clear()
                if state['route'] and state['route'][0] == ip:
                    state['route'] = None
                    state['expires'] = 0

    def find(self, network, host, port, pairs, timeout, cancelled=None):
        deadline = time.monotonic() + timeout
        pairs = tuple(dict.fromkeys(pairs))
        if self._closed or timeout <= 0 or not pairs or (cancelled is not None and cancelled()):
            return None
        key = self._key(network, host, port)
        with self._lock:
            if self._closed:
                return None
            state = self._states.get(key)
            if state is None:
                self._generation += 1
                state = dict(route=None, expires=0, generation=self._generation,
                             cooldowns=OrderedDict(), pending_ips={})
                self._states[key] = state
            self._states.move_to_end(key)
            while len(self._states) > 128:
                self._states.popitem(last=False)
            now = self._clock()
            if state['route'] in pairs and state['expires'] > now:
                return state['route']
            if state['cooldowns'].get(pairs, 0) > now:
                return None
            generation = state['generation']
            ips = {ip for ip, _ in pairs}
            for ip in ips:
                state['pending_ips'][ip] = state['pending_ips'].get(ip, 0) + 1

        try:
            def stopped():
                if cancelled is not None and cancelled():
                    return True
                with self._lock:
                    return (self._closed or self._states.get(key) is not state
                            or state['generation'] != generation)

            result = self._scheduler.run(key + (generation,), pairs,
                                         max(0, deadline - time.monotonic()), cancelled=stopped)
            logging.getLogger('Flowery.Recovery').debug(
                '[Общий поиск] %s:%s результат=%s кандидатов=%s поколение=%s',
                host, port, result.status, len(pairs), generation)
            if stopped():
                return None
            with self._lock:
                if self._closed or self._states.get(key) is not state or state['generation'] != generation:
                    return None
                if result.status == 'found':
                    state['route'] = result.route
                    state['expires'] = self._clock() + 60
                    return result.route
                if result.status == 'exhausted':
                    state['cooldowns'][pairs] = self._clock() + 5
                    state['cooldowns'].move_to_end(pairs)
                    while len(state['cooldowns']) > 8:
                        state['cooldowns'].popitem(last=False)
            return None
        finally:
            with self._lock:
                for ip in ips:
                    state['pending_ips'][ip] -= 1
                    if not state['pending_ips'][ip]:
                        del state['pending_ips'][ip]

    def schedule(self, callback, key=None):
        """Ограниченный пул фоновых задач с дедупликацией по области (network, host, port)."""
        with self._lock:
            if self._closed:
                return False
            for task_key, future in list(self._background_tasks.items()):
                if future.done():
                    del self._background_tasks[task_key]
            if len(self._background_tasks) >= self._max_pending:
                return False
            # Вызовы без ключа (обратная совместимость) ограничены одной задачей за раз;
            # вызовы с key=(network, host, port) дедуплицируются по области и идут параллельно.
            task_id = key
            if task_id in self._background_tasks:
                return False
            self._background_tasks[task_id] = self._background_pool.submit(
                self._run_background, callback)
            return True

    def clear(self):
        """Сбрасывает кэш проверенных маршрутов и инвалидирует активные поколения проб."""
        with self._lock:
            self._generation += 1
            self._states.clear()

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
            for future in self._background_tasks.values():
                future.cancel()
            self._background_tasks.clear()
        # Уже начатые пробы имеют общий короткий deadline; новых задач не будет.
        self._scheduler.close()
        self._background_pool.shutdown(wait=False)
