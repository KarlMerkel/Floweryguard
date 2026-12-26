"""Факты отдельных попыток; оценка HTTPS не выводится из размера TLS-потока."""
from collections import OrderedDict
from dataclasses import dataclass, replace
import math
import threading
import time
from typing import Optional


CLIENT_OUTCOMES = frozenset({
    'transfer_progress', 'idle_unknown', 'client_closed', 'transport_closed',
    'client_delivery_error', 'upstream_write_error', 'incomplete_record',
    'response_timeout', 'server_error', 'stopped', 'unknown',
})
PROBE_OUTCOMES = frozenset({
    'tls_verified', 'tls_timeout', 'tls_error', 'certificate_error', 'tcp_error',
})
CONTROL_OUTCOMES = frozenset({'control_complete', 'control_failed'})
SUSPECT_OUTCOMES = frozenset({
    'incomplete_record', 'response_timeout', 'server_error', 'upstream_write_error',
    'control_failed',
})


def classify_transfer(progress, reason):
    """Классифицирует факт завершения, не угадывая состояние зашифрованного HTTP."""
    if reason in ('client_eof', 'client_reset'):
        return 'client_closed'
    if reason == 'stopped':
        return 'stopped'
    if reason == 'client_write_error':
        return 'client_delivery_error'
    if reason in ('idle_timeout', 'server_eof', 'server_error') and progress.incomplete_record:
        return 'incomplete_record'
    if reason == 'idle_timeout':
        return 'response_timeout' if ((progress.client_bytes and not progress.server_bytes) or progress.stall_window) else 'idle_unknown'
    if reason == 'server_eof':
        return 'transport_closed'
    if reason == 'server_error':
        return 'server_error'
    return 'unknown'


@dataclass(frozen=True)
class RouteKey:
    network: str
    host: str
    port: int
    ip: str
    strategy: str

    def __post_init__(self):
        object.__setattr__(self, 'host', self.host.lower().rstrip('.'))
        if not all((self.network, self.host, self.ip, self.strategy)) or not 0 < self.port <= 65535:
            raise ValueError('Неполный ключ наблюдения маршрута')


@dataclass(frozen=True)
class Observation:
    route: RouteKey
    attempt_id: str
    source: str
    outcome: str
    started_at: float
    observed_at: float
    sent_bytes: int = 0
    received_bytes: int = 0
    progress_observed: bool = False

    def __post_init__(self):
        allowed = {'client': CLIENT_OUTCOMES, 'probe': PROBE_OUTCOMES,
                   'control': CONTROL_OUTCOMES}
        if self.outcome not in allowed.get(self.source, ()) or not self.attempt_id:
            raise ValueError('Несовместимые источник и результат наблюдения')
        if (not math.isfinite(self.started_at) or not math.isfinite(self.observed_at)
                or self.started_at < 0 or self.observed_at < self.started_at
                or self.sent_bytes < 0 or self.received_bytes < 0):
            raise ValueError('Некорректные время или объём наблюдения')
        if self.outcome == 'transfer_progress':
            object.__setattr__(self, 'progress_observed', True)

    @property
    def http_complete(self) -> Optional[bool]:
        # Полноту подтверждает только собственный завершённый контрольный запрос.
        # Даже его неудача может означать отсутствие ответа, а не неполное тело.
        return True if self.source == 'control' and self.outcome == 'control_complete' else None

    @property
    def terminal(self):
        return self.outcome != 'transfer_progress'


@dataclass(frozen=True)
class EvidenceSummary:
    attempts: int = 0
    progress: int = 0
    suspect: int = 0
    tls_verified: int = 0
    probe_failures: int = 0
    completed_controls: int = 0
    preference: str = 'unknown'


class RouteEvidence:
    """Ограниченная память снимков попыток с независимыми источниками доказательств."""

    def __init__(self, clock=time.monotonic, ttl=300.0, max_routes=1024, max_attempts=16):
        if ttl <= 0 or max_routes < 1 or max_attempts < 1:
            raise ValueError('Ограничения хранилища должны быть положительными')
        self._clock = clock
        self._ttl = ttl
        self._max_routes = max_routes
        self._max_attempts = max_attempts
        self._routes = OrderedDict()
        self._lock = threading.RLock()

    def record(self, observation):
        """Принимает новый снимок; запоздавшее событие не продлевает его срок."""
        with self._lock:
            now = self._clock()
            if observation.observed_at + self._ttl <= now or observation.observed_at > now:
                return False
            samples = self._routes.setdefault(observation.route, OrderedDict())
            key = observation.source, observation.attempt_id
            previous = samples.get(key)
            if previous is not None:
                if (previous.terminal or previous.started_at != observation.started_at
                        or observation.observed_at < previous.observed_at
                        or observation == previous):
                    return False
                observation = replace(observation, progress_observed=(
                    observation.progress_observed or previous.progress_observed))
            samples[key] = observation
            samples.move_to_end(key)
            while len(samples) > self._max_attempts:
                samples.popitem(last=False)
            self._routes.move_to_end(observation.route)
            while len(self._routes) > self._max_routes:
                self._routes.popitem(last=False)
            return True

    def summary(self, route):
        with self._lock:
            samples = self._routes.get(route)
            if samples is None:
                return EvidenceSummary()
            now = self._clock()
            for key, sample in list(samples.items()):
                if sample.observed_at + self._ttl <= now:
                    del samples[key]
            if not samples:
                del self._routes[route]
                return EvidenceSummary()
            events = tuple(samples.values())
        failures = [event for event in events if event.outcome in SUSPECT_OUTCOMES]
        progress = [event for event in events if event.progress_observed
                    and event.outcome not in SUSPECT_OUTCOMES]
        controls = [event for event in events if event.http_complete]
        verified = [event for event in events if event.outcome == 'tls_verified']
        probe_failures = sum(event.source == 'probe' and event.outcome != 'tls_verified'
                             for event in events)
        positive = progress + controls
        preference = 'unknown'
        if failures:
            last_failure = max(event.observed_at for event in failures)
            # Продолжение старого соединения не отменяет отказ нового сеанса.
            recovered = [event for event in positive if event.started_at > last_failure]
            if recovered:
                preference = 'control' if any(event.http_complete for event in recovered) else 'progress'
            else:
                preference = 'mixed' if positive else 'suspect'
        elif controls:
            preference = 'control'
        elif progress:
            preference = 'progress'
        elif verified:
            preference = 'tls_verified'
        return EvidenceSummary(len(events), len(progress), len(failures), len(verified),
                               probe_failures, len(controls), preference)

    def rank(self, candidates):
        """Рекомендация для сравнения политик; не запускает пробы и не обучает селектор."""
        order = {'control': 0, 'progress': 1, 'tls_verified': 2,
                 'unknown': 3, 'mixed': 4, 'suspect': 5}
        return sorted(candidates, key=lambda route: order[self.summary(route).preference])

    def suspect_strategies(self, network, host, port, ip):
        """Свежие отказы точной пары важнее старых положительных подсказок."""
        host = host.lower().rstrip('.')
        with self._lock:
            routes = [route for route in self._routes
                      if (route.network, route.host, route.port, route.ip) ==
                      (network, host, port, ip)]
        return {route.strategy for route in routes
                if self.summary(route).preference in ('suspect', 'mixed')}

    def publish_progress(self, route, publish):
        """Атомарно проверяет новые отказы и обновляет только локальные кэши."""
        with self._lock:
            if self.summary(route).preference in ('suspect', 'mixed'):
                return False
            publish()
            return True

    def clear(self):
        with self._lock:
            self._routes.clear()
