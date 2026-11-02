"""Общие поиски маршрутов с ограниченными ресурсами и сроком каждого клиента."""
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import math
import threading
import time


@dataclass(frozen=True)
class SearchResult:
    status: str
    route: object = None


@dataclass
class _Search:
    scope: tuple
    candidates: tuple
    waiters: dict = field(default_factory=dict)
    index: int = 0
    active: int = 0
    turn: int = 0
    result: object = None


class ProbeScheduler:
    """Сетевые задачи создаются только для свободных работников, без очереди в executor."""

    def __init__(self, probe, max_active=2, max_searches=32, max_waiters=128, probe_timeout=2.5):
        if (min(max_active, max_searches, max_waiters) < 1
                or not math.isfinite(probe_timeout) or probe_timeout <= 0):
            raise ValueError('Ограничения планировщика должны быть положительными')
        self._probe = probe
        self._max_active = max_active
        self._max_searches = max_searches
        self._max_waiters = max_waiters
        self._probe_timeout = probe_timeout
        self._condition = threading.Condition(threading.RLock())
        self._pool = ThreadPoolExecutor(max_workers=max_active, thread_name_prefix='RouteProbe')
        self._searches = OrderedDict()
        self._active = {}
        self._closed = False
        self._dispatching = False
        self._turn = 0

    def _prune_locked(self):
        now = time.monotonic()
        for key, search in list(self._searches.items()):
            for waiter, deadline in list(search.waiters.items()):
                if deadline <= now:
                    del search.waiters[waiter]
            if not search.waiters and not search.active:
                del self._searches[key]

    def _dispatch_locked(self):
        # Мгновенно закончившаяся Future может вызвать callback в этом же потоке.
        if self._closed or self._dispatching:
            return
        self._dispatching = True
        try:
            self._prune_locked()
            while len(self._active) < self._max_active:
                eligible = [search for search in self._searches.values()
                            if search.waiters and search.result is None
                            and search.index < len(search.candidates)]
                if not eligible:
                    break
                # Сначала хосты без работающих проб, затем очередность обслуживания.
                # Поколения и разные ограничения одного хоста не дают ему лишний приоритет.
                active_by_host = {}
                for running, _ in self._active.values():
                    host = running.scope[:3]
                    active_by_host[host] = active_by_host.get(host, 0) + 1
                search = min(eligible, key=lambda item: (
                    active_by_host.get(item.scope[:3], 0), item.turn))
                pair = search.candidates[search.index]
                search.index += 1
                self._turn += 1
                search.turn = self._turn
                # Собственный предел общей пробы не растёт при присоединении клиентов.
                future = self._pool.submit(self._probe, search.scope, pair, self._probe_timeout)
                search.active += 1
                self._active[future] = search, pair
                future.add_done_callback(self._completed)
                self._prune_locked()
        finally:
            self._dispatching = False

    def _completed(self, future):
        with self._condition:
            search, pair = self._active.pop(future)
            search.active -= 1
            self._prune_locked()
            try:
                valid = future.result()
            except Exception:
                valid = False
            if valid and search.waiters and not self._closed and search.result is None:
                search.result = pair
            self._dispatch_locked()
            self._condition.notify_all()

    def run(self, scope, candidates, timeout, cancelled=None):
        """Один вызов проходит кандидатов до результата/срока, не повторяя одну пару."""
        if not math.isfinite(timeout) or timeout <= 0:
            return SearchResult('timeout')
        candidates = tuple(dict.fromkeys(candidates))
        if not candidates:
            return SearchResult('exhausted')
        key = tuple(scope), candidates
        deadline = time.monotonic() + timeout
        waiter = object()
        search = None
        try:
            while True:
                if cancelled is not None and cancelled():
                    return SearchResult('cancelled')
                with self._condition:
                    if self._closed:
                        return SearchResult('closed')
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return SearchResult('timeout' if search is not None else 'capacity_timeout')
                    if search is None:
                        self._prune_locked()
                        shared = self._searches.get(key)
                        if shared is None and len(self._searches) < self._max_searches:
                            shared = _Search(tuple(scope), candidates)
                            self._searches[key] = shared
                        if shared is not None and len(shared.waiters) < self._max_waiters:
                            search = shared
                            search.waiters[waiter] = deadline
                    self._dispatch_locked()
                    if search is not None:
                        if search.result is not None:
                            return SearchResult('found', search.result)
                        if search.index == len(candidates) and not search.active:
                            return SearchResult('exhausted')
                    self._condition.wait(min(.05, remaining))
        finally:
            if search is not None:
                with self._condition:
                    search.waiters.pop(waiter, None)
                    self._prune_locked()
                    self._dispatch_locked()
                    self._condition.notify_all()

    def snapshot(self):
        """Счётчики для диагностики и проверки границ, без доменов и содержимого запросов."""
        with self._condition:
            return {'active': len(self._active), 'searches': len(self._searches),
                    'waiters': sum(len(search.waiters) for search in self._searches.values()),
                    'queued': sum(search.result is None and search.index < len(search.candidates)
                                  and bool(search.waiters) for search in self._searches.values())}

    def close(self):
        with self._condition:
            self._closed = True
            for future in list(self._active):
                future.cancel()
            self._condition.notify_all()
        # Уже выполняющиеся пробы завершаются по своему короткому сетевому сроку.
        self._pool.shutdown(wait=False)
