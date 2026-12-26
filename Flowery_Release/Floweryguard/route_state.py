"""Единое состояние маршрутов Flowery v2.0 (RouteState + SYN-tarpit cooldown).

Объединяет наблюдения о здоровье маршрутов (RouteHealth), доказательствах
передачи (RouteEvidence), резервном поиске (RecoveryRoutes) и защите от
временного SYN-дропа ТСПУ (cooldown 15с -> 45с -> 120с на конкретный
(network, host, port, ip), без бана IP для других доменов).
"""

from collections import OrderedDict
import threading
import time
from typing import Dict, List, Optional, Tuple

try:
    from flowguard.route_health import RouteHealth, TransferProgress
    from flowguard.route_evidence import RouteEvidence, RouteKey, Observation
    from flowguard.route_recovery import RecoveryRoutes
except ImportError:
    from Floweryguard.route_health import RouteHealth, TransferProgress
    from Floweryguard.route_evidence import RouteEvidence, RouteKey, Observation
    from Floweryguard.route_recovery import RecoveryRoutes


class SynCooldownTracker:
    """Ограничивает число повторных подключений к IP, ушедшему в SYN-timeout / tarpit.

    На современных ТСПУ серия неудачных попыток вызывает временный сброс TCP SYN
    к кортежу (src, dst, port). Экспоненциальный cooldown (15с -> 45с -> 120с)
    не позволяет прокси бить 56 попыток подряд в один и тот же узел.
    """

    COOLDOWN_STEPS = (15.0, 45.0, 120.0)
    WINDOW_SECONDS = 60.0
    MAX_ATTEMPTS_PER_WINDOW = 2

    def __init__(self, clock=time.monotonic, max_entries: int = 2048):
        self._clock = clock
        self._max_entries = max_entries
        self._lock = threading.Lock()
        # (network, host, port, ip) -> [strikes, cooldown_until, attempt_times]
        self._state: "OrderedDict[Tuple[str, str, int, str], List]" = OrderedDict()

    @staticmethod
    def _key(network: str, host: str, port: int, ip: str) -> Tuple[str, str, int, str]:
        return (network or "default", (host or "").lower().rstrip("."), int(port or 443), ip)

    def _trim_locked(self) -> None:
        while len(self._state) > self._max_entries:
            self._state.popitem(last=False)

    def is_cooling_down(self, network: str, host: str, port: int, ip: str) -> bool:
        """True, если IP сейчас находится на паузе после SYN-отказов."""
        if not ip:
            return False
        now = self._clock()
        k = self._key(network, host, port, ip)
        with self._lock:
            entry = self._state.get(k)
            if not entry:
                return False
            strikes, until, attempts = entry
            if until > now:
                self._state.move_to_end(k)
                return True
            recent = [t for t in attempts if now - t < self.WINDOW_SECONDS]
            if len(recent) >= self.MAX_ATTEMPTS_PER_WINDOW:
                return True
            entry[2] = recent
            return False

    def record_syn_failure(self, network: str, host: str, port: int, ip: str) -> float:
        """Регистрирует SYN-отказ / connect_fail и возвращает длительность cooldown (с)."""
        if not ip:
            return 0.0
        now = self._clock()
        k = self._key(network, host, port, ip)
        with self._lock:
            entry = self._state.get(k)
            if not entry:
                entry = [0, 0.0, []]
                self._state[k] = entry
            strikes, _until, attempts = entry
            strikes = min(strikes + 1, len(self.COOLDOWN_STEPS))
            cooldown = self.COOLDOWN_STEPS[strikes - 1]
            attempts = [t for t in attempts if now - t < self.WINDOW_SECONDS]
            attempts.append(now)
            self._state[k] = [strikes, now + cooldown, attempts]
            self._state.move_to_end(k)
            self._trim_locked()
            return cooldown

    def record_success(self, network: str, host: str, port: int, ip: str) -> None:
        """Снимает cooldown при успешном соединении/прогрессе."""
        if not ip:
            return
        k = self._key(network, host, port, ip)
        with self._lock:
            self._state.pop(k, None)

    def clear(self) -> None:
        with self._lock:
            self._state.clear()


class RouteState:
    """Единый фасад маршрутного состояния поверх RouteHealth, RouteEvidence, RecoveryRoutes и SynCooldownTracker."""

    def __init__(
        self,
        route_health: Optional[RouteHealth] = None,
        route_evidence: Optional[RouteEvidence] = None,
        route_recovery: Optional[RecoveryRoutes] = None,
        syn_cooldown: Optional[SynCooldownTracker] = None,
    ):
        self.health = route_health if route_health is not None else RouteHealth()
        self.evidence = route_evidence if route_evidence is not None else RouteEvidence()
        self.recovery = route_recovery if route_recovery is not None else RecoveryRoutes()
        self.syn_cooldown = syn_cooldown if syn_cooldown is not None else SynCooldownTracker()

    def filter_candidates(self, network: str, host: str, port: int, candidates: List[str]) -> List[str]:
        """Ставит адреса без SYN-cooldown раньше охлаждаемых, не выбрасывая их полностью, если других нет."""
        ready: List[str] = []
        cooling: List[str] = []
        for ip in candidates:
            if not ip:
                continue
            if self.syn_cooldown.is_cooling_down(network, host, port, ip):
                cooling.append(ip)
            else:
                ready.append(ip)
        return ready if ready else cooling

    def record_connect_failure(self, network: str, host: str, port: int, ip: str) -> float:
        """Учитывает сбой TCP SYN / connect_fail только для (network, host, port, ip)."""
        self.health.record(network, host, port, ip, "suspect")
        return self.syn_cooldown.record_syn_failure(network, host, port, ip)

    def record_transfer_outcome(
        self,
        network: str,
        host: str,
        port: int,
        ip: str,
        strategy: str,
        outcome: str,
    ) -> None:
        """Учитывает итог передачи на конкретном маршруте."""
        if outcome == "progress":
            self.syn_cooldown.record_success(network, host, port, ip)
            self.health.record(network, host, port, ip, "progress")
            self.health.record_strategy(network, host, port, ip, strategy, "progress")
        elif outcome == "suspect":
            self.health.record(network, host, port, ip, "suspect")
            self.health.record_strategy(network, host, port, ip, strategy, "suspect")

    def clear(self) -> None:
        """Полная очистка всех маршрутных кэшей и cooldown (например, после сна/смены сети)."""
        self.health.clear()
        self.evidence.clear()
        self.recovery.clear()
        self.syn_cooldown.clear()


__all__ = [
    "RouteState",
    "SynCooldownTracker",
    "TransferProgress",
    "RouteHealth",
    "RouteEvidence",
    "RouteKey",
    "Observation",
    "RecoveryRoutes",
]
