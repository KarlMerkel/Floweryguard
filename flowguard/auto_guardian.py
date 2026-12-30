"""Автономный zero-config модуль самолечения Flowery (AutoGuardian).

Следит за реальными исходами пользовательских соединений по обезличенным
префиксам IPv4 /24 (без сайт-специфичных исключений и без зашитых IP):
- подтверждённый прогресс (>= 64 КБ) укрепляет текущий слот winws2/nfqws2 в памяти;
- серия отказов (`silent_drop`, `post_handshake_stall`, `server_error`) на подсети /24
  автоматически переключает её на следующий рабочий слот с приоритетом безфейковых
  стратегий (2 -> 3 -> 6 -> 4 -> 7 -> 5 -> 1), обновляет `subnet_memory.json` и
  `flowery-seeds.lua` и выполняет мягкую дебаунснутую перезагрузку сидов
  управляемого `winws2`/`nfqws2`.

Строго соблюдает AGENTS.md: только stdlib Python 3.8+, UTF-8 без BOM.
"""

from collections import OrderedDict
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    from flowguard.logger import get_logger
    from flowguard.strategy_synthesizer import SubnetStrategyMemory, ip_to_subnet_prefix
except ImportError:
    from Floweryguard.logger import get_logger
    from Floweryguard.strategy_synthesizer import SubnetStrategyMemory, ip_to_subnet_prefix

logger = get_logger("AutoGuardian")

CANONICAL_SLOTS: Tuple[int, ...] = (1, 2, 3, 4, 5, 6, 7, 8)
NON_FAKE_PREFERRED_SLOTS: Tuple[int, ...] = (3, 2, 6, 4)
FAKE_SLOTS = frozenset({1, 5, 7, 8})
FAILURE_KINDS = frozenset({"silent_drop", "post_handshake_stall", "server_error"})
SUPPORTED_KINDS = frozenset({"progress"}) | FAILURE_KINDS


def _normalize_host_for_match(host: Optional[str]) -> str:
    h = str(host or "").strip().lower()
    if h.startswith("[") and "]" in h:
        h = h[1:h.index("]")]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.rstrip(".")


def _read_hostlist_entries(path: str) -> Tuple[str, ...]:
    if not path or not os.path.isfile(path):
        return ()
    entries: List[str] = []
    seen = set()
    try:
        with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
            for raw in f:
                entry = raw.strip().lower()
                if not entry or entry.startswith("#"):
                    continue
                while entry.startswith("*."):
                    entry = entry[2:]
                entry = entry.strip(".")
                if not entry or "*" in entry or "?" in entry or entry in seen:
                    continue
                seen.add(entry)
                entries.append(entry)
    except OSError:
        return ()
    return tuple(entries)


def _host_in_domain_set(host: str, domains: frozenset) -> bool:
    if not host or not domains:
        return False
    if host in domains:
        return True
    idx = host.find(".")
    while idx != -1:
        parent = host[idx + 1:]
        if parent in domains:
            return True
        idx = host.find(".", idx + 1)
    return False


class AutoGuardian:
    """Наблюдатель и авто-адаптер слотов winws2/nfqws2 по подсетям /24."""

    def __init__(
        self,
        memory: Optional[SubnetStrategyMemory] = None,
        packet_engine: Optional[Any] = None,
        seeds_lua_path: Optional[str] = None,
        network_fp: str = "default",
        *,
        host_filter: Optional[Callable[[str], bool]] = None,
        hostlist_files: Optional[Sequence[str]] = None,
        exclude_files: Optional[Sequence[str]] = None,
        window_sec: float = 120.0,
        failure_threshold: int = 2,
        subnet_cooldown_sec: float = 180.0,
        unproven_retry_sec: float = 25.0,
        reseed_debounce_sec: float = 4.0,
        min_restart_interval_sec: float = 90.0,
        save_interval_sec: float = 15.0,
        max_subnets: int = 512,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ):
        self.memory = memory if memory is not None else SubnetStrategyMemory()
        self.packet_engine = packet_engine
        self.seeds_lua_path = seeds_lua_path
        self.network_fp = network_fp or "default"
        self.host_filter = host_filter
        self.hostlist_files: Tuple[str, ...] = tuple(p for p in (hostlist_files or ()) if p)
        self.exclude_files: Tuple[str, ...] = tuple(p for p in (exclude_files or ()) if p)
        self._hostlist_cache_key: Optional[Tuple[Any, ...]] = None
        self._cached_include_domains: frozenset = frozenset()
        self._cached_exclude_domains: frozenset = frozenset()

        self.window_sec = max(5.0, float(window_sec))
        self.failure_threshold = max(1, int(failure_threshold))
        self.subnet_cooldown_sec = max(0.0, float(subnet_cooldown_sec))
        self.unproven_retry_sec = max(0.0, float(unproven_retry_sec))
        self.reseed_debounce_sec = max(0.05, float(reseed_debounce_sec))
        self.min_restart_interval_sec = max(0.0, float(min_restart_interval_sec))
        self.save_interval_sec = max(1.0, float(save_interval_sec))
        self.max_subnets = max(16, int(max_subnets))

        self._clock = clock
        self._wall_clock = wall_clock
        self._lock = threading.RLock()
        self._running = False

        # prefix -> list[(mono_ts, kind)]
        self._windows: "OrderedDict[str, List[Tuple[float, str]]]" = OrderedDict()
        # prefix -> mono_ts окончания cooldown
        self._cooldowns: Dict[str, float] = {}
        # prefix -> set[slot], уже опробованных в текущей сессии
        self._tried_slots: Dict[str, set] = {}
        # prefix, переключённые на новый слот, но ещё не подтвердившие ни одного progress
        self._unproven_adapted: set = set()
        # prefix -> mono_ts последнего переключения слота
        self._adapted_at: Dict[str, float] = {}
        # история последних адаптаций для диагностики
        self._last_adapted: List[str] = []
        # отслеживание эффективности фейковых слотов для глобального FLOWERY_DEFAULT_STRATEGY
        self._fake_failed_subnets: set = set()
        self._fake_confirmed_subnets: set = set()
        self._adapted_non_fake_slots: Dict[str, int] = {}
        self.default_strategy: Optional[int] = None

        self._dirty_memory = False
        self._last_save_mono = self._clock()
        self._last_restart_mono = -1e18
        self._reseed_pending = False
        self._reseed_timer: Optional[threading.Timer] = None

        self.adaptations_count = 0
        self.restarts_count = 0

    def start(self) -> None:
        """Активирует фоновый режим авто-перезагрузки сидов."""
        with self._lock:
            self._running = True

    def stop(self) -> None:
        """Останавливает таймеры и сбрасывает несохранённую память подсетей."""
        timer: Optional[threading.Timer] = None
        should_flush = False
        with self._lock:
            self._running = False
            timer = self._reseed_timer
            self._reseed_timer = None
            self._reseed_pending = False
            should_flush = self._dirty_memory
            self._dirty_memory = False
        if timer is not None:
            try:
                timer.cancel()
            except Exception:
                pass
        if should_flush:
            self._persist_memory_and_seeds()

    def _current_slot(self, prefix: str, wall_now: float) -> int:
        slot = self.memory.get_slot(self.network_fp, prefix, now=wall_now)
        if slot is not None and slot in CANONICAL_SLOTS:
            return int(slot)
        return 1

    def _next_slot(self, prefix: str, cur_slot: int) -> int:
        tried = self._tried_slots.setdefault(prefix, set())
        tried.add(cur_slot)

        preferred_order = (3, 2, 6, 4, 7, 8, 5, 1)
        if cur_slot in FAKE_SLOTS:
            for candidate in NON_FAKE_PREFERRED_SLOTS:
                if candidate not in tried:
                    return candidate
        for candidate in preferred_order:
            if candidate not in tried:
                return candidate

        # Все слоты по кругу пройдены: начинаем новый цикл с безфейкового приоритета.
        tried.clear()
        tried.add(cur_slot)
        for candidate in preferred_order:
            if candidate != cur_slot:
                return candidate
        return 2 if cur_slot == 1 else 1

    def _prune_window(self, prefix: str, now_mono: float) -> List[Tuple[float, str]]:
        cutoff = now_mono - self.window_sec
        events = self._windows.get(prefix, [])
        if events:
            events = [ev for ev in events if ev[0] >= cutoff]
        if events:
            self._windows[prefix] = events
            self._windows.move_to_end(prefix)
        else:
            self._windows.pop(prefix, None)
        while len(self._windows) > self.max_subnets:
            old_pfx, _ = self._windows.popitem(last=False)
            self._cooldowns.pop(old_pfx, None)
            self._tried_slots.pop(old_pfx, None)
            self._unproven_adapted.discard(old_pfx)
            self._adapted_at.pop(old_pfx, None)
        return events

    def _recompute_default_strategy(self) -> Optional[int]:
        failed_n = len(self._fake_failed_subnets)
        confirmed_n = len(self._fake_confirmed_subnets)
        if failed_n >= 2 and (confirmed_n == 0 or failed_n >= confirmed_n * 2):
            counts: Dict[int, int] = {}
            for sl in self._adapted_non_fake_slots.values():
                if sl in NON_FAKE_PREFERRED_SLOTS:
                    counts[sl] = counts.get(sl, 0) + 1
            if counts:
                chosen = sorted(counts.items(), key=lambda kv: (-kv[1], NON_FAKE_PREFERRED_SLOTS.index(kv[0])))[0][0]
            else:
                chosen = 2
            self.default_strategy = chosen
            return chosen
        self.default_strategy = None
        return None

    def _persist_memory_and_seeds(self) -> None:
        try:
            wall_now = self._wall_clock()
            with self._lock:
                def_strat = self.default_strategy
            if self.memory.path:
                self.memory.save(now=wall_now)
            if self.seeds_lua_path:
                self.memory.write_lua_seeds(
                    self.seeds_lua_path,
                    self.network_fp,
                    now=wall_now,
                    default_strategy=def_strat,
                )
        except Exception as exc:
            logger.debug("[AutoGuardian] Ошибка сохранения памяти/сидов: %s", exc)

    def _engine_active(self) -> bool:
        pe = self.packet_engine
        if pe is None:
            return False
        if not getattr(pe, "is_v2", False):
            return False
        try:
            return bool(pe.is_running())
        except Exception:
            return False

    def _can_reload_engine(self) -> bool:
        if not self._engine_active():
            return False
        pe = self.packet_engine
        if not getattr(pe, "managed_by_us", False):
            return False
        if not hasattr(pe, "reload_seeds"):
            return False
        return True

    def _schedule_soft_reseed(self) -> None:
        with self._lock:
            if not self._can_reload_engine():
                return
            self._reseed_pending = True
            if not self._running:
                return
            if self._reseed_timer is not None and self._reseed_timer.is_alive():
                return
            now_mono = self._clock()
            wait_min = 0.0
            if self._last_restart_mono > -1e17:
                wait_min = max(0.0, self.min_restart_interval_sec - (now_mono - self._last_restart_mono))
            delay = max(self.reseed_debounce_sec, wait_min)
            timer = threading.Timer(delay, self._execute_soft_reseed)
            timer.daemon = True
            self._reseed_timer = timer
            timer.start()

    def _execute_soft_reseed(self) -> None:
        with self._lock:
            self._reseed_timer = None
            if not self._running or not self._reseed_pending:
                return
            now_mono = self._clock()
            if self._last_restart_mono > -1e17 and (now_mono - self._last_restart_mono) < self.min_restart_interval_sec:
                delay = max(self.reseed_debounce_sec, self.min_restart_interval_sec - (now_mono - self._last_restart_mono))
                timer = threading.Timer(delay, self._execute_soft_reseed)
                timer.daemon = True
                self._reseed_timer = timer
                timer.start()
                return
            if not self._can_reload_engine():
                self._reseed_pending = False
                return
            self._reseed_pending = False
            self._last_restart_mono = now_mono
            pe = self.packet_engine

        self._persist_memory_and_seeds()
        try:
            if pe.reload_seeds():
                with self._lock:
                    self.restarts_count += 1
                logger.info("[AutoGuardian] Мягкий перезапуск управляемого движка с обновлённым flowery-seeds.lua выполнен")
        except Exception as exc:
            logger.warning("[AutoGuardian] Не удалось перезагрузить сиды winws2: %s", exc)

    def reload_hostlist(self, force: bool = False) -> Tuple[frozenset, frozenset]:
        """Загружает и кэширует домены hostlist/exclude по сигнатуре (path, mtime, size)."""
        def _sig(paths: Tuple[str, ...]) -> Tuple[Any, ...]:
            items: List[Any] = []
            for p in paths:
                try:
                    st = os.stat(p)
                    items.append((p, st.st_mtime_ns, st.st_size))
                except OSError:
                    items.append((p, None, None))
            return tuple(items)

        key = (_sig(self.hostlist_files), _sig(self.exclude_files))
        with self._lock:
            if not force and key == self._hostlist_cache_key:
                return self._cached_include_domains, self._cached_exclude_domains
            inc: set = set()
            for p in self.hostlist_files:
                inc.update(_read_hostlist_entries(p))
            exc: set = set()
            for p in self.exclude_files:
                exc.update(_read_hostlist_entries(p))
            self._hostlist_cache_key = key
            self._cached_include_domains = frozenset(inc)
            self._cached_exclude_domains = frozenset(exc)
            return self._cached_include_domains, self._cached_exclude_domains

    def _is_host_scoped(self, host: str) -> bool:
        """Проверяет, попадает ли хост в область наблюдения AutoGuardian (точные границы имени)."""
        if self.host_filter is not None:
            try:
                return bool(self.host_filter(host))
            except Exception:
                return False
        if not self.hostlist_files and not self.exclude_files:
            return True
        norm = _normalize_host_for_match(host)
        if not norm:
            return False
        inc, exc = self.reload_hostlist()
        if exc and _host_in_domain_set(norm, exc):
            return False
        if self.hostlist_files:
            return _host_in_domain_set(norm, inc)
        return True

    def on_observation(
        self,
        host: str,
        ip: str,
        port: int = 443,
        kind: str = "",
        tx_bytes: int = 0,
        rx_bytes: int = 0,
    ) -> Optional[int]:
        """Учитывает результат соединения; при деградации /24 подсети возвращает новый слот."""
        if kind not in SUPPORTED_KINDS:
            return None
        # Если пакетный движок прикреплён, но сейчас не запущен (работает user-space fallback),
        # не засоряем память слотов winws2/flowery-seeds.lua чужими отказами.
        if self.packet_engine is not None and not self._engine_active():
            return None
        if not self._is_host_scoped(host):
            return None
        prefix = ip_to_subnet_prefix(ip)
        if not prefix or not prefix.endswith(".0/24"):
            return None

        now_mono = self._clock()
        wall_now = self._wall_clock()
        need_save = False
        need_reseed = False
        new_slot: Optional[int] = None

        with self._lock:
            cur_slot = self._current_slot(prefix, wall_now)

            if kind == "progress":
                self.memory.record(
                    self.network_fp,
                    prefix,
                    cur_slot,
                    ok=True,
                    score=2.5,
                    now=wall_now,
                )
                self._windows.pop(prefix, None)
                self._cooldowns.pop(prefix, None)
                self._unproven_adapted.discard(prefix)
                self._adapted_at.pop(prefix, None)
                # Не сбрасываем историю уже провалившихся слотов при единичном progress:
                # иначе нестабильный слот приводит к зацикливанию 2 -> 3 -> 2 вместо перехода к 6/4/7.
                self._tried_slots.setdefault(prefix, set()).add(cur_slot)
                if cur_slot in FAKE_SLOTS:
                    self._fake_confirmed_subnets.add(prefix)
                    self._fake_failed_subnets.discard(prefix)
                    self._adapted_non_fake_slots.pop(prefix, None)
                elif cur_slot in NON_FAKE_PREFERRED_SLOTS:
                    self._adapted_non_fake_slots[prefix] = cur_slot
                self._recompute_default_strategy()
                self._dirty_memory = True
                if (now_mono - self._last_save_mono) >= self.save_interval_sec:
                    self._last_save_mono = now_mono
                    self._dirty_memory = False
                    need_save = True
            else:
                events = self._prune_window(prefix, now_mono)
                events.append((now_mono, kind))
                self._windows[prefix] = events
                self._windows.move_to_end(prefix)

                cooldown_until = self._cooldowns.get(prefix, 0.0)
                fails = sum(1 for _, ev_kind in events if ev_kind in FAILURE_KINDS)
                progress_cnt = sum(1 for _, ev_kind in events if ev_kind == "progress")
                in_cooldown = now_mono < cooldown_until
                # Для нового, ещё не подтверждённого ни одним progress слота не держим
                # пользователя в 3-минутном кулдауне при серии жёстких отказов.
                unproven_bypass = (
                    in_cooldown
                    and prefix in self._unproven_adapted
                    and progress_cnt == 0
                    and fails >= max(self.failure_threshold, 3)
                    and (now_mono - self._adapted_at.get(prefix, -1e18))
                    >= min(self.subnet_cooldown_sec, self.unproven_retry_sec)
                )
                if (not in_cooldown or unproven_bypass) and fails >= self.failure_threshold and progress_cnt * 2 < fails:
                    next_slot = self._next_slot(prefix, cur_slot)
                    self.memory.record(
                        self.network_fp,
                        prefix,
                        cur_slot,
                        ok=False,
                        stall_16k=(kind == "post_handshake_stall"),
                        score=-5.0 if kind == "post_handshake_stall" else 0.0,
                        now=wall_now,
                    )
                    self.memory.promote_slot(self.network_fp, prefix, next_slot, now=wall_now)
                    if cur_slot in FAKE_SLOTS and next_slot not in FAKE_SLOTS:
                        self._fake_failed_subnets.add(prefix)
                        self._fake_confirmed_subnets.discard(prefix)
                    if next_slot in NON_FAKE_PREFERRED_SLOTS:
                        self._adapted_non_fake_slots[prefix] = next_slot
                    self._recompute_default_strategy()
                    self._cooldowns[prefix] = now_mono + self.subnet_cooldown_sec
                    self._unproven_adapted.add(prefix)
                    self._adapted_at[prefix] = now_mono
                    self._windows.pop(prefix, None)
                    self.adaptations_count += 1
                    self._last_adapted.append(f"{prefix}: {cur_slot}->{next_slot}")
                    if len(self._last_adapted) > 10:
                        del self._last_adapted[:-10]
                    self._dirty_memory = False
                    self._last_save_mono = now_mono
                    need_save = True
                    need_reseed = True
                    new_slot = next_slot
                    logger.info(
                        "[AutoGuardian] Подсеть %s деградировала (%d сбоев/%d прогрессов): "
                        "слот %d -> %d; flowery-seeds.lua обновлён",
                        prefix,
                        fails,
                        progress_cnt,
                        cur_slot,
                        next_slot,
                    )

        if need_save:
            self._persist_memory_and_seeds()
        if need_reseed:
            self._schedule_soft_reseed()
        return new_slot

    def on_network_change(self, network_fp: str) -> None:
        """Переключает контекст сети, очищает окна и экспортирует сиды новой сети."""
        with self._lock:
            self.network_fp = network_fp or "default"
            self._windows.clear()
            self._cooldowns.clear()
            self._tried_slots.clear()
            self._unproven_adapted.clear()
            self._adapted_at.clear()
            self._fake_failed_subnets.clear()
            self._fake_confirmed_subnets.clear()
            self._adapted_non_fake_slots.clear()
            self.default_strategy = None
            self._reseed_pending = False
            timer = self._reseed_timer
            self._reseed_timer = None
        if timer is not None:
            try:
                timer.cancel()
            except Exception:
                pass
        if self.seeds_lua_path:
            try:
                self.memory.write_lua_seeds(self.seeds_lua_path, self.network_fp, now=self._wall_clock())
            except Exception as exc:
                logger.debug("[AutoGuardian] Ошибка экспорта сидов при смене сети: %s", exc)

    def status_summary(self) -> Dict[str, Any]:
        """Возвращает краткую сводку состояния для --status и диагностики."""
        with self._lock:
            seeds = self.memory.export_seeds_for_network(self.network_fp, now=self._wall_clock())
            return {
                "enabled": True,
                "running": self._running,
                "network": self.network_fp,
                "tracked_subnets": len(seeds),
                "adaptations": self.adaptations_count,
                "restarts": self.restarts_count,
                "default_strategy": self.default_strategy,
                "last_adapted": list(self._last_adapted),
            }
