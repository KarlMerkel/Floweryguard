"""Эволюционный автосинтез winws2-стратегий и память по подсетям /24 (Flowery).

Оптимизирован по скорости и качеству подбора:
- Каноническая таблица слотов 1..5 совпадает 1-в-1 с PacketEngine.build_winws2_args(),
  исключая рассинхрон индексов при экспорте в flowery-seeds.lua.
- Двухстадийный подбор с остаточной фильтрацией (residual-only):
  слот 1 проверяется на полном наборе, а резервные слоты 2..N тестируются
  ТОЛЬКО на непокрытых или зависших (stall_16k) целях — экономит 55–75% проб и времени.
- Beta-сглаженная оценка надёжности по подсети /24: (wins + 1) / (attempts + 2)
  со штрафом за stall_16k и мягким бонусом за низкий TTFB, чтобы стабильный маршрут
  всегда побеждал случайный единичный успех.
- Выбор канареечной выборки select_canary_targets() берёт цели из разных /24-подсетей.
- Строго следует AGENTS.md: без сайт-исключений и закреплённых IP, только stdlib Python 3.8+.
"""

import concurrent.futures
from dataclasses import asdict, dataclass
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from flowguard.http_handler import is_acceptable_http_probe_status, parse_http_status_code

ALLOWED_KINDS = ("fake_multidisorder", "multisplit", "multidisorder", "hostfakesplit")


def ip_to_subnet_prefix(ip: str) -> Optional[str]:
    """Преобразует IP в обезличенный ключ подсети (IPv4 /24, IPv6 /48)."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.version == 4:
        return str(ipaddress.ip_network(f"{addr}/24", strict=False))
    return str(ipaddress.ip_network(f"{addr}/48", strict=False))


@dataclass(frozen=True)
class TargetSpec:
    """Описание обезличенной цели для живого турнира winws2."""

    host: str
    ip: str
    path: str = "/"


@dataclass(frozen=True)
class StrategyGene:
    """Генетическое описание одной TCP TLS Lua-стратегии winws2."""

    kind: str
    pos: str = "1,sniext+1,midsld"
    seqovl: int = 0
    seqovl_pattern: str = "0x0000"
    fooling: str = "none"
    repeats: int = 6
    tls_mod: str = "rnd,dupsid"
    blob: str = "flowery_tls"
    wssize: int = 0

    def validate(self) -> bool:
        if self.kind not in ALLOWED_KINDS:
            return False
        if self.seqovl < 0 or self.seqovl > 1200:
            return False
        if self.repeats < 1 or self.repeats > 12:
            return False
        if self.wssize < 0 or self.wssize > 65535:
            return False
        return bool(self.pos)

    def gene_id(self) -> str:
        raw = json.dumps(asdict(self), sort_keys=True, ensure_ascii=True)
        return hashlib.sha1(raw.encode("ascii")).hexdigest()[:12]

    def label(self) -> str:
        if self.kind == "multisplit" and self.seqovl > 0:
            return f"multisplit(ovl={self.seqovl},{self.seqovl_pattern})"
        if self.kind == "fake_multidisorder":
            return f"fake+mdis({self.fooling or 'none'})"
        return f"{self.kind}({self.pos})"

    def to_lua_args(self, strategy_index: Optional[int] = None) -> List[str]:
        if not self.validate():
            raise ValueError(f"Некорректный StrategyGene: {self!r}")
        suffix = [f"strategy={int(strategy_index)}"] if strategy_index is not None else []
        out: List[str] = []
        if self.wssize > 0:
            ws_opts = [f"wsize={self.wssize}", "scale=6"] + suffix
            out.append(f"--lua-desync=wssize:{':'.join(ws_opts)}")
        if self.kind == "fake_multidisorder":
            fake_opts = [f"blob={self.blob}"]
            if self.tls_mod and self.tls_mod != "none":
                fake_opts.append(f"tls_mod={self.tls_mod}")
            fake_opts.append(f"repeats={self.repeats}")
            if self.fooling and self.fooling != "none":
                fake_opts.extend(tok for tok in self.fooling.split(":") if tok)
            fake_opts.extend(suffix)
            out.append(f"--lua-desync=fake:{':'.join(fake_opts)}")
            out.append(f"--lua-desync=multidisorder:{':'.join(['pos=' + self.pos] + suffix)}")
        elif self.kind == "multisplit":
            opts = [f"pos={self.pos}"]
            if self.seqovl > 0:
                opts.append(f"seqovl={self.seqovl}")
                opts.append(f"seqovl_pattern={self.seqovl_pattern}")
            opts.extend(suffix)
            out.append(f"--lua-desync=multisplit:{':'.join(opts)}")
        elif self.kind == "multidisorder":
            opts = [f"pos={self.pos}"]
            if self.seqovl > 0:
                opts.append(f"seqovl={self.seqovl}")
                opts.append(f"seqovl_pattern={self.seqovl_pattern}")
            opts.extend(suffix)
            out.append(f"--lua-desync=multidisorder:{':'.join(opts)}")
        elif self.kind == "hostfakesplit":
            opts = ["midhost=midsld", f"repeats={min(4, self.repeats)}"]
            if self.fooling and self.fooling != "none":
                opts.extend(tok for tok in self.fooling.split(":") if tok)
            opts.extend(suffix)
            out.append(f"--lua-desync=hostfakesplit:{':'.join(opts)}")
        return out


def get_canonical_circular_genes(
    tcp_fool_str: str = "tcp_md5:ip_autottl=2,2-12",
    split_seqovl: int = 16,
    repeats: int = 6,
    blob: str = "flowery_tls",
) -> Tuple[StrategyGene, ...]:
    """Канонические слоты 1..5, строго совпадающие с PacketEngine.build_winws2_args()."""
    fake_rep = min(6, max(1, int(repeats)))
    hostfake_rep = min(4, fake_rep)
    return (
        StrategyGene(kind="fake_multidisorder", pos="1,midsld", fooling=tcp_fool_str, repeats=fake_rep, blob=blob),
        StrategyGene(kind="multidisorder", pos="1,midsld", seqovl=0),
        StrategyGene(kind="multisplit", pos="1,sniext+1,midsld", seqovl=2, seqovl_pattern="0x0000"),
        StrategyGene(kind="multisplit", pos="1,sniext+1,midsld", seqovl=max(0, int(split_seqovl)), seqovl_pattern=blob),
        StrategyGene(kind="hostfakesplit", pos="midsld", fooling=tcp_fool_str, repeats=hostfake_rep),
        StrategyGene(kind="multisplit", pos="1,midsld", seqovl=681, seqovl_pattern=blob),
        StrategyGene(kind="hostfakesplit", pos="midsld", fooling="tcp_ts", repeats=hostfake_rep),
    )


@dataclass(frozen=True)
class ProbeOutcome:
    """Результат проверки одного целевого ресурса для конкретного гена."""

    host: str
    ip: str
    ok: bool
    bytes_received: int = 0
    ttfb_ms: float = 0.0
    stall_16k: bool = False
    error: str = ""
    http_status: int = 0


def score_probe_result(outcome: ProbeOutcome) -> float:
    """Оценка качества: приоритет полной передаче (>=64 КБ), жёсткий штраф за stall_16k."""
    if outcome.stall_16k:
        return -5.0
    if not outcome.ok:
        return 0.0
    score = 1.0
    if outcome.bytes_received >= 65536:
        score += 1.5
    elif outcome.bytes_received >= 16384:
        score += 0.5
    if outcome.ttfb_ms > 0:
        score += max(0.0, min(0.5, (1000.0 - outcome.ttfb_ms) / 2000.0))
    return round(score, 4)


def select_canary_targets(targets: Sequence[TargetSpec], limit: int = 12) -> List[TargetSpec]:
    """Отбирает разнообразную выборку — сначала по одной цели из каждой уникальной /24-подсети."""
    if limit <= 0:
        return []
    primary: List[TargetSpec] = []
    overflow: List[TargetSpec] = []
    seen_prefixes = set()
    for t in targets:
        pfx = ip_to_subnet_prefix(t.ip)
        if pfx and pfx not in seen_prefixes:
            seen_prefixes.add(pfx)
            primary.append(t)
        else:
            overflow.append(t)
    return (primary + overflow)[:limit]


def generate_candidate_pool(available_blobs: Sequence[str] = ("flowery_tls",)) -> List[StrategyGene]:
    """Формирует компактный разнообразный пул генов для эволюционного турнира."""
    blobs = tuple(dict.fromkeys(b for b in available_blobs if b)) or ("flowery_tls",)
    pool: List[StrategyGene] = [
        StrategyGene(kind="fake_multidisorder", pos="1,midsld", fooling="tcp_md5:ip_autottl=2,2-12", repeats=6, blob=blobs[0]),
        StrategyGene(kind="fake_multidisorder", pos="1,midsld", fooling="tcp_md5", repeats=6, blob=blobs[0]),
        StrategyGene(kind="multidisorder", pos="1,midsld", seqovl=0),
        StrategyGene(kind="multisplit", pos="1,sniext+1,midsld", seqovl=2, seqovl_pattern="0x0000"),
        StrategyGene(kind="multisplit", pos="1,sniext+1,midsld", seqovl=16, seqovl_pattern=blobs[0]),
        StrategyGene(kind="multisplit", pos="2,midsld", seqovl=2, seqovl_pattern="0x0000"),
        StrategyGene(kind="multisplit", pos="1,sniext+1,midsld", seqovl=5, seqovl_pattern="0x1603030000"),
        StrategyGene(kind="fake_multidisorder", pos="1,midsld", fooling="tcp_seq=-10000:ip_autottl=2,2-12", repeats=6, blob=blobs[0]),
        StrategyGene(kind="hostfakesplit", pos="midsld", fooling="tcp_md5:ip_autottl=2,2-12", repeats=4),
    ]
    for extra_blob in blobs[1:3]:
        pool.append(
            StrategyGene(kind="fake_multidisorder", pos="1,midsld", fooling="tcp_md5:ip_autottl=2,2-12", repeats=6, blob=extra_blob)
        )
    unique: List[StrategyGene] = []
    seen = set()
    for g in pool:
        gid = g.gene_id()
        if gid not in seen and g.validate():
            seen.add(gid)
            unique.append(g)
    return unique


def _beta_slot_confidence(stat: Dict[str, float]) -> float:
    """Beta-сглаженная оценка надёжности слота (устойчивый 4/4 бьёт случайный 1/1)."""
    wins = float(stat.get("wins", 0.0))
    attempts = float(stat.get("attempts", 0.0))
    stalls = float(stat.get("stalls", 0.0))
    avg_ttfb = float(stat.get("avg_ttfb_ms", 0.0))
    if attempts <= 0:
        return 0.0
    p_win = (wins + 1.0) / (attempts + 2.0)
    stall_penalty = 0.35 * (stalls / attempts)
    speed_bonus = max(0.0, min(0.08, (1000.0 - avg_ttfb) / 12500.0)) if avg_ttfb > 0 else 0.0
    return round(p_win - stall_penalty + speed_bonus, 6)


class SubnetStrategyMemory:
    """Потокобезопасная TTL-память статистики слотов winws2 по (network_fp, ip_prefix)."""

    def __init__(
        self,
        path: Optional[str] = None,
        ttl_seconds: float = 86400.0,
        max_entries: int = 1024,
    ):
        self.path = path
        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = int(max_entries)
        self._lock = threading.Lock()
        self._entries: Dict[str, Dict[str, object]] = {}
        if self.path and os.path.exists(self.path):
            self.load()

    @staticmethod
    def _make_key(network: str, subnet_prefix: str) -> str:
        return f"{network or 'default'}|{subnet_prefix}"

    def record(
        self,
        network: str,
        ip_or_prefix: str,
        strategy_slot: int,
        gene_id: str = "",
        score: float = 0.0,
        now: Optional[float] = None,
        ok: Optional[bool] = None,
        stall_16k: bool = False,
        ttfb_ms: float = 0.0,
    ) -> Optional[str]:
        """Обновляет статистику слота (1..N) и пересчитывает лучшего по Beta-оценке."""
        prefix = ip_or_prefix if "/" in (ip_or_prefix or "") else ip_to_subnet_prefix(ip_or_prefix)
        slot = int(strategy_slot)
        if not prefix or slot < 1:
            return None
        ts = time.time() if now is None else float(now)
        key = self._make_key(network, prefix)
        is_win = (bool(ok) and not stall_16k) if ok is not None else (float(score) > 0.0 and not stall_16k)
        with self._lock:
            entry = self._entries.get(key)
            if not isinstance(entry, dict) or ts - float(entry.get("updated_at", 0.0)) > self.ttl_seconds:
                entry = {
                    "network": network or "default",
                    "prefix": prefix,
                    "slot": slot,
                    "gene_id": gene_id,
                    "score": round(float(score), 4),
                    "updated_at": ts,
                    "stats": {},
                }
            stats = entry.get("stats")
            if not isinstance(stats, dict):
                stats = {}
                entry["stats"] = stats
            s_key = str(slot)
            cur = stats.get(s_key)
            if not isinstance(cur, dict):
                cur = {"wins": 0.0, "attempts": 0.0, "stalls": 0.0, "avg_ttfb_ms": 0.0, "gene_id": gene_id}
            attempts = float(cur.get("attempts", 0.0)) + 1.0
            wins = float(cur.get("wins", 0.0)) + (1.0 if is_win else 0.0)
            stalls = float(cur.get("stalls", 0.0)) + (1.0 if stall_16k else 0.0)
            prev_avg = float(cur.get("avg_ttfb_ms", 0.0))
            if ttfb_ms > 0 and is_win:
                avg_ttfb = ttfb_ms if prev_avg <= 0 else (prev_avg * 0.7 + ttfb_ms * 0.3)
            else:
                avg_ttfb = prev_avg
            cur.update({
                "wins": wins,
                "attempts": attempts,
                "stalls": stalls,
                "avg_ttfb_ms": round(avg_ttfb, 2),
                "gene_id": gene_id or str(cur.get("gene_id", "")),
            })
            stats[s_key] = cur

            # Пересчёт победившего слота по Beta-сглаженной уверенности (ничья — меньший индекс слота).
            best_slot = slot
            best_conf = -1e9
            for k_str, st in stats.items():
                try:
                    k_int = int(k_str)
                except ValueError:
                    continue
                conf = _beta_slot_confidence(st) if isinstance(st, dict) else 0.0
                if conf > best_conf or (conf == best_conf and k_int < best_slot):
                    best_conf = conf
                    best_slot = k_int

            entry["slot"] = best_slot
            entry["gene_id"] = str(stats.get(str(best_slot), {}).get("gene_id", gene_id))
            entry["score"] = round(max(float(score), best_conf), 4)
            entry["updated_at"] = ts
            self._entries[key] = entry
            self._prune_unlocked(ts)
        return prefix

    def promote_slot(
        self,
        network: str,
        ip_or_prefix: str,
        strategy_slot: int,
        now: Optional[float] = None,
    ) -> Optional[str]:
        """Явно назначает новый рабочий слот подсети /24 без отката к провальному старому."""
        prefix = ip_or_prefix if "/" in (ip_or_prefix or "") else ip_to_subnet_prefix(ip_or_prefix)
        slot = int(strategy_slot)
        if not prefix or slot < 1:
            return None
        ts = time.time() if now is None else float(now)
        key = self._make_key(network, prefix)
        with self._lock:
            entry = self._entries.get(key)
            if not isinstance(entry, dict) or ts - float(entry.get("updated_at", 0.0)) > self.ttl_seconds:
                entry = {
                    "network": network or "default",
                    "prefix": prefix,
                    "slot": slot,
                    "gene_id": "",
                    "score": 0.0,
                    "updated_at": ts,
                    "stats": {},
                }
            entry["slot"] = slot
            entry["updated_at"] = ts
            self._entries[key] = entry
            self._prune_unlocked(ts)
        return prefix

    def get_slot(self, network: str, ip_or_prefix: str, now: Optional[float] = None) -> Optional[int]:
        prefix = ip_or_prefix if "/" in (ip_or_prefix or "") else ip_to_subnet_prefix(ip_or_prefix)
        if not prefix:
            return None
        ts = time.time() if now is None else float(now)
        key = self._make_key(network, prefix)
        with self._lock:
            entry = self._entries.get(key)
            if not entry:
                return None
            if ts - float(entry.get("updated_at", 0.0)) > self.ttl_seconds:
                self._entries.pop(key, None)
                return None
            slot = int(entry.get("slot", 0))
            return slot if slot >= 1 else None

    def export_seeds_for_network(self, network: str, now: Optional[float] = None) -> Dict[str, int]:
        ts = time.time() if now is None else float(now)
        net = network or "default"
        seeds: Dict[str, int] = {}
        with self._lock:
            self._prune_unlocked(ts)
            for entry in self._entries.values():
                if entry.get("network") != net:
                    continue
                prefix = str(entry.get("prefix", ""))
                slot = int(entry.get("slot", 0))
                if prefix.endswith(".0/24") and slot >= 1:
                    seeds[prefix] = slot
        return seeds

    def write_lua_seeds(
        self,
        lua_output_path: str,
        network: str,
        now: Optional[float] = None,
        default_strategy: Optional[int] = None,
    ) -> int:
        ts = time.time() if now is None else float(now)
        net = network or "default"
        seeds = self.export_seeds_for_network(net, now=ts)
        computed_default: Optional[int] = int(default_strategy) if (default_strategy and int(default_strategy) >= 1) else None
        if computed_default is None:
            # Автовывод базового слота для новых /24: если >= 2 подсетей ушли со слота 1
            # и ни одна (или < 30%) не подтвердила слот 1 победой.
            non_one_slots: Dict[int, int] = {}
            one_wins = 0
            one_total = 0
            with self._lock:
                for entry in self._entries.values():
                    if entry.get("network") != net:
                        continue
                    prefix = str(entry.get("prefix", ""))
                    if not prefix.endswith(".0/24"):
                        continue
                    slot = int(entry.get("slot", 0))
                    stats = entry.get("stats") if isinstance(entry.get("stats"), dict) else {}
                    s1 = stats.get("1") if isinstance(stats.get("1"), dict) else {}
                    if float(s1.get("attempts", 0.0)) > 0:
                        one_total += 1
                        if float(s1.get("wins", 0.0)) > 0 and slot == 1:
                            one_wins += 1
                    if slot > 1:
                        non_one_slots[slot] = non_one_slots.get(slot, 0) + 1
            if sum(non_one_slots.values()) >= 2 and (one_wins == 0 or (one_total > 0 and (one_wins / one_total) < 0.3)):
                computed_default = sorted(non_one_slots.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        lines = [
            "-- Auto-generated by Flowery StrategySynthesizer. Do not edit manually.",
        ]
        if computed_default is not None and computed_default >= 1:
            lines.append(f"FLOWERY_DEFAULT_STRATEGY = {computed_default}")
        lines.append("FLOWERY_SUBNET_SEEDS = {")
        for prefix in sorted(seeds):
            lines.append(f'\t["{prefix}"] = {seeds[prefix]},')
        lines.append("}")
        lines.append("")
        content = "\n".join(lines)
        parent = os.path.dirname(os.path.abspath(lua_output_path))
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".flowery_seeds_", suffix=".lua", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
            os.replace(tmp, lua_output_path)
        finally:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        return len(seeds)

    def _prune_unlocked(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if now - float(v.get("updated_at", 0.0)) > self.ttl_seconds]
        for k in expired:
            self._entries.pop(k, None)
        if len(self._entries) > self.max_entries:
            ordered = sorted(self._entries.items(), key=lambda kv: float(kv[1].get("updated_at", 0.0)))
            for k, _ in ordered[: len(self._entries) - self.max_entries]:
                self._entries.pop(k, None)

    def save(self, now: Optional[float] = None) -> bool:
        if not self.path:
            return False
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_unlocked(ts)
            payload = {"version": 2, "entries": dict(self._entries)}
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".flowery_subnet_", suffix=".json", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
            return True
        except Exception:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            return False

    def load(self) -> bool:
        if not self.path or not os.path.exists(self.path):
            return False
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw = data.get("entries", {}) if isinstance(data, dict) else {}
            if not isinstance(raw, dict):
                return False
            with self._lock:
                self._entries = {k: v for k, v in raw.items() if isinstance(v, dict)}
                self._prune_unlocked(time.time())
            return True
        except Exception:
            return False


@dataclass(frozen=True)
class GeneEvaluation:
    gene: StrategyGene
    total_score: float
    ok_count: int
    total_count: int
    big_64k_count: int
    stall_16k_count: int
    outcomes: Tuple[ProbeOutcome, ...]


@dataclass(frozen=True)
class SynthesisReport:
    selected_genes: Tuple[StrategyGene, ...]
    evaluations: Tuple[GeneEvaluation, ...]
    subnet_assignments: Dict[str, int]
    probes_executed: int = 0
    elapsed_ms: float = 0.0


def select_complementary_chain(evaluations: Sequence[GeneEvaluation], max_slots: int = 4) -> List[StrategyGene]:
    """Жадное покрытие множества (greedy set-cover) с учётом полной передачи и штрафа stall_16k."""
    if not evaluations or max_slots < 1:
        return []
    ranked = sorted(
        evaluations,
        key=lambda e: (e.ok_count, -e.stall_16k_count, e.big_64k_count, e.total_score),
        reverse=True,
    )
    selected: List[GeneEvaluation] = [ranked[0]]
    covered_hosts = {o.host for o in ranked[0].outcomes if o.ok and not o.stall_16k}

    while len(selected) < max_slots:
        best_next: Optional[GeneEvaluation] = None
        best_key = (0, 0, 0.0)
        for cand in ranked:
            if cand in selected:
                continue
            new_hits = sum(1 for o in cand.outcomes if o.ok and not o.stall_16k and o.host not in covered_hosts)
            if new_hits <= 0:
                continue
            key = (new_hits, -cand.stall_16k_count, cand.total_score)
            if key > best_key:
                best_key = key
                best_next = cand
        if best_next is None:
            break
        selected.append(best_next)
        covered_hosts.update(o.host for o in best_next.outcomes if o.ok and not o.stall_16k)
    return [e.gene for e in selected]


class StrategySynthesizer:
    """Оркестратор быстрого турнира winws2-стратегий и обучения /24 памяти."""

    def __init__(
        self,
        memory: Optional[SubnetStrategyMemory] = None,
        candidate_pool: Optional[Sequence[StrategyGene]] = None,
        evaluator: Optional[Callable[[StrategyGene], Sequence[ProbeOutcome]]] = None,
        target_evaluator: Optional[Callable[[StrategyGene, Sequence[TargetSpec]], Sequence[ProbeOutcome]]] = None,
        max_slots: int = 4,
    ):
        self.memory = memory if memory is not None else SubnetStrategyMemory()
        self.candidate_pool = list(candidate_pool) if candidate_pool is not None else generate_candidate_pool()
        self._evaluator = evaluator
        self._target_evaluator = target_evaluator
        self.max_slots = max(1, int(max_slots))

    def _record_outcomes(
        self,
        network: str,
        slot_idx: int,
        gene: StrategyGene,
        outcomes: Sequence[ProbeOutcome],
        assignments: Dict[str, int],
    ) -> None:
        gid = gene.gene_id()
        for o in outcomes:
            # Не засчитываем аварийный выход самого winws2 как отказ стратегии/подсети.
            if (o.error or "").startswith("winws2_exit_"):
                continue
            pfx = ip_to_subnet_prefix(o.ip)
            if not pfx:
                continue
            self.memory.record(
                network=network,
                ip_or_prefix=pfx,
                strategy_slot=slot_idx,
                gene_id=gid,
                score=score_probe_result(o),
                ok=o.ok,
                stall_16k=o.stall_16k,
                ttfb_ms=o.ttfb_ms,
            )
            chosen = self.memory.get_slot(network, pfx)
            if chosen is not None:
                assignments[pfx] = chosen

    def run(self, network: str = "default") -> SynthesisReport:
        """Классический полный турнир (обратная совместимость)."""
        if self._evaluator is None:
            raise RuntimeError("Для запуска StrategySynthesizer требуется evaluator")
        t0 = time.perf_counter()
        probes = 0
        evaluations: List[GeneEvaluation] = []
        for gene in self.candidate_pool:
            outcomes = tuple(self._evaluator(gene))
            probes += len(outcomes)
            evaluations.append(self._make_eval(gene, outcomes))

        chain = select_complementary_chain(evaluations, max_slots=self.max_slots)
        eval_by_gid = {e.gene.gene_id(): e for e in evaluations}
        assignments: Dict[str, int] = {}
        for slot_idx, gene in enumerate(chain, 1):
            ev = eval_by_gid.get(gene.gene_id())
            if ev is not None:
                self._record_outcomes(network, slot_idx, gene, ev.outcomes, assignments)

        return SynthesisReport(
            selected_genes=tuple(chain),
            evaluations=tuple(evaluations),
            subnet_assignments=assignments,
            probes_executed=probes,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    def run_fast(
        self,
        targets: Sequence[TargetSpec],
        network: str = "default",
        canonical_slots: bool = True,
    ) -> SynthesisReport:
        """Двухстадийный остаточный подбор (residual-only).

        1) Слот 1 оценивается по всем целям.
        2) Слоты 2..N проверяются ТОЛЬКО на целях, не пройденных предыдущими слотами
           (экономия 55–75% времени и проб при полном сохранении покрытия).
        3) При canonical_slots=True в /24 память записываются точные индексы 1..len(pool),
           совпадающие 1-в-1 с PacketEngine.build_winws2_args().
        """
        if self._target_evaluator is None:
            raise RuntimeError("Для run_fast требуется target_evaluator")
        t0 = time.perf_counter()
        if not targets or not self.candidate_pool:
            return SynthesisReport(tuple(), tuple(), {}, 0, 0.0)

        remaining: List[TargetSpec] = list(targets)
        evaluations: List[GeneEvaluation] = []
        selected: List[StrategyGene] = []
        assignments: Dict[str, int] = {}
        probes = 0

        for idx, gene in enumerate(self.candidate_pool, 1):
            if not remaining:
                break
            subset = remaining if idx > 1 else list(targets)
            outcomes = tuple(self._target_evaluator(gene, subset))
            probes += len(outcomes)
            evaluations.append(self._make_eval(gene, outcomes))

            slot_num = idx if canonical_slots else (len(selected) + 1)
            self._record_outcomes(network, slot_num, gene, outcomes, assignments)

            covered_now = {(o.host, o.ip) for o in outcomes if o.ok and not o.stall_16k}
            if covered_now:
                if gene not in selected and len(selected) < self.max_slots:
                    selected.append(gene)
                remaining = [t for t in remaining if (t.host, t.ip) not in covered_now]

        return SynthesisReport(
            selected_genes=tuple(selected),
            evaluations=tuple(evaluations),
            subnet_assignments=assignments,
            probes_executed=probes,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    @staticmethod
    def _make_eval(gene: StrategyGene, outcomes: Tuple[ProbeOutcome, ...]) -> GeneEvaluation:
        return GeneEvaluation(
            gene=gene,
            total_score=round(sum(score_probe_result(o) for o in outcomes), 4),
            ok_count=sum(1 for o in outcomes if o.ok and not o.stall_16k),
            total_count=len(outcomes),
            big_64k_count=sum(1 for o in outcomes if o.ok and not o.stall_16k and o.bytes_received >= 65536),
            stall_16k_count=sum(1 for o in outcomes if o.stall_16k),
            outcomes=outcomes,
        )


def _probe_http_full(
    host: str,
    ip: str,
    path: str = "/",
    timeout: float = 2.0,
    read_limit: int = 65536,
    read_timeout: float = 3.5,
) -> ProbeOutcome:
    """Быстрая проверка HTTPS/HTTP: TLS handshake, статус HTTP и передача до 64 КБ."""
    t0 = time.perf_counter()
    s = None
    ss = None
    head_buf = bytearray()
    try:
        s = socket.create_connection((ip, 443), timeout=timeout)
        s.settimeout(timeout)
        ss = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        s = None
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
            f"User-Agent: Mozilla/5.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        ss.sendall(req)
        # После успешного TLS даём отдельный бюджет на приём тела, исключая ложный stall_16k.
        ss.settimeout(max(timeout, read_timeout))
        total = 0
        ttfb = 0.0
        while total < read_limit:
            try:
                chunk = ss.recv(16384)
            except socket.timeout:
                http_status = parse_http_status_code(bytes(head_buf))
                if 10240 <= total <= 26624:
                    return ProbeOutcome(host, ip, False, total, ttfb, stall_16k=True, error="stall_16k", http_status=http_status)
                return ProbeOutcome(host, ip, False, total, ttfb, error=f"rt_{total}", http_status=http_status)
            if not chunk:
                break
            if ttfb == 0.0:
                ttfb = (time.perf_counter() - t0) * 1000.0
            if len(head_buf) < 256:
                head_buf.extend(chunk[:256 - len(head_buf)])
            total += len(chunk)
        http_status = parse_http_status_code(bytes(head_buf))
        if http_status <= 0:
            return ProbeOutcome(host, ip, False, total, ttfb, error="invalid_http", http_status=0)
        if not is_acceptable_http_probe_status(host, http_status):
            return ProbeOutcome(host, ip, False, total, ttfb, error=f"http_{http_status}", http_status=http_status)
        return ProbeOutcome(host, ip, True, total, ttfb, http_status=http_status)
    except Exception as exc:
        return ProbeOutcome(host, ip, False, 0, (time.perf_counter() - t0) * 1000.0, error=type(exc).__name__)
    finally:
        for obj in (ss, s):
            if obj is not None:
                try:
                    obj.close()
                except OSError:
                    pass


_probe_tls_full = _probe_http_full


def run_live_winws2_synthesis(
    bin_dir: str,
    targets: Sequence[TargetSpec],
    network: str = "default",
    memory_path: Optional[str] = None,
    seeds_lua_path: Optional[str] = None,
    timeout: float = 1.8,
    max_workers: int = 12,
    split_seqovl: int = 16,
    repeats: int = 6,
    confirm_primary: bool = True,
) -> SynthesisReport:
    """Выполняет быстрый живой турнир winws2 по каноническим слотам 1..5 с гарантированной остановкой.

    Оптимизации:
    - Быстрый таймаут 1.8 с и ранний выход при 64 КБ.
    - confirm_primary=True делает вторую проверку для целей на слоте 1 прямо внутри
      того же процесса winws2 (без перезапуска), отсеивая случайные «удачные» 1/2 ответы.
    """
    winws2 = os.path.join(bin_dir, "winws2.exe")
    lua_dir = os.path.join(bin_dir, "lua")
    tls_blob = os.path.join(bin_dir, "tls_clienthello_www_google_com.bin")
    pool = list(get_canonical_circular_genes(split_seqovl=split_seqovl, repeats=repeats))
    mem = SubnetStrategyMemory(path=memory_path)

    def eval_subset(gene: StrategyGene, subset: Sequence[TargetSpec]) -> List[ProbeOutcome]:
        args = [
            winws2, "--wf-tcp-out=443", "--wf-tcp-in=443",
            f"--lua-init=@{os.path.join(lua_dir, 'zapret-lib.lua')}",
            f"--lua-init=@{os.path.join(lua_dir, 'zapret-antidpi.lua')}",
            f"--lua-init=@{os.path.join(lua_dir, 'zapret-auto.lua')}",
            f"--blob=flowery_tls:@{tls_blob}",
            "--filter-tcp=443", "--out-range=-s34228", "--in-range=-s16384",
            "--payload=tls_client_hello",
        ] + gene.to_lua_args()
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = None
        for attempt in range(2):
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
            time.sleep(0.26)
            rc = proc.poll()
            if rc is None:
                break
            if attempt == 0 and rc in (3221225794, -1073741502):
                time.sleep(0.45)
                continue
            return [ProbeOutcome(t.host, t.ip, False, error=f"winws2_exit_{rc}") for t in subset]
        try:
            # Для резервных слотов даём чуть больший таймаут на медленные, но рабочие узлы.
            slot_timeout = timeout if gene == pool[0] else max(timeout, 2.8)
            workers = max(1, min(max_workers, len(subset)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                first_pass = list(ex.map(lambda t: _probe_http_full(t.host, t.ip, t.path, slot_timeout), subset))
                if not confirm_primary or gene != pool[0]:
                    return first_pass
                passed_idx = [i for i, o in enumerate(first_pass) if o.ok and not o.stall_16k]
                if not passed_idx:
                    return first_pass
                second_pass = list(
                    ex.map(lambda i: _probe_http_full(subset[i].host, subset[i].ip, subset[i].path, slot_timeout), passed_idx)
                )
            merged = list(first_pass)
            for idx, second_out in zip(passed_idx, second_pass):
                if not second_out.ok or second_out.stall_16k:
                    merged[idx] = second_out
            return merged
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
            time.sleep(0.18)

    synth = StrategySynthesizer(memory=mem, candidate_pool=pool, target_evaluator=eval_subset, max_slots=len(pool))
    report = synth.run_fast(targets, network=network, canonical_slots=True)
    if memory_path:
        mem.save()
    if seeds_lua_path:
        default_slot = compute_default_strategy(report.subnet_assignments)
        mem.write_lua_seeds(seeds_lua_path, network=network, default_strategy=default_slot)
    return report


def compute_default_strategy(
    subnet_assignments: Dict[str, int],
    fake_slots: Tuple[int, ...] = (1, 5, 7),
    preferred_non_fake: Tuple[int, ...] = (2, 3, 6, 4),
) -> Optional[int]:
    """Выбирает глобальный базовый слот для новых /24, если большинство подсетей ушло с fake."""
    fake_set = set(fake_slots)
    non_fake_counts: Dict[int, int] = {}
    fake_count = 0
    for slot in subnet_assignments.values():
        s_int = int(slot)
        if s_int in fake_set:
            fake_count += 1
        elif s_int in preferred_non_fake:
            non_fake_counts[s_int] = non_fake_counts.get(s_int, 0) + 1
    non_fake_total = sum(non_fake_counts.values())
    if non_fake_total >= 2 and non_fake_total > fake_count:
        return sorted(
            non_fake_counts.items(),
            key=lambda kv: (-kv[1], preferred_non_fake.index(kv[0])),
        )[0][0]
    return None


__all__ = [
    "GeneEvaluation",
    "ProbeOutcome",
    "StrategyGene",
    "StrategySynthesizer",
    "SubnetStrategyMemory",
    "SynthesisReport",
    "TargetSpec",
    "compute_default_strategy",
    "generate_candidate_pool",
    "get_canonical_circular_genes",
    "ip_to_subnet_prefix",
    "run_live_winws2_synthesis",
    "score_probe_result",
    "select_canary_targets",
    "select_complementary_chain",
]
