"""Двухрежимная логика выбора TLS-стратегий для Flowery v2.0.

Обеспечивает контракт Packet-first:
- Если PacketEngine (winws2/winws TCP) активен: первая попытка идёт `direct`
  (без двойного десинка), при сбое выполняется ротация IP с учётом SYN-cooldown,
  и только затем единичный user-space fallback (`combo_tlsrec_tcpsplit`).
- Если PacketEngine TCP не активен (нет Админа / режим proxy): сразу применяются
  проверенные двойные user-space фрагментации (`combo_tlsrec_tcpsplit` ->
  `multi_tls_record_frag`) без сайт-специфичных исключений.
"""

from typing import List, Optional, Sequence

try:
    from flowguard.tls_parser import create_multi_tls_record_fragments, create_tls_record_fragments, get_sni_offsets
except ImportError:
    from Floweryguard.tls_parser import create_multi_tls_record_fragments, create_tls_record_fragments, get_sni_offsets


def build_strategy_plan(
    winws_tcp_active: bool,
    preferred: Optional[str] = None,
    allowed: Optional[Sequence[str]] = None,
    max_attempts: int = 3,
) -> List[str]:
    """Возвращает упорядоченный план TLS-стратегий без дубликатов."""
    if winws_tcp_active:
        base = ["direct", "combo_tlsrec_tcpsplit", "multi_tls_record_frag"]
    else:
        base = ["combo_tlsrec_tcpsplit", "multi_tls_record_frag", "tcp_split_sni_mid", "direct"]
    if preferred and preferred in base:
        base.remove(preferred)
        base.insert(0, preferred)
    elif preferred and not winws_tcp_active:
        base.insert(0, preferred)

    if allowed is not None:
        allowed_set = set(allowed)
        base = [s for s in base if s in allowed_set]
        if not base:
            return ["direct"]
    return base[:max(1, int(max_attempts))]


def fragment_client_hello(data: bytes, strategy: str) -> List[bytes]:
    """Преобразует ClientHello в список TCP-сегментов без мутации полезной нагрузки."""
    if not data or strategy == "direct":
        return [data] if data else []

    offsets = get_sni_offsets(data)
    if strategy == "combo_tlsrec_tcpsplit":
        split_offset = offsets[1] if offsets else None
        records = create_tls_record_fragments(data, split_offset)
        if len(records) == 2:
            segments: List[bytes] = []
            for rec in records:
                if len(rec) > 12:
                    mid = max(10, min(len(rec) - 1, len(rec) // 2))
                    segments.append(rec[:mid])
                    segments.append(rec[mid:])
                else:
                    segments.append(rec)
            return segments
        return _multi_tcp_split(data, offsets)

    if strategy == "multi_tls_record_frag":
        records = create_multi_tls_record_fragments(data)
        if len(records) > 1:
            segments = []
            for rec in records:
                if len(rec) > 12:
                    mid = max(10, min(len(rec) - 1, len(rec) // 2))
                    segments.append(rec[:mid])
                    segments.append(rec[mid:])
                else:
                    segments.append(rec)
            return segments
        return fragment_client_hello(data, "combo_tlsrec_tcpsplit")

    if strategy == "tls_record_frag":
        split_offset = offsets[1] if offsets else None
        records = create_tls_record_fragments(data, split_offset)
        return list(records) if len(records) == 2 else [data]

    if strategy == "tcp_split_sni_start":
        pos = max(1, min(offsets[0] if offsets else len(data) // 2, len(data) - 1))
        return [data[:pos], data[pos:]]

    if strategy in ("tcp_split_sni_mid", "boringssl_split"):
        pos = max(1, min(offsets[1] if offsets else len(data) // 2, len(data) - 1))
        return [data[:pos], data[pos:]]

    if strategy == "multi_split":
        return _multi_tcp_split(data, offsets)

    return [data]


def _multi_tcp_split(data: bytes, offsets: Optional[tuple]) -> List[bytes]:
    if len(data) < 4:
        return [data]
    if offsets:
        start, mid, end = offsets
        raw_points = [5, start, mid, end]
    else:
        total = len(data)
        raw_points = [5, total // 4, total // 2, (3 * total) // 4]
    points = sorted({max(1, min(p, len(data) - 1)) for p in raw_points})
    out: List[bytes] = []
    prev = 0
    for p in points:
        if p > prev:
            out.append(data[prev:p])
            prev = p
    if prev < len(data):
        out.append(data[prev:])
    return out


__all__ = [
    "build_strategy_plan",
    "fragment_client_hello",
]
