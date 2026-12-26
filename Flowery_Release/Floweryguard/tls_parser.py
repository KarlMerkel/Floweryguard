"""Парсер TLS ClientHello и генератор фрагментов TLS Record.
Используется для точечного определения SNI и разбиения TLS-записей.
Строго стандартная библиотека Python.
"""

import logging
import struct
import time
from typing import Optional, Tuple, List

logger = logging.getLogger("Flowery.TLSParser")


def collect_client_hello(sock, data: bytes, timeout: float, limit: int = 65536) -> bytes:
    """Дочитывает ClientHello через TLS records, сохраняя исходные байты."""
    if not data or data[0] != 0x16:
        return data
    deadline = time.monotonic() + min(5.0, max(0.1, timeout))
    previous_timeout = sock.gettimeout()

    def read_to(size):
        nonlocal data
        if size > limit:
            raise ValueError("ClientHello превышает ограничение размера")
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Истёк срок получения ClientHello")
            sock.settimeout(remaining)
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise EOFError("ClientHello оборван клиентом")
            data += chunk

    offset = 0
    handshake = bytearray()
    try:
        read_to(2)
        if data[1] != 3:
            return data
        while True:
            read_to(offset + 5)
            if data[offset] != 0x16 or data[offset + 1] != 3:
                raise ValueError("Неожиданная TLS-запись внутри ClientHello")
            record_size = int.from_bytes(data[offset + 3:offset + 5], 'big')
            if not 0 < record_size <= 16384:
                raise ValueError("Некорректная длина TLS-записи")
            end = offset + 5 + record_size
            read_to(end)
            handshake.extend(data[offset + 5:end])
            if handshake[0] != 1:
                return data
            if len(handshake) >= 4:
                expected = 4 + int.from_bytes(handshake[1:4], 'big')
                if expected > limit:
                    raise ValueError("ClientHello превышает ограничение размера")
                if len(handshake) >= expected:
                    return data
            offset = end
    finally:
        sock.settimeout(previous_timeout)


def is_replayable_client_hello(data: bytes) -> bool:
    """Разрешает повтор только полного ClientHello и необязательного TLS 1.3 CCS."""
    offset = 0
    handshake = bytearray()
    saw_ccs = False
    while offset < len(data):
        if offset + 5 > len(data) or data[offset + 1] != 3:
            return False
        size = int.from_bytes(data[offset + 3:offset + 5], 'big')
        end = offset + 5 + size
        if not 0 < size <= 16384 or end > len(data):
            return False
        payload = data[offset + 5:end]
        if data[offset] == 22 and not saw_ccs:
            handshake.extend(payload)
        elif data[offset] == 20 and payload == b'\x01' and handshake and not saw_ccs:
            saw_ccs = True
        else:
            return False
        offset = end
    if len(handshake) < 4 or handshake[0] != 1:
        return False
    if len(handshake) != 4 + int.from_bytes(handshake[1:4], 'big'):
        return False
    # Не повторяем даже предложение 0-RTT: данные могут прийти отдельно.
    if len(handshake) > 65535:
        return False
    normalized = b'\x16\x03\x03' + len(handshake).to_bytes(2, 'big') + handshake
    info = _parse_extensions_info(normalized)
    if not info:
        return False
    position, size, extensions = info
    return (position + 2 + size == len(normalized)
            and sum(length for _, _, length in extensions) == size
            and all(kind != 42 for kind, _, _ in extensions))


def is_tls_client_hello(data: bytes) -> bool:
    """Проверяет, является ли пакет TLS ClientHello."""
    if len(data) < 9:
        return False
    # Content Type: 0x16 (Handshake), Version: 0x03 0x00..0x04
    if data[0] != 0x16 or data[1] != 0x03:
        return False
    # Handshake Type: 0x01 (ClientHello)
    if data[5] != 0x01:
        return False
    return True


def _extract_handshake_records(data: bytes):
    """Извлекает последовательные TLS Handshake records (0x16) и их логическое отображение.

    Возвращает кортеж (records, handshake_payload), где records — список словарей:
    {'rec_start', 'payload_start', 'payload_end', 'logical_start', 'logical_end', 'version'}.
    """
    records = []
    payload_parts = []
    offset = 0
    logical_offset = 0
    while offset + 5 <= len(data) and data[offset] == 0x16:
        version = data[offset + 1:offset + 3]
        if version[0] != 3 or version[1] > 4:
            break
        rec_len = struct.unpack("!H", data[offset + 3:offset + 5])[0]
        if rec_len == 0 or rec_len > 18432:
            break
        p_start = offset + 5
        p_end = p_start + rec_len
        if p_end > len(data):
            # Усечённая запись — сохраняем доступную часть для best-effort поиска SNI
            avail_end = len(data)
            avail_len = avail_end - p_start
            if avail_len > 0:
                records.append({
                    "rec_start": offset,
                    "payload_start": p_start,
                    "payload_end": avail_end,
                    "logical_start": logical_offset,
                    "logical_end": logical_offset + avail_len,
                    "version": version,
                    "complete": False,
                })
                payload_parts.append(data[p_start:avail_end])
            break
        records.append({
            "rec_start": offset,
            "payload_start": p_start,
            "payload_end": p_end,
            "logical_start": logical_offset,
            "logical_end": logical_offset + rec_len,
            "version": version,
            "complete": True,
        })
        payload_parts.append(data[p_start:p_end])
        offset = p_end
        logical_offset += rec_len
    return records, b"".join(payload_parts)


def _logical_to_physical(records, logical_pos: int) -> Optional[int]:
    """Переводит смещение внутри склеенного handshake payload в физическое смещение в data."""
    for rec in records:
        if rec["logical_start"] <= logical_pos < rec["logical_end"]:
            return rec["payload_start"] + (logical_pos - rec["logical_start"])
    return None


def parse_sni(data: bytes) -> Optional[Tuple[str, int, int]]:
    """Извлекает SNI (Server Name Indication) из пакета ClientHello (в т.ч. multi-record).
    
    Возвращает кортеж: (hostname, start_pos_in_data, length_of_sni)
    или None, если SNI не найден.
    """
    if not is_tls_client_hello(data):
        return None

    try:
        records, hs_data = _extract_handshake_records(data)
        if not records or len(hs_data) < 39 or hs_data[0] != 0x01:
            return None

        # Handshake Header (4 байта) + Client Version (2 байта) + Random (32 байта) = 38 байт
        pos = 38
        if pos >= len(hs_data):
            return None

        # Session ID
        session_id_len = hs_data[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(hs_data):
            return None

        # Cipher Suites
        cipher_suites_len = struct.unpack("!H", hs_data[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len
        if pos >= len(hs_data):
            return None

        # Compression Methods
        comp_methods_len = hs_data[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(hs_data):
            return None

        # Extensions
        extensions_len = struct.unpack("!H", hs_data[pos:pos + 2])[0]
        pos += 2
        ext_end = min(pos + extensions_len, len(hs_data))

        while pos + 4 <= ext_end:
            ext_type = struct.unpack("!H", hs_data[pos:pos + 2])[0]
            ext_data_len = struct.unpack("!H", hs_data[pos + 2:pos + 4])[0]
            pos += 4

            if pos + ext_data_len > ext_end:
                return None

            if ext_type == 0x0000:  # Server Name Extension (SNI)
                sni_data = hs_data[pos:pos + ext_data_len]
                if len(sni_data) < 5:
                    return None
                sn_type = sni_data[2]
                if sn_type == 0:  # host_name
                    name_len = struct.unpack("!H", sni_data[3:5])[0]
                    if 5 + name_len > len(sni_data):
                        return None
                    host_start = pos + 5
                    if host_start + name_len <= ext_end:
                        host_bytes = hs_data[host_start:host_start + name_len]
                        phys_start = _logical_to_physical(records, host_start)
                        phys_last = _logical_to_physical(records, host_start + name_len - 1) if name_len > 0 else phys_start
                        if phys_start is None or phys_last is None:
                            return None
                        phys_len = (phys_last - phys_start + 1) if name_len > 0 else 0
                        try:
                            hostname = host_bytes.decode("idna")
                            return (hostname, phys_start, phys_len)
                        except Exception:
                            try:
                                hostname = host_bytes.decode("utf-8", errors="replace")
                                return (hostname, phys_start, phys_len)
                            except Exception:
                                return None
            pos += ext_data_len

        return None
    except Exception as e:
        logger.debug("parse_sni encountered parse error: %s", e)
        return None


def get_sni_offsets(data: bytes) -> Optional[Tuple[int, int, int]]:
    """Возвращает точные смещения SNI в пакете ClientHello:
    (sni_start, sni_mid, sni_end).
    
    - sni_start (+s): позиция первого байта имени хоста.
    - sni_mid (+sm): позиция середины имени хоста (в середине SLD для мультиуровневых доменов).
    - sni_end (+se): позиция последнего байта имени хоста.
    """
    info = parse_sni(data)
    if not info or info[2] <= 0:
        return None
    _, start, length = info
    end = start + length

    # Работаем строго с сырыми байтами имени хоста в пакете data,
    # чтобы смещения гарантированно совпадали с физическими байтами буфера,
    # включая Punycode (IDNA) и произвольные кодировки.
    host_bytes = data[start:end]
    clean_host = host_bytes.rstrip(b".")
    parts = clean_host.split(b".")

    if len(parts) >= 2:
        # Учитываем составные ccTLD (.co.uk, .gov.ru, .com.ru, .org.ru и др.)
        common_2nd_tlds = {b"co", b"com", b"net", b"org", b"gov", b"edu", b"mil", b"ac"}
        if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2].lower() in common_2nd_tlds:
            sld_idx = len(parts) - 3
        else:
            sld_idx = len(parts) - 2

        sld = parts[sld_idx]
        sld_start = len(b".".join(parts[:sld_idx])) + 1 if sld_idx > 0 else 0
        mid_offset = sld_start + max(1, len(sld) // 2)
        mid = start + mid_offset
    else:
        mid = start + max(1, len(clean_host) // 2)

    mid = min(end - 1, max(start + 1, mid))
    return (start, mid, end)


def randomize_sni_case(data: bytes) -> bytes:
    """Рандомизирует регистр символов домена SNI в TLS ClientHello (например, dIsCoRd.cOm).
    
    RFC 6066 указывает, что доменные имена регистронезависимы, поэтому серверы
    (Cloudflare, Google, Discord) парсят их штатно, а сигнатурные парсеры ТСПУ,
    проверяющие точные строковые паттерны в нижнем регистре, пропускают трафик.
    """
    offsets = get_sni_offsets(data)
    if not offsets:
        return data
    start, _, end = offsets
    sni_bytes = bytearray(data[start:end])
    for i in range(len(sni_bytes)):
        b = sni_bytes[i]
        # Буквы латинского алфавита a-z, A-Z
        if (65 <= b <= 90) or (97 <= b <= 122):
            if i % 2 == 1:
                sni_bytes[i] = b ^ 0x20
    return data[:start] + bytes(sni_bytes) + data[end:]


def create_tls_record_fragments(data: bytes, split_offset: Optional[int] = None) -> List[bytes]:
    """Разбивает ClientHello TLS Record на валидные TLS Record (включая multi-record ClientHello).
    
    Каждый фрагмент получает собственный корректный 5-байтный заголовок TLS Record.
    Это техника TLS Record Fragmentation (известная по ByeDPI и zapret tpws).
    """
    if not is_tls_client_hello(data) or len(data) < 10:
        return [data]

    records, _ = _extract_handshake_records(data)
    if not records or not records[0]["complete"]:
        return [data]

    # Многозаписный ClientHello (например, постквантовый X25519MLKEM768 >1460 Б)
    complete_records = []
    for rec in records:
        if not rec["complete"]:
            break
        complete_records.append(rec)

    if split_offset is None:
        offsets = get_sni_offsets(data)
        target_phys = offsets[1] if offsets else (
            complete_records[0]["payload_start"] + min(40, (complete_records[0]["payload_end"] - complete_records[0]["payload_start"]) // 2)
        )
    else:
        target_phys = split_offset

    if len(complete_records) == 1:
        rec = complete_records[0]
        rec_version = rec["version"]
        payload = data[rec["payload_start"]:rec["payload_end"]]
        tail = data[rec["payload_end"]:]
        split_point = max(1, min(target_phys - rec["payload_start"], len(payload) - 1))
        if split_point <= 0 or split_point >= len(payload):
            return [data]
        payload1 = payload[:split_point]
        payload2 = payload[split_point:]
        rec1 = b"\x16" + rec_version + struct.pack("!H", len(payload1)) + payload1
        rec2 = b"\x16" + rec_version + struct.pack("!H", len(payload2)) + payload2
        if tail:
            return [rec1, rec2 + tail]
        return [rec1, rec2]

    # Находим запись, внутрь которой попадает target_phys, и разрезаем именно её,
    # сохраняя предыдущие записи и хвост без изменений.
    target_idx = 0
    for idx, rec in enumerate(complete_records):
        if rec["payload_start"] < target_phys < rec["payload_end"]:
            target_idx = idx
            break
    rec = complete_records[target_idx]
    payload = data[rec["payload_start"]:rec["payload_end"]]
    split_point = max(1, min(target_phys - rec["payload_start"], len(payload) - 1))
    if split_point <= 0 or split_point >= len(payload):
        return [data]
    prefix = data[:rec["rec_start"]]
    tail = data[rec["payload_end"]:]
    rec1 = b"\x16" + rec["version"] + struct.pack("!H", split_point) + payload[:split_point]
    rec2 = b"\x16" + rec["version"] + struct.pack("!H", len(payload) - split_point) + payload[split_point:]
    part1 = prefix + rec1
    part2 = rec2 + tail
    return [part1, part2]


def create_multi_tls_record_fragments(data: bytes, split_offsets: Optional[List[int]] = None) -> List[bytes]:
    """Разбивает ClientHello на N валидных TLS Record (каскадная фрагментация, в т.ч. multi-record).
    
    Каждый срез получает стандартный TLS Record Header (RFC 5246/8446).
    """
    if not is_tls_client_hello(data) or len(data) < 15:
        return [data]

    records_info, _ = _extract_handshake_records(data)
    complete_records = []
    for rec in records_info:
        if not rec["complete"]:
            break
        complete_records.append(rec)
    if not complete_records:
        return [data]

    if not split_offsets:
        offsets = get_sni_offsets(data)
        if offsets:
            raw_points = [offsets[0], offsets[1]]
        else:
            p0 = complete_records[0]["payload_start"]
            plen = complete_records[0]["payload_end"] - p0
            raw_points = [p0 + plen // 3, p0 + (2 * plen) // 3]
    else:
        raw_points = [p if p > 5 else p + 5 for p in split_offsets]

    result: List[bytes] = []
    for rec in complete_records:
        p_start = rec["payload_start"]
        p_end = rec["payload_end"]
        payload = data[p_start:p_end]
        cuts = sorted({p - p_start for p in raw_points if p_start < p < p_end})
        if not cuts:
            result.append(data[rec["rec_start"]:p_end])
            continue
        prev = 0
        for c in cuts:
            chunk = payload[prev:c]
            if chunk:
                result.append(b"\x16" + rec["version"] + struct.pack("!H", len(chunk)) + chunk)
            prev = c
        last_chunk = payload[prev:]
        if last_chunk:
            result.append(b"\x16" + rec["version"] + struct.pack("!H", len(last_chunk)) + last_chunk)

    tail_start = complete_records[-1]["payload_end"]
    if tail_start < len(data):
        result[-1] += data[tail_start:]

    return result if len(result) > 1 else [data]


def create_dummy_tls_record(dummy_type: str = "alert") -> bytes:
    """Генерирует минимальный безобидный TLS Record для сбивания анализаторов DPI.
    
    - 'alert': TLS Alert (Level=Warning, Description=CloseNotify, RFC 5246 7.2.1)
    - 'appdata': Пустой TLS Application Data Record (Content Type 0x17)
    """
    if dummy_type == "appdata":
        # Content Type 0x17 (Application Data), Version TLS 1.2, Length 0
        return b"\x17\x03\x03\x00\x00"
    else:
        # Content Type 0x15 (Alert), Version TLS 1.2, Length 2, Warning(1), CloseNotify(0)
        return b"\x15\x03\x03\x00\x02\x01\x00"


ECH_EXTENSION_TYPES = {
    0xFE0D,  # Encrypted Client Hello (ECH) draft-ietf-tls-esni-13+
    0xFF02,  # Encrypted Server Name Indication (legacy ESNI)
    0xFD00,  # Outer Extensions (ECH draft extension used in inner/outer hello)
}

TLS_PADDING_EXTENSION_TYPE = 0x0015  # RFC 7685 TLS Padding Extension


def _parse_extensions_info(data: bytes) -> Optional[Tuple[int, int, List[Tuple[int, int, int]]]]:
    """Вспомогательная функция для парсинга блока расширений TLS ClientHello.
    
    Возвращает:
      (ext_len_pos, extensions_len, list_of_(ext_type, ext_start, ext_total_len))
      или None при ошибке структуры.
    """
    if not is_tls_client_hello(data) or len(data) < 45:
        return None
    try:
        records, hs_data = _extract_handshake_records(data)
        if not records or len(hs_data) < 39 or hs_data[0] != 0x01:
            return None
        # Для однозаписного пакета возвращаем точные физические смещения;
        # для многозаписного — смещения внутри склеенного handshake payload.
        buf = data if len(records) == 1 else hs_data
        pos = 43 if len(records) == 1 else 38
        session_id_len = buf[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(buf):
            return None
        cipher_suites_len = struct.unpack("!H", buf[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len
        if pos >= len(buf):
            return None
        comp_methods_len = buf[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(buf):
            return None

        ext_len_pos = pos
        extensions_len = struct.unpack("!H", buf[pos:pos + 2])[0]
        pos += 2
        ext_end = min(pos + extensions_len, len(buf))

        extensions = []
        while pos + 4 <= ext_end:
            ext_type = struct.unpack("!H", buf[pos:pos + 2])[0]
            ext_data_len = struct.unpack("!H", buf[pos + 2:pos + 4])[0]
            total_len = 4 + ext_data_len
            if pos + total_len > ext_end:
                break
            extensions.append((ext_type, pos, total_len))
            pos += total_len

        return ext_len_pos, extensions_len, extensions
    except Exception as e:
        logger.debug("_parse_extensions_info encountered parse error: %s", e)
        return None


def strip_ech_from_client_hello(data: bytes) -> bytes:
    """Удаляет расширения Encrypted Client Hello (ECH) и ESNI (0xfe0d, 0xff02, 0xfd00)
    из пакета TLS ClientHello, принудительно возвращая серверы (Cloudflare и др.)
    к обработке открытого SNI.
    
    Это предотвращает сбросы (RST/Drop) соединений ТСПУ, которые блокируют ECH-трафик
    из-за невозможности инспекции шифрованного имени хоста.
    """
    info = _parse_extensions_info(data)
    if not info:
        return data

    ext_len_pos, old_ext_len, extensions = info
    has_ech = any(ext_type in ECH_EXTENSION_TYPES for ext_type, _, _ in extensions)
    if not has_ech:
        return data

    try:
        new_ext_bytes = bytearray()
        for ext_type, start, total_len in extensions:
            if ext_type not in ECH_EXTENSION_TYPES:
                new_ext_bytes.extend(data[start:start + total_len])

        new_ext_len = len(new_ext_bytes)
        diff = old_ext_len - new_ext_len

        # Обновление длины TLS Record (2 байта по смещению 3:5)
        old_rec_len = struct.unpack("!H", data[3:5])[0]
        new_rec_len = max(0, old_rec_len - diff)

        # Обновление длины Handshake ClientHello (3 байта по смещению 6:9)
        old_hs_len = int.from_bytes(data[6:9], "big")
        new_hs_len = max(0, old_hs_len - diff)

        # Сборка модифицированного TLS ClientHello
        new_data = (
            data[:3]
            + struct.pack("!H", new_rec_len)
            + data[5:6]
            + new_hs_len.to_bytes(3, "big")
            + data[9:ext_len_pos]
            + struct.pack("!H", new_ext_len)
            + bytes(new_ext_bytes)
            + data[ext_len_pos + 2 + old_ext_len:]
        )
        return new_data
    except Exception as e:
        logger.warning("strip_ech_from_client_hello failed: %s", e)
        return data


def inject_tls_padding(data: bytes, target_size: int = 1250) -> bytes:
    """Добавляет расширение TLS Padding (RFC 7685, Type 0x0015) в ClientHello
    для увеличения размера пакета до target_size (по умолчанию 1250 байт).
    
    Техника переполняет входные кольцевые буферы DPI/ТСПУ и искажает
    ожидаемые сигнатурные размеры пакетов, предотвращая детекцию на лету.
    """
    if not is_tls_client_hello(data) or len(data) >= target_size:
        return data

    info = _parse_extensions_info(data)
    if not info:
        return data

    ext_len_pos, old_ext_len, extensions = info

    try:
        needed_bytes = target_size - len(data)
        if needed_bytes <= 0:
            return data

        # Проверяем, есть ли уже существующее расширение padding (0x0015)
        existing_pad_idx = -1
        for idx, (ext_type, start, total_len) in enumerate(extensions):
            if ext_type == TLS_PADDING_EXTENSION_TYPE:
                existing_pad_idx = idx
                break

        if existing_pad_idx != -1:
            # Расширяем существующее расширение padding
            _, start, total_len = extensions[existing_pad_idx]
            old_pad_data_len = total_len - 4
            new_pad_data_len = old_pad_data_len + needed_bytes

            new_ext_bytes = bytearray()
            for idx, (ext_type, s, t_len) in enumerate(extensions):
                if idx == existing_pad_idx:
                    new_ext_bytes.extend(
                        struct.pack("!HH", TLS_PADDING_EXTENSION_TYPE, new_pad_data_len)
                        + (b"\x00" * new_pad_data_len)
                    )
                else:
                    new_ext_bytes.extend(data[s:s + t_len])

            added_len = needed_bytes
        else:
            # Добавляем новое расширение padding в конец блока расширений
            pad_data_len = max(1, needed_bytes - 4)
            new_pad_ext = struct.pack("!HH", TLS_PADDING_EXTENSION_TYPE, pad_data_len) + (b"\x00" * pad_data_len)
            added_len = len(new_pad_ext)

            new_ext_bytes = bytearray()
            for _, s, t_len in extensions:
                new_ext_bytes.extend(data[s:s + t_len])
            new_ext_bytes.extend(new_pad_ext)

        new_ext_len = old_ext_len + added_len

        # Обновление длин TLS Record и Handshake
        old_rec_len = struct.unpack("!H", data[3:5])[0]
        new_rec_len = old_rec_len + added_len

        old_hs_len = int.from_bytes(data[6:9], "big")
        new_hs_len = old_hs_len + added_len

        new_data = (
            data[:3]
            + struct.pack("!H", new_rec_len)
            + data[5:6]
            + new_hs_len.to_bytes(3, "big")
            + data[9:ext_len_pos]
            + struct.pack("!H", new_ext_len)
            + bytes(new_ext_bytes)
            + data[ext_len_pos + 2 + old_ext_len:]
        )
        return new_data
    except Exception as e:
        logger.warning("inject_tls_padding failed: %s", e)
        return data
