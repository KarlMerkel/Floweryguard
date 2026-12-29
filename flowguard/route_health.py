"""Наблюдения о передаче данных отдельно от успешного TLS-рукопожатия."""

from collections import OrderedDict
import threading
import time


class TransferProgress:
    """Зашифрованный поток: объём доказывает прогресс, но не полноту HTTP-ответа."""

    def __init__(self):
        self.client_bytes = 0
        self.server_bytes = 0
        self.initial_bytes = 0
        self.last_received = 0.0
        self.client_closed_at = None
        self.first_sent = None
        self.last_sent = None
        self._awaiting_reply = False
        self._awaiting_since = None
        self._unanswered_client_bytes = 0
        self._response_turns = 0
        self._record_header = bytearray()
        self._record_remaining = 0
        self._records_valid = True

    def observe_initial(self, data):
        """Учитывает байты начального ответа рукопожатия отдельно от server_bytes туннеля."""
        if data:
            self.initial_bytes += len(data)
            self.observe_records(data)

    @property
    def total_server_bytes(self):
        return self.initial_bytes + self.server_bytes

    def observe_records(self, data):
        """Считает границы TLS, сохраняя не более пяти байт заголовка."""
        offset = 0
        while self._records_valid and offset < len(data):
            if self._record_remaining:
                count = min(self._record_remaining, len(data) - offset)
                self._record_remaining -= count
                offset += count
                continue
            count = min(5 - len(self._record_header), len(data) - offset)
            self._record_header.extend(data[offset:offset + count])
            offset += count
            if len(self._record_header) < 5:
                break
            header = self._record_header
            length = int.from_bytes(header[3:5], 'big')
            if header[0] not in (20, 21, 22, 23, 24) or header[1] != 3 or header[2] > 4 or length > 18432:
                self._records_valid = False
            else:
                self._record_remaining = length
            self._record_header.clear()

    @property
    def incomplete_record(self):
        return self._records_valid and bool(self._record_header or self._record_remaining)

    def sent(self, count, now=0.0):
        if count:
            if self.first_sent is None:
                self.first_sent = now
            self.last_sent = now
            if not self._awaiting_reply:
                self._awaiting_reply = True
                self._awaiting_since = now
            self._unanswered_client_bytes += count
        self.client_bytes += count

    def received(self, count, now, data=None):
        if count:
            if self._awaiting_reply:
                self._response_turns += 1
            self._awaiting_reply = False
            self._awaiting_since = None
            self._unanswered_client_bytes = 0
        self.server_bytes += count
        self.last_received = now
        if data is not None:
            self.observe_records(data)

    @property
    def proven(self):
        return self.server_bytes >= 65536 and self._records_valid and not self.incomplete_record

    @property
    def stall_window(self):
        """Ожидание ответа или незавершённой TLS-записи в зоне раннего обрыва."""
        if self.incomplete_record:
            return True
        if 0 < self.client_bytes < 32768 and self.server_bytes == 0:
            return True
        # Ранняя пост-ответная зона возможного обрыва ТСПУ:
        # 1) крупный неотвеченный запрос клиента (>= 512 Б) после TLS handshake / SETTINGS;
        # 2) мелкий клиентский кадр (< 512 Б) сразу после первого 16 КБ-ответа (не трогая короткие ответы < 12288 Б).
        if not (
            self._awaiting_reply
            and not self.proven
            and self._response_turns <= 2
            and (
                self.first_sent is None
                or self._awaiting_since is None
                or (self._awaiting_since - self.first_sent) < 20.0
            )
        ):
            return False
        if 512 <= self._unanswered_client_bytes < 32768:
            return True
        return (
            0 < self._unanswered_client_bytes < 512
            and 12288 <= self.server_bytes < 65536
            and self._response_turns == 1
        )

    def finish(self, reason, now):
        if reason == 'client_eof' and self.client_closed_at is not None:
            now = self.client_closed_at
        if self.incomplete_record:
            # last_received == 0.0 означает, что байты внутри туннеля ещё не приходили:
            # нельзя вычитать 0.0 из time.monotonic() и ложно помечать client_reset (0.00 с) как suspect.
            waiting_since = self.last_received if self.last_received else self.first_sent
        elif self._awaiting_reply and self._awaiting_since is not None:
            waiting_since = self._awaiting_since
        else:
            waiting_since = self.last_received if self.server_bytes else self.first_sent
        # Это повод сменить приоритет следующего соединения, а не доказательство DPI.
        # Короткие ответы и отмены не штрафуют стратегию или IP других доменов.
        if (reason in ('client_eof', 'client_reset', 'idle_timeout') and self.stall_window
                and waiting_since is not None and now - waiting_since >= 3.0):
            return 'suspect'
        if (reason == 'client_reset' and not self.proven
                and 12288 <= self.total_server_bytes < 65536
                and self.last_received and now - self.last_received >= 3.0):
            return 'suspect'
        if reason in ('server_eof', 'server_error') and self.incomplete_record:
            return 'suspect'
        if self.proven:
            return 'progress'
        return 'unknown'


class RouteHealth:
    """Ограниченный потокобезопасный кэш наблюдений по сети, хосту, порту и IP."""

    EXPLORATION_TTL = 300.0

    def __init__(self, clock=time.monotonic, max_entries=1024):
        self._clock = clock
        self._max_entries = max_entries
        self._entries = OrderedDict()
        self._strategies = OrderedDict()
        self._attempts = OrderedDict()
        self._exploration = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _key(network, host, port, ip):
        return network, host.lower().rstrip('.'), port, ip

    def record(self, network, host, port, ip, outcome):
        if not ip or outcome not in ('progress', 'suspect'):
            return
        key = self._key(network, host, port, ip)
        expires = self._clock() + (300.0 if outcome == 'progress' else 45.0)
        with self._lock:
            self._entries[key] = (outcome, expires)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            scope = key[:3]
            if outcome == 'suspect':
                self._exploration[scope] = self._clock() + self.EXPLORATION_TTL
                self._exploration.move_to_end(scope)
                while len(self._exploration) > self._max_entries:
                    self._exploration.popitem(last=False)
            else:
                self._exploration.pop(scope, None)

    def note_attempt(self, network, host, port, ip):
        """Помнит порядок проб, не объявляя доступный TCP успешной передачей."""
        key = self._key(network, host, port, ip)
        with self._lock:
            self._attempts[key] = self._clock()
            self._attempts.move_to_end(key)
            while len(self._attempts) > self._max_entries:
                self._attempts.popitem(last=False)

    def status(self, network, host, port, ip):
        key = self._key(network, host, port, ip)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return 'unknown'
            if self._clock() >= entry[1]:
                del self._entries[key]
                return 'unknown'
            return entry[0]

    def proven_ips(self, network, port):
        """Адреса, через которые в этой сети недавно прошёл заметный объём данных; сначала свежие."""
        now = self._clock()
        with self._lock:
            found = [key[3] for key, (outcome, expires) in reversed(self._entries.items())
                     if key[0] == network and key[2] == port and outcome == 'progress' and expires > now]
        return list(dict.fromkeys(found))

    def clear(self):
        with self._lock:
            self._entries.clear()
            self._strategies.clear()
            self._attempts.clear()
            self._exploration.clear()

    def record_strategy(self, network, host, port, ip, strategy, outcome):
        """Короткая подсказка для нового подключения, без штрафа общей статистики."""
        if not host or not ip or not strategy or outcome not in ('progress', 'suspect'):
            return
        key = (network, host.lower().rstrip('.'), port, ip, strategy)
        # Память о технике должна переживать круг перебора адресов. Короткий
        # штраф IP истекает отдельно: узел можно повторить с другой техникой.
        expires = self._clock() + self.EXPLORATION_TTL
        with self._lock:
            self._strategies[key] = (outcome, expires)
            self._strategies.move_to_end(key)
            while len(self._strategies) > self._max_entries:
                self._strategies.popitem(last=False)

    def _strategy_observations(self, network, host, port, ip, outcome):
        scope = (network, host.lower().rstrip('.'), port, ip)
        now = self._clock()
        with self._lock:
            return [key[4] for key, (state, expires) in reversed(self._strategies.items())
                    if key[:4] == scope and state == outcome and expires > now]

    def stalled_strategies(self, network, host, port, ip):
        return set(self._strategy_observations(network, host, port, ip, 'suspect'))

    def progressing_strategies(self, network, host, port, ip):
        return self._strategy_observations(network, host, port, ip, 'progress')

    def rank(self, network, host, port, candidates):
        """После сбоя неизвестные узлы пробуются до повторов уже испробованных."""
        priority = {'progress': 0, 'unknown': 1, 'suspect': 2}
        now = self._clock()
        scope = (network, host.lower().rstrip('.'), port)
        with self._lock:
            exploring = self._exploration.get(scope, 0) > now
            if not exploring:
                self._exploration.pop(scope, None)

            def order(ip):
                key = scope + (ip,)
                state, expires = self._entries.get(key, ('unknown', 0))
                if expires <= now:
                    state = 'unknown'
                attempted = self._attempts.get(key) if exploring else None
                if attempted is not None and now - attempted >= self.EXPLORATION_TTL:
                    attempted = None
                return priority[state], attempted is not None, attempted or 0

            return sorted(candidates, key=order)
