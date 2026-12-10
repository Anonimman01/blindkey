"""Постоянное состояние шлюза в SQLite (stdlib): nonce, суточный бюджет, баны, аномалии.

Зачем: без этого перезапуск (`systemctl restart`, падение) открывал окно повтора запросов,
обнулял суточную квоту и забывал счётчики автозаморозки.

Режим WAL + synchronous=NORMAL (по умолчанию; `[state] synchronous = "full"` включает fsync
каждой транзакции): транзакция переживает падение процесса и перезапуск службы,
но не обязана переживать внезапную потерю питания (последние транзакции могут пропасть).
Для nonce с окном в десятки секунд и для квоты это приемлемо; журнал аудита по-прежнему
пишется с fsync. Любая ошибка БД пробрасывается наверх, и конвейер отвечает отказом (fail closed).

Все вызовы из event loop идут через `asyncio.to_thread` (конвейер, сервер): fsync-шторм
блокирует поток-исполнитель, а не все соединения сразу (B-04). Класс потокобезопасен.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path

from gatekeeper.store.fsperm import harden_private_file, harden_sqlite_files

_BINARY = getattr(os, "O_BINARY", 0)
# Допустимые PRAGMA synchronous: только эти два значения (ничего из конфига в SQL не попадает).
_SYNCHRONOUS = {"normal": "NORMAL", "full": "FULL"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nonces(
    client TEXT NOT NULL, nonce TEXT NOT NULL, exp INTEGER NOT NULL,
    PRIMARY KEY(client, nonce)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS nonces_exp ON nonces(exp);
CREATE TABLE IF NOT EXISTS budget(
    client TEXT PRIMARY KEY, day INTEGER NOT NULL, used INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, until INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hits(client TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS hits_client ON hits(client, ts);
CREATE TABLE IF NOT EXISTS freezes(client TEXT PRIMARY KEY, ts INTEGER NOT NULL) WITHOUT ROWID;
"""


def load_frozen_clients(path: str | os.PathLike) -> set[str]:
    """Прочитать слой автозаморозки, не создавая базу и не меняя её (только чтение).

    Нужно CLI (`status`, `list-clients`, `unfreeze`): базы может не быть (persist_state = false),
    а открывать её на запись ради справки нельзя — система может быть смонтирована только для
    чтения, и команда не должна оставлять файлов.
    """
    p = Path(path)
    if not p.exists():
        return set()
    try:
        conn = sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True)
    except sqlite3.Error:
        return set()
    try:
        return {row[0] for row in conn.execute("SELECT client FROM freezes")}
    except sqlite3.Error:
        return set()  # база прежнего формата: таблицы freezes ещё нет
    finally:
        conn.close()


class StateStore:
    def __init__(self, path: str | os.PathLike, synchronous: str = "normal") -> None:
        if synchronous not in _SYNCHRONOUS:
            raise ValueError(f"synchronous must be one of {sorted(_SYNCHRONOUS)}")
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Создаём файл сами, чтобы права были 0600 (sqlite иначе берёт umask).
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT | _BINARY, 0o600))
        harden_private_file(self.path)  # существующий файл с 0644 приводится к 0600
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(f"PRAGMA synchronous={_SYNCHRONOUS[synchronous]}")
        self._db.execute("PRAGMA busy_timeout=5000")  # ждать, а не падать при чужом писателе
        self._db.executescript(_SCHEMA)
        harden_sqlite_files(self.path)  # -wal/-shm создаются sqlite только что

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _exec(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, args)

    def _all(self, sql: str, args: tuple = ()) -> list[tuple]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    # --- nonce ---
    def load_nonces(self, now: int) -> list[tuple[str, str, int]]:
        return self._all("SELECT client, nonce, exp FROM nonces WHERE exp > ? ORDER BY exp", (now,))

    def add_nonce(self, client: str, nonce: str, exp: int) -> None:
        self._exec("INSERT OR REPLACE INTO nonces VALUES (?,?,?)", (client, nonce, exp))

    def claim_nonce(self, client: str, nonce: str, exp: int, now: int) -> bool:
        """Атомарно занять nonce. False: его уже занял другой экземпляр/процесс (BK-04).

        Решение принимает PRIMARY KEY, а не локальный словарь: два владельца одной базы
        не примут один и тот же nonce. Просроченную запись этого ключа убираем заранее.
        """
        with self._lock:
            self._db.execute("DELETE FROM nonces WHERE client=? AND nonce=? AND exp<=?",
                             (client, nonce, now))
            cur = self._db.execute("INSERT OR IGNORE INTO nonces VALUES (?,?,?)",
                                   (client, nonce, exp))
            return cur.rowcount == 1

    def purge_nonces(self, now: int) -> None:
        self._exec("DELETE FROM nonces WHERE exp <= ?", (now,))

    # --- бюджет ---
    def load_budget(self, day: int) -> dict[str, int]:
        return dict(self._all("SELECT client, used FROM budget WHERE day = ?", (day,)))

    def set_budget(self, client: str, day: int, used: int) -> None:
        self._exec("INSERT OR REPLACE INTO budget VALUES (?,?,?)", (client, day, used))

    def spend_budget(self, client: str, day: int, amount: int, limit: int) -> int | None:
        """Атомарно списать квоту: новое значение или None, если лимит превышен (BK-04).

        BEGIN IMMEDIATE берёт блокировку записи на всю базу, поэтому два процесса не могут
        одновременно прочитать «осталось 1» и оба списать.
        """
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT day, used FROM budget WHERE client=?",
                                       (client,)).fetchone()
                used = row[1] if row is not None and row[0] == day else 0
                if used + amount > limit:
                    self._db.execute("ROLLBACK")
                    return None
                self._db.execute("INSERT OR REPLACE INTO budget VALUES (?,?,?)",
                                 (client, day, used + amount))
                self._db.execute("COMMIT")
                return used + amount
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def purge_budget(self, day: int) -> None:
        self._exec("DELETE FROM budget WHERE day < ?", (day,))

    # --- баны по IP ---
    def load_bans(self, now: int) -> dict[str, int]:
        return dict(self._all("SELECT ip, until FROM bans WHERE until > ?", (now,)))

    def set_ban(self, ip: str, until: int) -> None:
        self._exec("INSERT OR REPLACE INTO bans VALUES (?,?)", (ip, until))

    def del_ban(self, ip: str) -> None:
        self._exec("DELETE FROM bans WHERE ip = ?", (ip,))

    # --- аномалии (автозаморозка) ---
    def load_hits(self, since: int) -> list[tuple[str, int]]:
        return self._all("SELECT client, ts FROM hits WHERE ts > ? ORDER BY ts", (since,))

    def add_hit(self, client: str, ts: int, prune_before: int) -> None:
        with self._lock:
            self._db.execute("INSERT INTO hits VALUES (?,?)", (client, ts))
            self._db.execute("DELETE FROM hits WHERE client = ? AND ts <= ?", (client, prune_before))

    def clear_hits(self, client: str) -> None:
        self._exec("DELETE FROM hits WHERE client = ?", (client,))

    # --- автозаморозка (X-08) ---
    # Слой в state.db (каталог данных), а не в clients.json: под systemd каталог конфигурации
    # доступен только на чтение, и запись в реестр там падала. Реестр остаётся источником
    # ручной заморозки и отзыва; отзыв сильнее любого слоя.
    def is_frozen(self, client: str) -> bool:
        return bool(self._all("SELECT 1 FROM freezes WHERE client = ?", (client,)))

    def set_freeze(self, client: str, ts: int) -> None:
        self._exec("INSERT OR REPLACE INTO freezes VALUES (?,?)", (client, ts))

    def del_freeze(self, client: str) -> None:
        self._exec("DELETE FROM freezes WHERE client = ?", (client,))
