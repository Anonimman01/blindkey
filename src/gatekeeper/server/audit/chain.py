"""Журнал с цепочкой хешей: hash_i = SHA256(hash_{i-1} || запись_i).

Каждая строка файла журнала это одна JSON-запись в каноническом виде:
    {"data":{...},"hash":"<hex>","prev":"<hex>","seq":N,"sev":"info","ts":T,"type":"..."}

Правка, удаление или перестановка записей ломает цепочку. Ограничение:
взломщик, имеющий доступ на запись к журналу и к chain.head, может переписать
всё целиком; от этого защищают внешние якоря (v2).

Журнал ограничен по размеру: при `max_bytes > 0` запись ротируется (см. rotate.py), а
оборванная последняя строка при `repair_tail=True` отрезается с событием
`audit_tail_repaired` (см. repair.py). Ротация и починка идут под тем же файловым замком.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from gatekeeper.core.dlp import MODES as DLP_MODES
from gatekeeper.core.dlp import apply_dlp
from gatekeeper.core.errors import AuditError
from gatekeeper.core.events import EventType, Severity
from gatekeeper.core.redact import redact_obj
from gatekeeper.core.timeutil import unix_now
from gatekeeper.server.audit.repair import TailRepair, truncate_incomplete_tail
from gatekeeper.server.audit.sink import FileSink

if TYPE_CHECKING:  # rotate импортирует chain лениво: только для аннотации
    from gatekeeper.server.audit.rotate import SegmentStart

GENESIS_HASH = "0" * 64
RECORD_KEYS = frozenset({"seq", "ts", "type", "sev", "data", "prev", "hash"})
_ARCHIVE_TIMEOUT = 30.0  # потолок на внешнюю команду архивации


def _dumps(obj: Any) -> bytes:
    try:
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise AuditError("record is not JSON-serializable") from exc


def canonical_body(seq: int, ts: int, event_type: str, sev: str, data: dict) -> bytes:
    """Часть записи, которая хешируется (всё, кроме prev и hash)."""
    return _dumps({"seq": seq, "ts": ts, "type": event_type, "sev": sev, "data": data})


def compute_hash(prev_hash: str, body: bytes) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hash) + body).hexdigest()


def serialize_record(
    seq: int, ts: int, event_type: str, sev: str, data: dict, prev: str
) -> tuple[bytes, str]:
    """Вернуть (строка записи без перевода строки, hash записи)."""
    h = compute_hash(prev, canonical_body(seq, ts, event_type, sev, data))
    line = _dumps(
        {
            "seq": seq, "ts": ts, "type": event_type, "sev": sev,
            "data": data, "prev": prev, "hash": h,
        }
    )
    return line, h


class AuditChain:
    """Запись в журнал. Потокобезопасна и безопасна между процессами.

    Между процессами: запись идёт под файловым замком (FileSink.locked); внутри замка
    хвост журнала пересинхронизируется, чтобы подхватить записи, добавленные другими
    процессами (шлюз, add-client, decoy-create), и цепочка не раздваивалась.
    """

    def __init__(
        self,
        sink: FileSink,
        *,
        clock: Callable[[], int] = unix_now,
        verify_on_open: bool = True,
        secrets: tuple = (),
        repair_tail: bool = False,
        max_bytes: int = 0,
        keep: int = 10,
        archive_command: tuple[str, ...] = (),
        dlp: str = "off",
        on_alert: Callable[[str, dict, dict], None] | None = None,
    ) -> None:
        from gatekeeper.server.audit.rotate import recover_pending_rotation
        from gatekeeper.server.audit.verify import verify_file  # избегаем цикла

        if max_bytes < 0:
            raise ValueError("max_bytes must be >= 0")
        if max_bytes > 0 and keep < 1:
            raise ValueError("keep must be >= 1 when rotation is enabled")
        if dlp not in DLP_MODES:
            raise ValueError(f"dlp must be one of {list(DLP_MODES)}")
        self._dlp = dlp
        # Вызывается ПОСЛЕ записи ALERT-события (вне замков); сбой обработчика не влияет на журнал.
        self._on_alert = on_alert
        self._sink = sink
        self._clock = clock
        self._lock = threading.Lock()  # замок записи: один «лидер» сбрасывает пачку
        self._pending_lock = threading.Lock()
        self._pending: list[_Pending] = []
        self._secrets = tuple(secrets)  # известные секреты: маскируются в data
        self._next_seq = 0
        self._last_hash = GENESIS_HASH
        self._segment_id: str | None = None  # хеш записи seq=0 текущего сегмента (якоря)
        self._offset = 0  # сколько байт журнала уже учтено (проверено) этим процессом
        self._inode: int | None = None  # идентичность файла: ротация подменяет inode
        self._repair_tail = bool(repair_tail)
        self._max_bytes = int(max_bytes)
        self._keep = int(keep)
        # Хук архивации: команда и её аргументы списком, без shell-интерполяции (A7).
        self._archive_command = tuple(archive_command)
        self._rotated: SegmentStart | None = None  # закрытый сегмент ждёт хука
        # Защита от повторного входа: событие об ошибке хука само может перерасти лимит и
        # вызвать ротацию. Без флага это была бы рекурсивная цепочка ротация -> хук ->
        # ротация на маленьком audit_max_bytes.
        self._archive_running = False
        self._pending_repair: TailRepair | None = None
        if verify_on_open:
            with sink.locked():
                recover_pending_rotation(sink)  # подобрать сегмент после сбоя ротации
                # замок уже наш: verify_file не должен брать его второй раз
                res = verify_file(sink.path, sink.head_path, lock=False)
                if not res.ok and self._repair_tail and res.code == "incomplete_tail":
                    self._pending_repair = truncate_incomplete_tail(sink)
                    res = verify_file(sink.path, sink.head_path, lock=False)
                if not res.ok:
                    raise AuditError(f"audit log failed verification: {res.error}")
                self._next_seq = res.last_seq + 1
                self._last_hash = res.last_hash
                self._segment_id = res.first_hash
                self._offset = sink.size()
                self._inode = self._inode_of()
        if self._pending_repair is not None:
            repair = self._pending_repair
            self._pending_repair = None
            self.append(EventType.AUDIT_TAIL_REPAIRED,
                        {"removed_bytes": repair.removed_bytes,
                         "removed_sha256": repair.removed_sha256},
                        Severity.WARNING)

    @property
    def next_seq(self) -> int:
        return self._next_seq

    @property
    def head(self) -> tuple[int, str]:
        """(seq, hash) последней записанной записи; seq = -1 для пустого журнала.

        Нужен автоякорям (A8): якорь — это ровно голова цепочки в момент времени.
        """
        return self._next_seq - 1, self._last_hash

    @property
    def segment_id(self) -> str | None:
        """Хеш записи seq=0 текущего сегмента: стабильный идентификатор сегмента для якорей
        (GHSA-xj8f-4vrj-j2qx). None, если в текущем сегменте ещё нет ни одной записи."""
        return self._segment_id

    def _inode_of(self) -> int | None:
        try:
            return self._sink.path.stat().st_ino
        except FileNotFoundError:
            return None

    def _reverify(self) -> None:
        """Под замком: перечитать журнал целиком (например, после ротации другим процессом)."""
        from gatekeeper.server.audit.verify import verify_file  # избегаем цикла

        res = verify_file(self._sink.path, self._sink.head_path, lock=False)
        if not res.ok:
            # Журнал стал короче без ротации: хвост удалён или файл переписан.
            raise AuditError(f"audit log was truncated or fails verification: {res.error}")
        self._next_seq = res.last_seq + 1
        self._last_hash = res.last_hash
        self._segment_id = res.first_hash
        self._offset = self._sink.size()
        self._inode = self._inode_of()

    def _sync_tail(self) -> None:
        """Под замком: учесть записи других процессов (проверяя их цепочку)."""
        from gatekeeper.server.audit.verify import verify_lines  # избегаем цикла

        inode = self._inode_of()
        size = self._sink.size()
        if inode is None:
            if size == 0:
                return  # журнала ещё нет: первая запись создаст файл
            raise AuditError("audit log is missing")
        if self._inode is None:
            self._inode = inode  # журнал создан другим процессом после нашего открытия
        elif inode != self._inode:
            self._reverify()  # журнал ротирован другим процессом
            return
        if size == self._offset:
            return
        if size < self._offset:  # журнал укорочен или переписан
            self._reverify()
            return
        data = self._sink.read_range(self._offset, size)
        if not data.endswith(b"\n"):
            if not self._repair_tail:
                raise AuditError("audit log ends with an incomplete line")
            cut = data.rfind(b"\n") + 1
            if cut == 0:
                raise AuditError("audit log ends with an incomplete line")
            self._sink.truncate(self._offset + cut)
            removed = data[cut:]
            self._pending_repair = TailRepair(len(removed), hashlib.sha256(removed).hexdigest())
            data = data[:cut]
            size = self._offset + cut
        res, _ = verify_lines(data.split(b"\n")[:-1], self._last_hash, self._next_seq)
        if not res.ok:
            raise AuditError(f"audit log failed verification: {res.error}")
        self._next_seq = res.last_seq + 1
        self._last_hash = res.last_hash
        self._offset = size

    def _run_archive_hook(self, seg) -> None:
        """Вызвать внешнюю команду архивации для закрытого сегмента (A7).

        Команда получает два пути: сегмент и его `.head`. Она запускается списком
        аргументов (shell=False), поэтому пути не интерпретируются оболочкой. Ошибка
        хука не останавливает шлюз и не отменяет ротацию: она пишется как событие.
        """
        if seg.archive is None or seg.head is None or self._archive_running:
            return
        self._archive_running = True
        reason: str | None = None
        try:
            completed = subprocess.run(  # список аргументов: shell не участвует
                [*self._archive_command, str(seg.archive), str(seg.head)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=_ARCHIVE_TIMEOUT, check=False)
            if completed.returncode != 0:
                reason = f"exit_code_{completed.returncode}"
        except subprocess.TimeoutExpired:
            reason = "timeout"
        except OSError as exc:  # нет файла, нет прав: только тип, без текста
            reason = type(exc).__name__
        try:
            if reason is None:
                return
            with contextlib.suppress(Exception):  # журнал недоступен: ротация уже состоялась
                self.append("audit_archive_failed",
                            {"segment": seg.archive.name, "reason": reason},
                            Severity.ALERT)
        finally:
            self._archive_running = False

    def append(
        self,
        event_type: EventType | str,
        data: dict | None = None,
        severity: Severity | str = Severity.INFO,
    ) -> dict:
        """Добавить запись и вернуть {"seq", "hash"} после fsync.

        Group commit: запись ставится в очередь, а поток, который первым взял замок записи,
        сбрасывает на диск всю накопившуюся пачку одним write и одним fsync. Пока идёт fsync,
        остальные потоки копят записи, поэтому лишней задержки в простое нет, а под нагрузкой
        на пачку приходится один fsync. Каждый вызывающий возвращается только после fsync
        своей записи (durability не меняется).
        """
        etype = event_type.value if isinstance(event_type, EventType) else str(event_type)
        sev = severity.value if isinstance(severity, Severity) else str(severity)
        payload = {} if data is None else data
        if not isinstance(payload, dict):
            raise AuditError("data must be a dict")
        clean = redact_obj(payload, self._secrets)
        if self._dlp != "off":
            # DLP до хеширования: цепочка проверяется по уже замаскированным данным.
            clean, hits = apply_dlp(clean, self._dlp)
            if hits:
                clean["dlp"] = hits
        item = _Pending(etype, sev, clean)
        with self._pending_lock:
            self._pending.append(item)
        with self._lock:
            if not item.done:  # иначе нас уже записал другой поток в своей пачке
                self._flush()
            if self._archive_running:
                # Внутри хука: не углубляемся в рекурсию, ротация обработается следующим
                # вызовом append из шлюза или CLI.
                rotated = None
            else:
                rotated, self._rotated = self._rotated, None
        # Хук — вне замка журнала: медленная внешняя команда не задерживает записи.
        if rotated is not None and self._archive_command:
            self._run_archive_hook(rotated)
        if item.error is not None:
            raise item.error
        assert item.result is not None
        if sev == Severity.ALERT.value and self._on_alert is not None:
            with contextlib.suppress(Exception):  # уведомление не должно ломать запись
                self._on_alert(etype, item.data, item.result)
        return item.result

    def _rotate_if_needed(self) -> None:
        """Под замком: сегмент перерос лимит — начать новый."""
        from gatekeeper.server.audit.rotate import rotate_audit_locked  # избегаем цикла

        if self._max_bytes <= 0 or self._sink.size() <= self._max_bytes:
            return
        seg = rotate_audit_locked(self._sink, keep=self._keep, clock=self._clock)
        self._next_seq, self._last_hash = seg.seq + 1, seg.hash
        self._segment_id = seg.hash  # новый сегмент: seg.hash это хеш его записи seq=0
        self._offset = self._sink.size()
        self._inode = self._inode_of()
        self._rotated = seg

    def _flush(self) -> None:
        """Под self._lock: записать все ожидающие записи одной пачкой."""
        with self._pending_lock:
            batch, self._pending = self._pending, []
        if not batch:
            return
        try:
            with self._sink.locked():
                self._rotate_if_needed()
                self._sync_tail()
                if self._pending_repair is not None:
                    repair, self._pending_repair = self._pending_repair, None
                    batch.append(_Pending(
                        EventType.AUDIT_TAIL_REPAIRED.value, Severity.WARNING.value,
                        {"removed_bytes": repair.removed_bytes,
                         "removed_sha256": repair.removed_sha256}))
                seq, prev = self._next_seq, self._last_hash
                lines: list[bytes] = []
                written: list[tuple[_Pending, dict]] = []
                for item in batch:
                    try:  # сбой сериализации одной записи не должен ронять всю пачку
                        line, h = serialize_record(
                            seq, self._clock(), item.etype, item.sev, item.data, prev)
                    except AuditError as exc:
                        item.error, item.done = exc, True
                        continue
                    lines.append(line)
                    written.append((item, {"seq": seq, "hash": h}))
                    seq, prev = seq + 1, h
                if lines:
                    self._sink.append_lines(lines)
                    self._sink.write_head(seq - 1, prev)
                    self._offset += sum(len(ln) + 1 for ln in lines)
                    if self._next_seq == 0:
                        # Первая запись нового (ранее пустого) сегмента: её хеш — это
                        # segment_id, пока его не было взять неоткуда (first_hash был None).
                        self._segment_id = written[0][1]["hash"]
                    self._next_seq, self._last_hash = seq, prev
            for item, res in written:
                item.result, item.done = res, True
        except BaseException as exc:
            for item in batch:
                if not item.done:
                    item.error, item.done = exc, True
            if not isinstance(exc, Exception):
                raise


@dataclass
class _Pending:
    etype: str
    sev: str
    data: dict
    result: dict | None = None
    error: BaseException | None = None
    done: bool = field(default=False)
