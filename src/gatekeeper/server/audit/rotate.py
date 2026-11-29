"""Ротация журнала по размеру с сохранением проверяемости цепочки (C-06).

Каждый сегмент (`audit.log`, затем `audit.log.<unix-ts>`) это самостоятельная цепочка
от GENESIS, и её первая запись — `audit_segment_started`: имя предыдущего сегмента, его
размер, последние seq и hash. Так голова старого сегмента остаётся зафиксированной в
новом, а `audit-verify` по-прежнему проверяет текущий файл целиком.

Порядок операций рассчитан на сбой в любой точке: новая голова (seq 0) пишется до подмены
файлов, а недописанный новый сегмент `audit.log.new` подбирается при следующем открытии
(`recover_pending_rotation`). Голова нового сегмента может оказаться записанной раньше,
чем старый журнал переименован в архив — в этом окне `recover_pending_rotation` не
откатывает ротацию (это оставило бы голову, не совпадающую ни с одним файлом, и заблокировало
бы старт, GHSA-xj8f-4vrj-j2qx), а доводит её до конца: заново архивирует старый журнал под
именем, которое уже записано в первой строке нового сегмента.

Ротация выполняется только под межпроцессным замком журнала: её вызывает владелец замка.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from gatekeeper.core.errors import AuditError
from gatekeeper.core.events import EventType, Severity
from gatekeeper.core.fileio import write_all
from gatekeeper.core.timeutil import unix_now
from gatekeeper.server.audit.chain import RECORD_KEYS
from gatekeeper.server.audit.sink import _BINARY, FileSink, _fsync_dir

_ARCHIVE_TS = re.compile(r"^(\d+)(?:\.\d+)?$")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)  # POSIX: не идти по подложенному симлинку


@dataclass(frozen=True)
class SegmentStart:
    """Первая запись нового сегмента: seq и hash (следующая запись будет seq + 1).

    `archive`/`head` — закрытый сегмент и его голова (для хука архивации, A7): они нужны
    вызывающему уже после снятия замка, поэтому ротация возвращает их, а не запускает
    внешнюю команду сама (внешняя команда не должна держать замок журнала).
    """

    seq: int
    hash: str
    archive: Path | None = None
    head: Path | None = None


def _archive_path(sink: FileSink, ts: int) -> Path:
    base, n = sink.path.name, 0
    while True:
        suffix = f".{ts}" if n == 0 else f".{ts}.{n}"
        candidate = sink.path.with_name(base + suffix)
        if not candidate.exists():
            return candidate
        n += 1
        if n > 1000:
            raise AuditError("cannot pick an archive name for the audit log")


def _archives(sink: FileSink) -> list[tuple[int, Path]]:
    prefix = sink.path.name + "."
    out: list[tuple[int, Path]] = []
    try:
        entries = list(sink.path.parent.iterdir())
    except FileNotFoundError:
        return out
    for p in entries:
        if not p.name.startswith(prefix):
            continue
        m = _ARCHIVE_TS.fullmatch(p.name[len(prefix):])
        if m is not None:
            out.append((int(m.group(1)), p))
    return sorted(out, key=lambda t: (t[0], t[1].name))


def _prune(sink: FileSink, keep: int) -> None:
    archives = _archives(sink)
    for _ts, path in archives[:max(0, len(archives) - keep)]:
        with contextlib.suppress(OSError):
            path.unlink()  # не мешаем ротации из-за старого архива
        with contextlib.suppress(OSError):
            path.with_name(path.name + ".head").unlink()


def _read_pending_start(pending: Path) -> dict | None:
    """Разобрать первую (единственную на этот момент) запись `audit.log.new`.

    None, если файл отсутствует или повреждён (сбой до того, как успела записаться
    хотя бы одна целая строка) — тогда сегмент считать несостоявшимся безопаснее,
    чем гадать по частично записанным байтам.
    """
    try:
        raw = pending.read_bytes()
    except FileNotFoundError:
        return None
    lines = raw.split(b"\n")
    if len(lines) < 2 or lines[0] == b"" or any(lines[1:-1]) or lines[-1] != b"":
        return None  # не одна целая строка: запись не завершилась (fsync не дошёл)
    try:
        rec = json.loads(lines[0])
    except ValueError:
        return None
    if not isinstance(rec, dict) or set(rec) != RECORD_KEYS:
        return None
    return rec


def recover_pending_rotation(sink: FileSink) -> None:
    """Довести до конца подмену файлов, прерванную сбоем (вызывать под замком).

    `rotate_audit_locked` пишет новую голову (seq 0 нового сегмента) ДО переименования
    старого журнала в архив. Если сбой пришёлся ровно в это окно, `chain.head` уже
    указывает на новый сегмент, а `sink.path` всё ещё содержит старое содержимое —
    прерванную так ротацию нельзя откатывать назад (откат оставил бы несовпадающую
    голову и заблокировал бы старт, GHSA-xj8f-4vrj-j2qx), нужно её ДОВЕСТИ ДО КОНЦА:
    заново заархивировать старый журнал под именем, записанным в первой строке нового
    сегмента, и подставить на его место новый сегмент.
    """
    pending = sink.path.with_name(sink.path.name + ".new")
    if not pending.exists():
        return
    rec = _read_pending_start(pending)
    head = sink.read_head() if rec is not None else None
    committed = (
        rec is not None and head is not None
        and head == (rec["seq"], rec["hash"])
    )
    if not sink.path.exists():
        # Старый журнал уже переименован в архив: подмена ушла дальше головы — просто
        # довести до конца (годится и при committed, и без него: имя исчезло — значит,
        # первая подмена уже случилась).
        os.replace(pending, sink.path)
        _fsync_dir(sink.path.parent)
        return
    if not committed:
        # Сбой до записи новой головы: старый журнал ещё главный, голова ещё старая,
        # новый сегмент не нужен.
        with contextlib.suppress(OSError):
            pending.unlink()
        return
    # Голова уже обещает новый сегмент, но старый журнал ещё не убран с дороги: закончить
    # архивацию, которую должен был сделать `rotate_audit_locked` следующим шагом.
    assert rec is not None  # committed=True уже требует этого (см. выше)
    data = rec["data"]
    archive = sink.path.with_name(data["previous_segment"])
    if archive.exists():  # имя занято (крайне маловероятно) — не затираем чужой файл
        archive = _archive_path(sink, int(rec["ts"]))
    os.replace(sink.path, archive)
    FileSink(archive, archive.with_name(archive.name + ".head")).write_head(
        int(data["previous_seq"]), str(data["previous_hash"]))
    os.replace(pending, sink.path)
    _fsync_dir(sink.path.parent)


def rotate_audit_locked(
    sink: FileSink, *, keep: int, clock: Callable[[], int] = unix_now
) -> SegmentStart:
    """Ротировать журнал. Вызывать под `sink.locked()`; прерывание = AuditError."""
    from gatekeeper.server.audit.chain import GENESIS_HASH, serialize_record
    from gatekeeper.server.audit.verify import verify_file

    res = verify_file(sink.path, sink.head_path, lock=False)
    if not res.ok:
        # Битый журнал не ротируем: иначе ошибка потеряется в архиве.
        raise AuditError(f"cannot rotate a broken audit log: {res.error}")
    size = sink.size()
    head = sink.read_head()
    ts = clock()
    archive = _archive_path(sink, ts)
    data = {
        "previous_segment": archive.name,
        "previous_size": size,
        "previous_seq": res.last_seq,
        "previous_hash": res.last_hash,
    }
    if head is not None:
        data["previous_head_seq"], data["previous_head_hash"] = head
    line, digest = serialize_record(
        0, ts, EventType.AUDIT_SEGMENT_STARTED.value, Severity.INFO.value, data, GENESIS_HASH)
    pending = sink.path.with_name(sink.path.name + ".new")
    # Имя предсказуемо (его ищет recover_pending_rotation), поэтому O_NOFOLLOW обязателен.
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY | _NOFOLLOW, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        write_all(fd, line + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    # Голова нового сегмента — до подмены: при сбое посередине старая голова (0) валидна.
    sink.write_head(0, digest)
    os.replace(sink.path, archive)
    # Голова архива рядом с ним: проверять старый сегмент можно и после ротации.
    FileSink(archive, archive.with_name(archive.name + ".head")).write_head(
        res.last_seq, res.last_hash)
    os.replace(pending, sink.path)
    _fsync_dir(sink.path.parent)
    _prune(sink, keep)
    return SegmentStart(0, digest, archive, archive.with_name(archive.name + ".head"))
