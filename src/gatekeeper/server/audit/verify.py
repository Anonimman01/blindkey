"""Проверка целостности всей цепочки журнала (без сети, только чтение)."""
from __future__ import annotations

import json
import os
from collections.abc import Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

from gatekeeper.core.errors import AuditError
from gatekeeper.server.audit.anchor import Anchor, check_anchors
from gatekeeper.server.audit.chain import (
    GENESIS_HASH,
    RECORD_KEYS,
    canonical_body,
    compute_hash,
    serialize_record,
)
from gatekeeper.server.audit.sink import FileSink


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    count: int = 0
    last_seq: int = -1
    last_hash: str = GENESIS_HASH
    error: str | None = None
    line_no: int | None = None  # номер строки с первой ошибкой (с 1)
    head_checked: bool = False  # сверена ли голова из chain.head
    anchors_checked: int = 0  # сколько якорей ЭТОГО сегмента сошлось с журналом
    # Хеш записи seq=0 этого сегмента: стабильный идентификатор сегмента для якорей
    # (GHSA-xj8f-4vrj-j2qx) — None для пустого журнала (сегмента ещё нет).
    first_hash: str | None = None
    # Машиночитаемая причина для тех, кто умеет починить проблему сам (audit-repair,
    # автоусечение оборванной строки). Текст error для оператора, code для логики.
    code: str | None = None


def _fail(msg: str, line_no: int | None, count: int = 0, *, code: str | None = None,
          **kw) -> VerifyResult:
    return VerifyResult(ok=False, count=count, error=msg, line_no=line_no, code=code, **kw)


def verify_lines(
    lines: list[bytes], expected_prev: str = GENESIS_HASH, start_seq: int = 0
) -> tuple[VerifyResult, list[str]]:
    """Проверить список строк. Возвращает (результат, список хешей по порядку)."""
    prev = expected_prev
    hashes: list[str] = []
    for i, line in enumerate(lines):
        n = i + 1
        try:
            rec = json.loads(line.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return _fail("line is not valid JSON", n, i, code="bad_json"), hashes
        if not isinstance(rec, dict) or set(rec) != RECORD_KEYS:
            return _fail("record has wrong fields", n, i, code="bad_fields"), hashes
        seq, ts, etype, sev = rec["seq"], rec["ts"], rec["type"], rec["sev"]
        data, rprev, rhash = rec["data"], rec["prev"], rec["hash"]
        if (
            isinstance(seq, bool) or not isinstance(seq, int)
            or isinstance(ts, bool) or not isinstance(ts, int)
            or not isinstance(etype, str) or not isinstance(sev, str)
            or not isinstance(data, dict)
            or not isinstance(rprev, str) or not isinstance(rhash, str)
        ):
            return _fail("record has wrong field types", n, i, code="bad_field_types"), hashes
        if seq != start_seq + i:
            return _fail("sequence number mismatch (record removed or reordered)", n, i,
                         code="seq_mismatch"), hashes
        if rprev != prev:
            return _fail("prev hash does not match previous record", n, i,
                         code="prev_mismatch"), hashes
        try:
            expected_hash = compute_hash(prev, canonical_body(seq, ts, etype, sev, data))
        except (ValueError, AuditError):
            return _fail("record cannot be hashed", n, i, code="bad_hash"), hashes
        if rhash != expected_hash:
            return _fail("record hash mismatch (record was modified)", n, i,
                         code="hash_mismatch"), hashes
        canon_line, _ = serialize_record(seq, ts, etype, sev, data, prev)
        if canon_line != line:
            return _fail("record is not in canonical form", n, i, code="non_canonical"), hashes
        prev = rhash
        hashes.append(rhash)
    last_seq = start_seq + len(lines) - 1 if lines else start_seq - 1
    return VerifyResult(True, len(lines), last_seq, prev), hashes


@dataclass(frozen=True)
class SegmentResult:
    """Проверка одного сегмента: имя файла нужно оператору, чтобы понять, где сбой."""

    segment: str
    result: VerifyResult


def _peek_first_hash(path: Path) -> str | None:
    """Дёшево подсмотреть заявленный hash записи seq=0, не проверяя цепочку.

    Только чтобы решить, какой архив ВООБЩЕ стоит проверять полностью — само совпадение
    ничего не доказывает (значение можно подделать), поэтому решение принимает только
    последующий полный verify_file (он пересчитывает хеш из содержимого).
    """
    try:
        with open(path, "rb") as fh:
            first_line = fh.readline()
    except OSError:
        return None
    if not first_line.endswith(b"\n"):
        return None
    try:
        rec = json.loads(first_line)
    except ValueError:
        return None
    h = rec.get("hash") if isinstance(rec, dict) else None
    return h if isinstance(h, str) else None


def _resolve_anchors_in_archives(
    sink: FileSink, anchors: Sequence[Anchor],
) -> tuple[int, str | None]:
    """Найти архивный сегмент для якорей, не подошедших текущему (живому) журналу.

    Это чинит именно жалобу из GHSA-xj8f-4vrj-j2qx: якорь, снятый до ротации, больше не
    даёт ложное «хвост удалён»/«журнал переписан» на обычном `audit-verify --anchors` —
    он находится в архиве и сверяется там. Полная перезапись журнала (без настоящей
    ротации, архивов вообще нет) по-прежнему ловится: такому якорю негде найтись.
    """
    from gatekeeper.server.audit.rotate import _archives  # избегаем цикла

    by_segment: dict[str, list[Anchor]] = {}
    for a in anchors:
        by_segment.setdefault(a.segment, []).append(a)
    if not by_segment:
        return 0, None
    matched = 0
    for _ts, archive in _archives(sink):
        if not by_segment:
            break
        seg_id = _peek_first_hash(archive)
        if seg_id is None or seg_id not in by_segment:
            continue
        group = by_segment.pop(seg_id)
        head = archive.with_name(archive.name + ".head")
        if not head.exists():
            return matched, (f"anchor segment found in {archive.name}, but it has no "
                              ".head file to verify it against")
        res = verify_file(archive, head, anchors=group, _scan_archives=False)
        if not res.ok:
            return matched, f"anchor segment {archive.name} failed verification: {res.error}"
        matched += res.anchors_checked
    return matched, None


def verify_all_segments(
    path: str | os.PathLike, *, anchors: Sequence[Anchor] | None = None
) -> list[SegmentResult]:
    """Все ротированные сегменты в хронологическом порядке, затем текущий журнал.

    Проверка останавливается на первом сбое: дальше цепочка всё равно не имеет смысла.
    Каждому сегменту передаётся весь список якорей: `verify_file` сам сверяет только те,
    чей `segment` совпал с хешем записи seq=0 именно этого сегмента (GHSA-xj8f-4vrj-j2qx),
    так что якорь, выданный до ротации, сверяется с архивом, а не с текущим журналом.
    Если после того, как все сегменты прошли проверку, какой-то из данных якорей так и не
    совпал ни с одним сегментом — его сегмент отсутствует (архив удалён вместе с якорем,
    или якорь не отсюда): это тоже признак подмены, и это отдельная (последняя) ошибка.
    """
    from gatekeeper.server.audit.rotate import _archives  # избегаем цикла

    sink = FileSink(path)
    out: list[SegmentResult] = []
    matched_total = 0
    for _ts, archive in _archives(sink):
        head = archive.with_name(archive.name + ".head")
        if not head.exists():
            # Без головы сегмент нечем проверить: его хвост можно отрезать незаметно.
            out.append(SegmentResult(archive.name, VerifyResult(
                ok=False, code="missing_head",
                error="archive has no .head file: cannot verify it independently")))
            return out
        res = verify_file(archive, head, anchors=anchors, _scan_archives=False)
        out.append(SegmentResult(archive.name, res))
        if not res.ok:
            return out
        matched_total += res.anchors_checked
    cur = verify_file(sink.path, sink.head_path, anchors=anchors, _scan_archives=False)
    out.append(SegmentResult(sink.path.name, cur))
    if not cur.ok:
        return out
    matched_total += cur.anchors_checked
    if anchors and matched_total < len(anchors):
        out.append(SegmentResult("<anchors>", VerifyResult(
            ok=False, code="unmatched_anchor",
            error=(f"{len(anchors) - matched_total} anchor(s) did not match any segment "
                   "in the log or its archives: tail removed, or anchor is not from "
                   "this log"))))
    return out


def verify_file(
    path: str | os.PathLike,
    head_path: str | os.PathLike | None = None,
    *,
    lock: bool = True,
    anchors: Sequence[Anchor] | None = None,
    _scan_archives: bool = True,
) -> VerifyResult:
    """Проверить файл журнала, голову из chain.head (если есть) и внешние якоря (если даны).

    lock=True: журнал и голова читаются одним снимком под замком, поэтому запись шлюза
    посреди проверки не даёт ложной «подмены». Замок только на чтение файлов; сама проверка
    идёт без замка и запись не блокирует. Если замок взять нельзя (нет прав на запись
    в каталог журнала), читаем без него, голову раньше журнала: журнал пишется первым,
    поэтому он всегда не короче головы. lock=False нужен вызывающему, который уже держит замок.

    Якорь сверяется с ЭТИМ сегментом только если его `segment` совпал с хешем записи seq=0
    журнала; якоря других сегментов (взятые до ротации) ищутся среди архивов рядом
    (`_scan_archives=True`, по умолчанию) — так `--anchors` без `--all-segments` тоже не
    даёт ложной тревоги после обычной ротации (GHSA-xj8f-4vrj-j2qx). `verify_all_segments`
    передаёт `_scan_archives=False`: она сама проходит по всем сегментам и делает это же
    на уровне всего журнала, без вложенного сканирования на каждый сегмент.
    """
    sink = FileSink(path, head_path)
    head_exc: AuditError | None = None
    head = None
    with sink.locked(required=False) if lock else nullcontext():
        try:
            head = sink.read_head()
        except AuditError as exc:
            head_exc = exc
        data = sink.read_bytes()
    if data and not data.endswith(b"\n"):
        return _fail("log ends with an incomplete line", len(data.split(b"\n")),
                     code="incomplete_tail")
    lines = data.split(b"\n")[:-1] if data else []
    result, hashes = verify_lines(lines)
    if not result.ok:
        return result
    if head_exc is not None:
        return _fail(str(head_exc), None, result.count, code="bad_head")
    head_checked = False
    if head is not None:
        hseq, hhash = head
        if hseq > result.last_seq:
            return _fail("log is shorter than chain.head (tail removed)", None, result.count,
                         code="tail_removed")
        if hashes[hseq] != hhash:
            return _fail("chain.head does not match log", None, result.count,
                         code="head_mismatch")
        # hseq < last_seq допустимо: сбой между записью строки и обновлением head.
        head_checked = True
    first_hash = hashes[0] if hashes else None
    matched = 0
    if anchors:
        err, matched = check_anchors(list(anchors), hashes, first_hash)
        if err is not None:
            return _fail(err, None, result.count)
        if _scan_archives and matched < len(anchors):
            foreign = [a for a in anchors if a.segment != first_hash]
            resolved, err2 = _resolve_anchors_in_archives(sink, foreign)
            if err2 is not None:
                return _fail(err2, None, result.count)
            matched += resolved
            if matched < len(anchors):
                # Якорь не относится к этому сегменту и не нашёлся ни в одном архиве рядом:
                # хвост удалён, журнал переписан целиком, или якорь вообще не отсюда — во
                # всех случаях не подтверждён. (verify_all_segments вызывает нас с
                # _scan_archives=False и сама решает это на уровне всего журнала — там
                # «не подошёл этому сегменту» совершенно нормально для якоря из другого.)
                return _fail(
                    f"{len(anchors) - matched} anchor(s) do not belong to this log's "
                    "current segment and were not found in any archive next to it: "
                    "tail removed, log replaced, or anchor is from a different log",
                    None, result.count)
    return VerifyResult(
        True, result.count, result.last_seq, result.last_hash,
        head_checked=head_checked, anchors_checked=matched, first_hash=first_hash,
    )
