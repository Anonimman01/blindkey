"""Сбой ротации между записью новой головы и переименованием старого журнала.

GHSA-xj8f-4vrj-j2qx (часть 2): `rotate_audit_locked` пишет chain.head нового сегмента
до того, как старый `audit.log` переименован в архив. Сбой ровно в этом окне раньше
трактовался `recover_pending_rotation` как «сбой до первой подмены» и отбрасывал
`audit.log.new`, оставляя старый журнал с головой нового сегмента — AuditChain отказывался
стартовать. Теперь recover должен ДОВЕСТИ ротацию до конца, а не откатывать её.
"""
import os
from pathlib import Path

import pytest

from gatekeeper.core.events import EventType
from gatekeeper.server.audit.chain import AuditChain
from gatekeeper.server.audit.rotate import (
    _archives as _rotate_archives,
)
from gatekeeper.server.audit.rotate import (
    recover_pending_rotation,
    rotate_audit_locked,
)
from gatekeeper.server.audit.sink import FileSink
from gatekeeper.server.audit.verify import verify_file


def _archives(tmp_path):
    return [p for _ts, p in _rotate_archives(FileSink(tmp_path / "audit.log"))]


def test_crash_between_head_write_and_old_log_rename_is_recovered(tmp_path, monkeypatch):
    path = tmp_path / "audit.log"
    # max_bytes=0: эта цепочка сама не ротирует, ротацию вызываем вручную в нужный момент.
    chain = AuditChain(FileSink(path), max_bytes=0)
    for i in range(5):
        chain.append(EventType.SERVER_STARTED, {"i": i})
    pre_seq, pre_hash = chain.head

    sink = FileSink(path)
    real_replace = os.replace
    calls: list[tuple[Path, Path]] = []

    def fake_replace(src, dst):
        calls.append((Path(src), Path(dst)))
        if len(calls) == 2:
            # 1-й os.replace публикует chain.head (write_head's tmp -> chain.head);
            # симулируем сбой сразу после него — на 2-м os.replace, которым
            # rotate_audit_locked переименовывает старый audit.log в архив.
            raise OSError("simulated crash: killed between write_head and archive rename")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", fake_replace)
    with pytest.raises(OSError), sink.locked():
        rotate_audit_locked(sink, keep=10)
    monkeypatch.setattr(os, "replace", real_replace)

    # Состояние на диске ровно как в PoC из отчёта: audit.log всё ещё старый,
    # audit.log.new — недописанный новый сегмент, chain.head уже указывает на него.
    assert path.exists()
    pending = path.with_name(path.name + ".new")
    assert pending.exists()
    head = sink.read_head()
    assert head is not None and head[0] == 0

    with sink.locked():
        recover_pending_rotation(sink)

    # Ротация доведена до конца: новый сегмент теперь живой журнал и самосогласован.
    assert not pending.exists()
    res = verify_file(path, sink.head_path)
    assert res.ok, res.error
    assert res.last_seq == 0

    # Старый сегмент заархивирован и сам по себе проверяем, с головой на момент сбоя.
    archives = _archives(tmp_path)
    assert len(archives) == 1
    archive = archives[0]
    old_res = verify_file(archive, archive.with_name(archive.name + ".head"))
    assert old_res.ok, old_res.error
    assert old_res.last_seq == pre_seq
    assert old_res.last_hash == pre_hash

    # Сам баг: раньше это падало с AuditError ("audit log failed verification").
    chain2 = AuditChain(FileSink(path))
    assert chain2.head == (0, res.last_hash)


def test_crash_before_head_write_is_still_discarded(tmp_path, monkeypatch):
    """Контрольный случай: сбой ДО write_head — старое поведение (откат) остаётся верным."""
    path = tmp_path / "audit.log"
    chain = AuditChain(FileSink(path), max_bytes=0)
    for i in range(3):
        chain.append(EventType.SERVER_STARTED, {"i": i})
    pre_seq, pre_hash = chain.head

    sink = FileSink(path)
    real_write_head = sink.write_head

    def fake_write_head(seq, digest):
        raise OSError("simulated crash: killed before write_head")

    monkeypatch.setattr(sink, "write_head", fake_write_head)
    with pytest.raises(OSError), sink.locked():
        rotate_audit_locked(sink, keep=10)
    monkeypatch.setattr(sink, "write_head", real_write_head)

    pending = path.with_name(path.name + ".new")
    assert pending.exists()
    with sink.locked():
        recover_pending_rotation(sink)
    assert not pending.exists()
    assert not _archives(tmp_path)  # ротация не состоялась: ничего не заархивировано

    res = verify_file(path, sink.head_path)
    assert res.ok and res.last_seq == pre_seq and res.last_hash == pre_hash
