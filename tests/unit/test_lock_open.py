"""PK-05/NEW-02: lock-файлы не идут по симлинку и ужесточаются до 0600.

`os.open(..., O_CREAT, 0o600)` не добавлял `O_NOFOLLOW`, поэтому подложенный symlink менял
цель блокировки, а уже существующий lock с 0666 оставался 0666: режим из `os.open` действует
только при создании файла.
"""
import os
import stat

import pytest

from gatekeeper.server.audit.sink import _try_lock, _unlock
from gatekeeper.store.fsperm import FilePermissionError, open_lock

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX permissions and symlinks")


def mode_of(fd: int) -> int:
    return stat.S_IMODE(os.fstat(fd).st_mode)


def test_new_lock_file_is_private(tmp_path):
    fd = open_lock(tmp_path / "approvals.json.lock")
    try:
        assert mode_of(fd) == 0o600
    finally:
        os.close(fd)


@pytest.mark.parametrize("mask", [0o022, 0o002])
def test_existing_world_writable_lock_is_hardened(tmp_path, mask):
    lock = tmp_path / "clients.json.lock"
    lock.write_text("", encoding="utf-8")
    os.chmod(lock, 0o666)
    old = os.umask(mask)
    try:
        fd = open_lock(lock)
    finally:
        os.umask(old)
    try:
        assert mode_of(fd) == 0o600
    finally:
        os.close(fd)


def test_lock_symlink_is_refused_and_its_target_untouched(tmp_path):
    target = tmp_path / "victim"
    target.write_text("do not touch", encoding="utf-8")
    lock = tmp_path / "audit.log.lock"
    lock.symlink_to(target)

    with pytest.raises(FilePermissionError):
        open_lock(lock)
    assert target.read_text(encoding="utf-8") == "do not touch"


def test_lock_that_is_a_directory_is_refused(tmp_path):
    lock = tmp_path / "approvals.json.lock"
    lock.mkdir()
    with pytest.raises(FilePermissionError):
        open_lock(lock)


def test_reopening_keeps_the_lock_exclusive(tmp_path):
    lock = tmp_path / "approvals.json.lock"
    first = open_lock(lock)
    _try_lock(first)
    second = open_lock(lock)
    try:
        with pytest.raises(OSError):
            _try_lock(second)
    finally:
        os.close(second)
        _unlock(first)
        os.close(first)

    third = open_lock(lock)  # после снятия замка файл снова свободен
    try:
        _try_lock(third)
        _unlock(third)
    finally:
        os.close(third)
