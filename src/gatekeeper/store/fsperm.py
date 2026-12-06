"""Проверка и приведение прав файлов данных (аудит 0.3.3: N-03, GK-04, GK-05).

`os.open(..., O_CREAT, 0o600)` действует только при создании: уже существующий файл с 0644
(бэкап, `cp` без `-p`, umask 022) остался бы читаемым для группы/остальных. Эта функция при
старте приводит режим к 0600, а подозрительные случаи (симлинк, не обычный файл, чужой
владелец) считает ошибкой. На Windows не проверяется.
"""
from __future__ import annotations

import os
import stat
from contextlib import suppress
from pathlib import Path

from gatekeeper.core.errors import GatekeeperError

_SIDECARS = ("-wal", "-shm", "-journal")
_BINARY = getattr(os, "O_BINARY", 0)  # Windows: не переводить \n в \r\n


class FilePermissionError(GatekeeperError):
    """Файл данных нельзя использовать безопасно (тип, владелец, права)."""


def harden_private_file(path: str | os.PathLike, *, missing_ok: bool = True) -> None:
    """Файл должен быть обычным, принадлежать текущему пользователю и иметь режим 0600.

    Лишние биты режима снимаются (chmod 0600). Символьная ссылка, не обычный файл или чужой
    владелец — FilePermissionError. Отсутствующий файл допустим (создастся с 0600).
    """
    if os.name == "nt":
        return
    p = os.fspath(path)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        if missing_ok:
            return
        raise FilePermissionError(f"{Path(p).name} is missing") from None
    name = Path(p).name
    if stat.S_ISLNK(st.st_mode):
        raise FilePermissionError(f"{name} must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise FilePermissionError(f"{name} is not a regular file")
    if st.st_uid != os.geteuid():  # type: ignore[attr-defined,unused-ignore]
        raise FilePermissionError(f"{name} must be owned by the user running gatekeeper")
    if stat.S_IMODE(st.st_mode) != 0o600:
        os.chmod(p, 0o600)


def open_lock(path: str | os.PathLike) -> int:
    """Открыть lock-файл для flock: не идти по symlink и держать режим 0600.

    `os.open(..., O_CREAT, 0o600)` задаёт режим только при создании: lock, созданный или
    скопированный с 0666, оставался доступен группе/остальным (NEW-02). Symlink на месте
    lock-файла перенаправлял бы блокировку на чужой файл (PK-05), поэтому открываем с
    `O_NOFOLLOW`, а тип и владельца проверяем после открытия по `fstat`.

    Возвращает fd: вызывающий закрывает его сам. Любая причина отказа — FilePermissionError.
    """
    p = os.fspath(path)
    name = Path(p).name
    flags = os.O_RDWR | os.O_CREAT | _BINARY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags, 0o600)
    except OSError as exc:
        raise FilePermissionError(f"cannot open {name} for locking: {exc.strerror}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FilePermissionError(f"{name} is not a regular file")
        if os.name != "nt":
            if st.st_uid != os.geteuid():  # type: ignore[attr-defined,unused-ignore]
                raise FilePermissionError(
                    f"{name} must be owned by the user running gatekeeper")
            if stat.S_IMODE(st.st_mode) & 0o077:
                # Тип и владелец уже проверены; Windows режим не проверяет.
                with suppress(OSError):
                    os.fchmod(fd, 0o600)  # type: ignore[attr-defined,unused-ignore]
    except BaseException:
        os.close(fd)
        raise
    return fd


def harden_sqlite_files(path: str | os.PathLike) -> None:
    """state.db и его -wal/-shm/-journal."""
    harden_private_file(path)
    for suffix in _SIDECARS:
        harden_private_file(os.fspath(path) + suffix)
