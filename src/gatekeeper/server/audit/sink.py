"""Файловое хранилище журнала: права 0600, fsync после каждой записи (или пачки записей)."""
from __future__ import annotations

import os
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from gatekeeper.core.errors import AuditError
from gatekeeper.core.fileio import write_all
from gatekeeper.store.fsperm import FilePermissionError, open_lock

_BINARY = getattr(os, "O_BINARY", 0)  # Windows: не переводить \n в \r\n


def _fsync_dir(path: Path) -> None:
    """fsync каталога, чтобы rename/создание файла пережили сбой (не на Windows)."""
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _try_lock(fd: int) -> None:
    """Неблокирующая попытка взять эксклюзивный замок; OSError, если занят."""
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined,unused-ignore]
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined,unused-ignore]


def _unlock(fd: int) -> None:
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined,unused-ignore]
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)  # type: ignore[attr-defined,unused-ignore]


class FileSink:
    def __init__(self, path: str | os.PathLike, head_path: str | os.PathLike | None = None):
        self.path = Path(path)
        self.head_path = Path(head_path) if head_path else self.path.parent / "chain.head"
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    @property
    def lock_path(self) -> Path:
        return self.path.with_name(self.path.name + ".lock")

    @contextmanager
    def locked(self, *, required: bool = True, timeout: float = 10.0) -> Iterator[bool]:
        """Межпроцессный эксклюзивный замок на журнал (файл <журнал>.lock).

        Замок рекомендательный (advisory): защищает от одновременной записи шлюза и CLI,
        а не от злонамеренного процесса. Снимается ОС при смерти процесса.
        required=True: не удалось взять замок за timeout секунд = AuditError.
        required=False (для чтения): не вышло, работаем без замка, значение True/False.
        """
        fd = -1
        got = False
        try:
            try:
                fd = open_lock(self.lock_path)
            except FilePermissionError as exc:
                if required:
                    raise AuditError("cannot open audit lock file") from exc
            else:
                try:
                    deadline = time.monotonic() + timeout
                    while True:
                        try:
                            _try_lock(fd)
                            got = True
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise AuditError("audit log lock timeout") from None
                            time.sleep(0.005)
                except (OSError, AuditError) as exc:
                    if required:
                        if isinstance(exc, AuditError):
                            raise
                        raise AuditError("cannot open audit lock file") from exc
            yield got
        finally:
            if fd >= 0:
                if got:
                    with suppress(OSError):
                        _unlock(fd)
                os.close(fd)

    def size(self) -> int:
        try:
            return self.path.stat().st_size
        except FileNotFoundError:
            return 0

    def read_range(self, start: int, end: int) -> bytes:
        """Байты журнала [start, end)."""
        try:
            with open(self.path, "rb") as f:
                f.seek(start)
                return f.read(max(0, end - start))
        except FileNotFoundError:
            return b""

    def append_line(self, line: bytes) -> None:
        self.append_lines([line])

    def append_lines(self, lines: list[bytes]) -> None:
        """Записать пачку строк одним write и одним fsync (group commit)."""
        if not lines:
            return
        if any(b"\n" in line for line in lines):
            raise AuditError("line must not contain newline")
        payload = b"\n".join(lines) + b"\n"
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | _BINARY
        fd = os.open(self.path, flags, 0o600)
        try:
            if hasattr(os, "fchmod"):  # режим 0600 в open() действует только при создании файла
                os.fchmod(fd, 0o600)
            write_all(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)

    def write_head(self, seq: int, hash_hex: str) -> None:
        """Атомарно записать голову цепочки: '<seq> <hash>'."""
        # mkstemp: непредсказуемое имя и O_EXCL — подложенный симлинк не будет открыт.
        fd, tmp_name = tempfile.mkstemp(dir=str(self.head_path.parent),
                                        prefix=self.head_path.name + ".", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            write_all(fd, f"{seq} {hash_hex}\n".encode("ascii"))
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            tmp.unlink(missing_ok=True)
            raise
        else:
            os.close(fd)
        os.replace(tmp, self.head_path)
        _fsync_dir(self.head_path.parent)

    def read_bytes(self) -> bytes:
        try:
            return self.path.read_bytes()
        except FileNotFoundError:
            return b""

    def truncate(self, size: int) -> None:
        """Отрезать файл до size байт (используется починкой оборванной строки)."""
        try:
            fd = os.open(self.path, os.O_WRONLY | _BINARY)
        except FileNotFoundError as exc:
            raise AuditError("audit log is missing") from exc
        try:
            os.ftruncate(fd, size)
            os.fsync(fd)
        finally:
            os.close(fd)

    def read_head(self) -> tuple[int, str] | None:
        try:
            raw = self.head_path.read_text("ascii").strip()
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError) as exc:
            raise AuditError("cannot read chain.head") from exc
        parts = raw.split(" ")
        if len(parts) != 2 or not parts[0].isdigit() or len(parts[1]) != 64:
            raise AuditError("chain.head is malformed")
        return int(parts[0]), parts[1]
