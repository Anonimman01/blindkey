"""Вывод CLI. В режиме захвата (`--json`) строки не печатаются, а накапливаются."""
from __future__ import annotations

import contextlib
import json
import sys
from collections.abc import Iterator
from typing import Any

_captured: list[dict[str, str]] | None = None


def _emit(level: str, msg: str) -> bool:
    if _captured is None:
        return False
    _captured.append({"level": level, "message": msg})
    return True


@contextlib.contextmanager
def captured() -> Iterator[list[dict[str, str]]]:
    """Собирать info/warn/error вместо печати (для `--json`)."""
    global _captured
    previous, _captured = _captured, []
    try:
        yield _captured
    finally:
        _captured = previous


def print_json(doc: dict[str, Any]) -> None:
    """Один JSON-документ в stdout: ключи отсортированы, чтобы вывод сравнивался построчно."""
    print(json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2))


def info(msg: str) -> None:
    if not _emit("info", msg):
        print(msg)


def warn(msg: str) -> None:
    if not _emit("warning", msg):
        print(f"warning: {msg}")


def error(msg: str) -> None:
    if not _emit("error", msg):
        print(f"error: {msg}", file=sys.stderr)
