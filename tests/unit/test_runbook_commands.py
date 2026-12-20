"""Тест-страж: команды и флаги в docs/runbook.md существуют в CLI.

Извлекает строки, начинающиеся с ``gatekeeper `` внутри блоков кода, и разбирает их
парсером из ``gatekeeper.cli.main``: подкоманда должна существовать, а все флаги — быть
у этой подкоманды. Команды не запускаются, сеть и файлы шлюза не нужны. Тест падает,
если в runbook появится несуществующая команда или флаг.
"""
from __future__ import annotations

import argparse
import shlex
from pathlib import Path

from gatekeeper.cli.main import build_parser

ROOT = Path(__file__).resolve().parents[2]
RUNBOOK = ROOT / "docs" / "runbook.md"
_SHELL_STOP = {"|", "||", "&&", ";", "&", ">", ">>", "<", "2>", "2>>"}


def _runbook_commands() -> list[str]:
    """Строки из блоков кода, начинающиеся с «gatekeeper »."""
    lines: list[str] = []
    in_block = False
    for raw in RUNBOOK.read_text("utf-8").splitlines():
        if raw.strip().startswith("```"):
            in_block = not in_block
            continue
        if in_block:
            line = raw.strip()
            if line.startswith("gatekeeper "):
                lines.append(line)
    assert lines, f"в {RUNBOOK} не найдено ни одной команды gatekeeper в блоках кода"
    return lines


def _subparsers() -> tuple[argparse.ArgumentParser, dict[str, argparse.ArgumentParser]]:
    parser = build_parser()
    action = next(a for a in parser._actions
                  if isinstance(a, argparse._SubParsersAction))
    return parser, action.choices


def _options(parser: argparse.ArgumentParser) -> dict[str, argparse.Action]:
    out: dict[str, argparse.Action] = {}
    for action in parser._actions:
        for opt in action.option_strings:
            out[opt] = action
    return out


def _stop_at_shell(tokens: list[str], i: int) -> bool:
    return tokens[i] in _SHELL_STOP


def _check_line(line: str, parser: argparse.ArgumentParser,
                subcommands: dict[str, argparse.ArgumentParser]) -> None:
    try:
        tokens = shlex.split(line, posix=True)
    except ValueError as exc:
        raise AssertionError(f"не удалось разобрать строку {line!r}: {exc}") from None
    assert tokens and tokens[0] == "gatekeeper", f"строка не начинается с gatekeeper: {line!r}"

    global_opts = _options(parser)
    i = 1
    # Глобальные --config-dir/--data-dir до подкоманды.
    while i < len(tokens):
        tok = tokens[i]
        if _stop_at_shell(tokens, i):
            raise AssertionError(f"нет подкоманды до shell-оператора: {line!r}")
        if not tok.startswith("-"):
            break
        if tok.startswith("--") and "=" in tok:
            opt = tok.split("=", 1)[0]
            value_attached = True
        else:
            opt = tok
            value_attached = False
        if opt not in ("--config-dir", "--data-dir"):
            raise AssertionError(f"неизвестный глобальный флаг {tok!r} до подкоманды: {line!r}")
        action = global_opts[opt]
        if action.nargs == 0 or value_attached:
            i += 1
        else:
            if i + 1 >= len(tokens) or _stop_at_shell(tokens, i + 1):
                raise AssertionError(f"у флага {tok!r} нет значения: {line!r}")
            i += 2

    if i >= len(tokens):
        raise AssertionError(f"нет подкоманды gatekeeper: {line!r}")
    cmd = tokens[i]
    assert cmd in subcommands, f"неизвестная подкоманда {cmd!r}: {line!r}"
    i += 1
    opts = _options(subcommands[cmd])

    while i < len(tokens):
        tok = tokens[i]
        if _stop_at_shell(tokens, i):
            break
        if not tok.startswith("-"):
            raise AssertionError(
                f"лишний позиционный аргумент {tok!r} у подкоманды {cmd!r}: {line!r}")
        if tok.startswith("--") and "=" in tok:
            opt, _value = tok.split("=", 1)
            assert opt in opts, f"неизвестный флаг {opt!r} у подкоманды {cmd!r}: {line!r}"
            action = opts[opt]
            assert action.nargs != 0, (
                f"флаг {opt!r} не принимает значение у подкоманды {cmd!r}: {line!r}")
            i += 1
            continue
        assert tok in opts, f"неизвестный флаг {tok!r} у подкоманды {cmd!r}: {line!r}"
        action = opts[tok]
        if action.nargs == 0:
            i += 1
        else:
            if i + 1 >= len(tokens) or _stop_at_shell(tokens, i + 1):
                raise AssertionError(
                    f"у флага {tok!r} подкоманды {cmd!r} нет значения: {line!r}")
            i += 2


def test_runbook_commands_and_flags_exist() -> None:
    parser, subcommands = _subparsers()
    errors: list[str] = []
    for line in _runbook_commands():
        try:
            _check_line(line, parser, subcommands)
        except AssertionError as exc:
            errors.append(str(exc))
    assert not errors, "Ошибки в docs/runbook.md:\n" + "\n".join(errors)
