"""Подготовка релиза gatekeeper/blindkey.

Один источник версии — `pyproject.toml`; скрипт поднимает её во всех местах, где она
объявлена, переносит содержимое `[Unreleased]` в раздел новой версии и проверяет, что тег
стоит на коммите основной ветки.

Использование::

    python scripts/release.py 0.5.2
    python scripts/release.py 0.5.2 --dry-run
    python scripts/release.py 0.5.2 --date 2026-12-07
    python scripts/release.py --check
    python scripts/release.py --verify-tag

`--check` сверяет версии в pyproject.toml, src/gatekeeper/__init__.py, README.md,
README.ru.md, CHANGELOG.md и документах (docs/threat-model.md, docs/SECURITY-HISTORY.md)
и печатает, где именно расхождение. Этим же режимом пользуется CI.

`--verify-tag` требует существующий тег `vX.Y.Z` и проверяет, что его коммит входит в
основную ветку (`origin/main`, иначе `main`). Обычный запуск тоже проверяет уже
существующий тег, но не требует его создания: тег ставят после коммита с версией.
"""
from __future__ import annotations

import argparse
import datetime as dt
import difflib
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

VERSION_RE = r"(?P<version>\d+\.\d+\.\d+)"


@dataclass(frozen=True)
class Target:
    """Файл и шаблон строки, в которой объявлена версия."""

    path: str
    label: str
    pattern: re.Pattern[str]

    def read(self, root: Path) -> str | None:
        match = self.pattern.search((root / self.path).read_text("utf-8"))
        return match.group("version") if match else None

    def replace(self, text: str, version: str) -> str:
        match = self.pattern.search(text)
        if match is None:
            return text
        return text[: match.start("version")] + version + text[match.end("version"):]


TARGETS = (
    Target("pyproject.toml", "pyproject.toml",
           re.compile(r"(?m)^version = \"" + VERSION_RE + r"\"$")),
    Target("src/gatekeeper/__init__.py", "src/gatekeeper/__init__.py",
           re.compile(r"(?m)^__version__ = \"" + VERSION_RE + r"\"$")),
    Target("README.md", "README.md",
           re.compile(r"(?m)^Version " + VERSION_RE + r", Apache-2\.0 license\.$")),
    Target("README.ru.md", "README.ru.md",
           re.compile(r"(?m)^.*Версия " + VERSION_RE + r", лицензия Apache-2\.0\..*$")),
    Target("docs/threat-model.md", "docs/threat-model.md",
           re.compile(r"(?m)^Версия " + VERSION_RE + r"\..*$")),
    Target("docs/SECURITY-HISTORY.md", "docs/SECURITY-HISTORY.md",
           re.compile(r"(?m)^.*Состояние на \*\*v" + VERSION_RE + r"\*\*.*$")),
)

CHANGELOG = "CHANGELOG.md"
CHANGELOG_VERSION = re.compile(r"(?m)^## \[(?P<version>\d+\.\d+\.\d+)\] - (?P<date>\d{4}-\d{2}-\d{2})$")
UNRELEASED = re.compile(r"(?m)^## \[Unreleased\][^\n]*\n")
NEXT_SECTION = re.compile(r"(?m)^## \[")


class ReleaseError(Exception):
    """Релиз невозможен: расхождение версий, неверный тег или формат."""


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _root(value: str | None) -> Path:
    return Path(value).resolve() if value else Path(__file__).resolve().parent.parent


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                          check=False)


def _default_main_ref(root: Path) -> str | None:
    for ref in ("origin/main", "main"):
        if _git(root, "rev-parse", "--verify", "-q", ref).returncode == 0:
            return ref
    return None


def read_tag_version(root: Path) -> str | None:
    """Версия из первого раздела CHANGELOG (не считая [Unreleased])."""
    match = CHANGELOG_VERSION.search((root / CHANGELOG).read_text("utf-8"))
    return match.group("version") if match else None


def read_versions(root: Path) -> dict[str, str]:
    """label -> версия. Отсутствующая строка версии — ошибка с именем файла."""
    versions: dict[str, str] = {}
    for target in TARGETS:
        version = target.read(root)
        if version is None:
            raise ReleaseError(
                f"{target.label}: не найдена строка с версией (шаблон {target.pattern.pattern!r})")
        versions[target.label] = version
    changelog = read_tag_version(root)
    if changelog is None:
        raise ReleaseError(f"{CHANGELOG}: не найден раздел вида '## [X.Y.Z] - YYYY-MM-DD'")
    versions[CHANGELOG] = changelog
    return versions


def check(root: Path) -> list[str]:
    """Расхождения версий; пустой список — всё сходится."""
    try:
        versions = read_versions(root)
    except ReleaseError as exc:
        return [str(exc)]
    expected = versions["pyproject.toml"]
    problems = []
    for label, version in versions.items():
        if label == "pyproject.toml":
            continue
        if version != expected:
            problems.append(f"{label}: {version} — ожидается {expected} (как в pyproject.toml)")
    return problems


def move_unreleased(text: str, version: str, date: str) -> str:
    """Перенести тело [Unreleased] в новый раздел, оставив [Unreleased] пустым."""
    marker = UNRELEASED.search(text)
    section = f"## [{version}] - {date}\n\n"
    if marker is None:
        first = NEXT_SECTION.search(text)
        if first is None:
            raise ReleaseError(f"{CHANGELOG}: нет ни [Unreleased], ни разделов версий")
        return text[: first.start()] + "## [Unreleased]\n\n" + section + text[first.start():]
    body_start = marker.end()
    following = NEXT_SECTION.search(text, body_start)
    body_end = following.start() if following else len(text)
    body = text[body_start:body_end].strip("\n")
    rest = text[body_end:]
    moved = f"{section}{body}\n\n" if body else section
    return text[: marker.start()] + "## [Unreleased]\n\n" + moved + rest


def _bump_text(root: Path, version: str, date: str) -> dict[str, str]:
    changes: dict[str, str] = {}
    for target in TARGETS:
        text = (root / target.path).read_text("utf-8")
        updated = target.replace(text, version)
        if updated != text:
            changes[target.path] = updated
    changelog = (root / CHANGELOG).read_text("utf-8")
    moved = move_unreleased(changelog, version, date)
    if moved != changelog:
        changes[CHANGELOG] = moved
    return changes


def verify_tag(root: Path, version: str, main_ref: str | None = None) -> list[str]:
    """Проблемы с тегом: его нет или он не на коммите основной ветки."""
    tag = f"v{version}"
    if _git(root, "rev-parse", "--verify", "-q", f"refs/tags/{tag}").returncode != 0:
        return [f"тег {tag} не найден: создайте его на коммите, влитом в основную ветку"]
    ref = main_ref or _default_main_ref(root)
    if ref is None:
        return ["не найдена основная ветка (origin/main или main), проверить тег нечем"]
    result = _git(root, "merge-base", "--is-ancestor", f"refs/tags/{tag}", ref)
    if result.returncode == 1:
        return [f"тег {tag} указывает на коммит вне {ref}: релиз должен быть влит в основную ветку"]
    if result.returncode != 0:
        return [f"git merge-base не смог проверить {tag} в {ref}: {result.stderr.strip()}"]
    return []


def bump(root: Path, version: str, *, date: str | None = None, dry_run: bool = False) -> dict[str, str]:
    """Поднять версию и перенести [Unreleased]. Возвращает изменения path -> новое содержимое."""
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ReleaseError(f"версия {version!r} не похожа на X.Y.Z")
    current = TARGETS[0].read(root)
    if current is None:
        raise ReleaseError("pyproject.toml: не найдена строка version = \"X.Y.Z\"")
    if _version_key(version) <= _version_key(current):
        raise ReleaseError(f"новая версия {version} должна быть больше текущей {current}")

    # Уже существующий тег обязан быть на основной ветке; отсутствие тега допустимо:
    # его ставят после коммита с новой версией (проверка — `--verify-tag`).
    if _git(root, "rev-parse", "--verify", "-q", f"refs/tags/v{version}").returncode == 0:
        problems = verify_tag(root, version)
        if problems:
            raise ReleaseError("; ".join(problems))

    date = date or dt.datetime.now(dt.UTC).date().isoformat()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise ReleaseError(f"дата {date!r} должна быть в формате YYYY-MM-DD")
    changes = _bump_text(root, version, date)
    if dry_run:
        for path, updated in changes.items():
            before = (root / path).read_text("utf-8").splitlines(keepends=True)
            after = updated.splitlines(keepends=True)
            sys.stdout.writelines(difflib.unified_diff(
                before, after, fromfile=f"{path} (сейчас)", tofile=f"{path} ({version})"))
        return changes
    for path, updated in changes.items():
        (root / path).write_text(updated, "utf-8")
    return changes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Подготовка релиза gatekeeper/blindkey")
    parser.add_argument("version", nargs="?", help="новая версия, например 0.5.2")
    parser.add_argument("--check", action="store_true",
                        help="только сверить версии во всех файлах (режим CI)")
    parser.add_argument("--verify-tag", action="store_true",
                        help="проверить, что тег vX.Y.Z есть и влит в основную ветку")
    parser.add_argument("--dry-run", action="store_true", help="показать diff, ничего не записывая")
    parser.add_argument("--date", help="дата раздела CHANGELOG (по умолчанию сегодня, UTC)")
    parser.add_argument("--main-ref", help="ветка для проверки тега (по умолчанию origin/main)")
    parser.add_argument("--root", help="корень репозитория (по умолчанию родитель scripts/)")
    args = parser.parse_args(argv)
    root = _root(args.root)

    try:
        if args.check:
            if args.version or args.verify_tag:
                parser.error("--check не сочетается с версией и --verify-tag")
            problems = check(root)
            if problems:
                print("error: версии не совпадают:", file=sys.stderr)
                for problem in problems:
                    print(f"  {problem}", file=sys.stderr)
                return 1
            print(f"версии совпадают: {read_versions(root)['pyproject.toml']}")
            return 0

        if args.verify_tag:
            if not args.version:
                parser.error("--verify-tag требует версию: release.py 0.5.2 --verify-tag")
            problems = verify_tag(root, args.version, args.main_ref)
            if problems:
                for problem in problems:
                    print(f"error: {problem}", file=sys.stderr)
                return 1
            print(f"тег v{args.version} указывает на коммит основной ветки")
            return 0

        if not args.version:
            parser.error("укажите новую версию или один из режимов --check/--verify-tag")
        changes = bump(root, args.version, date=args.date, dry_run=args.dry_run)
        if args.dry_run:
            print(f"dry-run: изменений в файлах: {len(changes)}; ничего не записано")
            return 0
        if not changes:
            raise ReleaseError("нечего менять: проверьте шаблоны версий")
        print(f"версия {args.version} записана; изменено файлов: {len(changes)}")
        if _git(root, "rev-parse", "--verify", "-q", f"refs/tags/v{args.version}").returncode != 0:
            print(f"тег v{args.version} ещё не создан: после коммита создайте его и запустите "
                  f"`scripts/release.py {args.version} --verify-tag`")
        return 0
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
