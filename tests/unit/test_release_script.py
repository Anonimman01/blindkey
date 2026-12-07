"""Тесты `scripts/release.py` на временной копии файлов версий и временном git-репозитории."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_script", ROOT / "scripts" / "release.py")
assert SPEC and SPEC.loader
release = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = release
SPEC.loader.exec_module(release)


def _write(root: Path, path: str, text: str) -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, "utf-8")


def make_tree(tmp_path: Path, version: str = "0.5.1") -> Path:
    _write(tmp_path, "pyproject.toml",
           f'[project]\nname = "blindkey"\nversion = "{version}"\n')
    _write(tmp_path, "src/gatekeeper/__init__.py",
           f'"""gatekeeper."""\n\n__version__ = "{version}"\n')
    _write(tmp_path, "README.md", f"# BlindKey\n\nVersion {version}, Apache-2.0 license.\n")
    _write(tmp_path, "README.ru.md",
           f"# gatekeeper\n\nВерсия {version}, лицензия Apache-2.0.\n")
    _write(tmp_path, "docs/threat-model.md", f"# Модель угроз\n\nВерсия {version}.\n")
    _write(tmp_path, "docs/SECURITY-HISTORY.md",
           f"# История\n\nСостояние на **v{version}**; дальше — разделы.\n")
    _write(tmp_path, "CHANGELOG.md",
           "# Changelog\n\n## [Unreleased]\n\n- Новая проверка в CI.\n\n"
           f"## [{version}] - 2026-12-06\n\n- Прошлый релиз.\n")
    return tmp_path


def test_check_passes_on_consistent_tree(tmp_path):
    root = make_tree(tmp_path)
    assert release.check(root) == []


def test_check_names_the_file_and_both_versions(tmp_path):
    root = make_tree(tmp_path)
    _write(root, "README.ru.md", "# gatekeeper\n\nВерсия 0.5.0, лицензия Apache-2.0.\n")
    problems = release.check(root)
    assert len(problems) == 1
    assert "README.ru.md: 0.5.0" in problems[0] and "0.5.1" in problems[0]


def test_bump_updates_every_location_and_moves_unreleased(tmp_path):
    root = make_tree(tmp_path)
    changes = release.bump(root, "0.5.2", date="2026-12-07")
    assert set(changes) == {t.path for t in release.TARGETS} | {"CHANGELOG.md"}
    assert release.check(root) == []
    assert release.read_versions(root)["pyproject.toml"] == "0.5.2"

    changelog = (root / "CHANGELOG.md").read_text("utf-8")
    assert "## [Unreleased]\n\n## [0.5.2] - 2026-12-07" in changelog
    assert "- Новая проверка в CI." in changelog.split("## [0.5.2]")[1]
    assert changelog.index("## [0.5.2]") < changelog.index("## [0.5.1]")
    # [Unreleased] остался пустым: между ним и новым разделом нет текста.
    assert changelog.split("## [Unreleased]", 1)[1].split("## [0.5.2]")[0].strip() == ""


def test_dry_run_writes_nothing(tmp_path, capsys):
    root = make_tree(tmp_path)
    before = {p: (root / p).read_text("utf-8") for p in
              [t.path for t in release.TARGETS] + ["CHANGELOG.md"]}
    release.bump(root, "0.5.2", date="2026-12-07", dry_run=True)
    after = {p: (root / p).read_text("utf-8") for p in before}
    assert before == after
    assert "0.5.2" in capsys.readouterr().out


def test_bump_rejects_old_or_bad_version(tmp_path):
    root = make_tree(tmp_path)
    with pytest.raises(release.ReleaseError, match="больше текущей"):
        release.bump(root, "0.5.1")
    with pytest.raises(release.ReleaseError, match=r"X\.Y\.Z"):
        release.bump(root, "0.6")


def test_bump_creates_unreleased_when_missing(tmp_path):
    root = make_tree(tmp_path)
    _write(root, "CHANGELOG.md", "# Changelog\n\n## [0.5.1] - 2026-12-06\n\n- Было.\n")
    release.bump(root, "0.5.2", date="2026-12-07")
    changelog = (root / "CHANGELOG.md").read_text("utf-8")
    assert changelog.index("## [Unreleased]") < changelog.index("## [0.5.2]")
    assert release.check(root) == []


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=tester", "-c", "user.email=t@example.com",
         *args],
        capture_output=True, text=True, check=True)


def make_repo(tmp_path: Path, version: str = "0.5.2") -> Path:
    root = make_tree(tmp_path, version="0.5.1")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "initial")
    return root


def test_verify_tag_accepts_tag_on_main(tmp_path):
    root = make_repo(tmp_path)
    _git(root, "tag", "v0.5.2")
    assert release.verify_tag(root, "0.5.2") == []


def test_verify_tag_rejects_missing_tag(tmp_path):
    root = make_repo(tmp_path)
    problems = release.verify_tag(root, "0.5.2")
    assert len(problems) == 1 and "не найден" in problems[0]


def test_verify_tag_rejects_tag_outside_main(tmp_path):
    root = make_repo(tmp_path)
    _git(root, "checkout", "-qb", "side")
    _git(root, "commit", "--allow-empty", "-qm", "side commit")
    _git(root, "tag", "v0.5.2")
    _git(root, "checkout", "-q", "main")
    problems = release.verify_tag(root, "0.5.2")
    assert len(problems) == 1 and "вне main" in problems[0]


def test_bump_refuses_existing_misplaced_tag(tmp_path):
    root = make_repo(tmp_path)
    _git(root, "checkout", "-qb", "side")
    _git(root, "commit", "--allow-empty", "-qm", "side commit")
    _git(root, "tag", "v0.5.2")
    _git(root, "checkout", "-q", "main")
    with pytest.raises(release.ReleaseError, match="вне main"):
        release.bump(root, "0.5.2", date="2026-12-07")
