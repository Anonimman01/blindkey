"""`gatekeeper doctor`: диагностика не падает и честно возвращает код 1 при проблемах."""
import pytest

from gatekeeper import __version__
from gatekeeper.cli.main import main


def run_doctor(tmp_path, *extra):
    return main(["--config-dir", str(tmp_path / "etc"),
                 "--data-dir", str(tmp_path / "var"), "doctor", *extra])


def write_config(tmp_path, body="[server]\nlisten_port = 8443\n"):
    etc = tmp_path / "etc"
    etc.mkdir(parents=True, exist_ok=True)
    (etc / "config.toml").write_text(body, "utf-8")
    return etc


def test_doctor_reports_missing_config(tmp_path, capsys):
    assert run_doctor(tmp_path) == 1
    out = capsys.readouterr()
    assert "config:" in out.out + out.err


def test_doctor_fails_on_missing_pki(tmp_path, capsys):
    write_config(tmp_path)
    assert run_doctor(tmp_path) == 1
    out = capsys.readouterr()
    assert "CA certificate" in out.out + out.err
    assert "server certificate" in out.out + out.err


def test_doctor_fails_on_corrupt_approvals(tmp_path, capsys):
    write_config(tmp_path)
    data = tmp_path / "var"
    data.mkdir(parents=True)
    (data / "approvals.json").write_text("{not json", "utf-8")
    assert run_doctor(tmp_path) == 1
    out = capsys.readouterr()
    assert "approvals.json" in out.out + out.err


def test_doctor_warns_on_unreadable_secret_but_reports_it(tmp_path, capsys):
    write_config(tmp_path)
    run_doctor(tmp_path)
    out = capsys.readouterr()
    assert "provider telegram:" in out.out + out.err


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out
