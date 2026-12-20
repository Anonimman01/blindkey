"""Регрессии по находкам из docs/runbook.md (разморозка, replay, права, status, ключ реестра)."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from gatekeeper.cli.main import main
from gatekeeper.core.events import Severity
from gatekeeper.server.audit.chain import AuditChain
from gatekeeper.server.audit.sink import FileSink
from gatekeeper.store.registry_key import ENV_KEY_FILE

ROOT = Path(__file__).resolve().parents[2]
UNIT = ROOT / "deploy" / "gatekeeper.service"


def _setup(tmp_path: Path):
    cfg, data, cakey = tmp_path / "cfg", tmp_path / "data", tmp_path / "off" / "ca.key"
    cakey.parent.mkdir()
    base = ["--config-dir", str(cfg), "--data-dir", str(data)]
    assert main([*base, "init", "--host", "127.0.0.1", "--ca-key-out", str(cakey)]) == 0
    return base, cfg, data, cakey


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


# ---------- (a) unfreeze отозванного клиента ----------


def test_unfreeze_revoked_client_writes_no_journal_entries(tmp_path, capsys):
    base, cfg, data, cakey = _setup(tmp_path)
    assert main([*base, "add-client", "--id", "b1", "--ca-key", str(cakey),
                 "--out", str(tmp_path / "b1")]) == 0
    assert main([*base, "revoke", "--id", "b1"]) == 0
    log = data / "audit" / "audit.log"
    before = log.read_text(encoding="utf-8")
    capsys.readouterr()

    assert main([*base, "unfreeze", "--id", "b1"]) == 1
    out = capsys.readouterr()
    assert "client is revoked" in out.err
    assert log.read_text(encoding="utf-8") == before
    assert "client_unfrozen" not in before
    assert "request_aborted" not in before
    status = json.loads((cfg / "clients.json").read_text(encoding="utf-8"))
    assert status["clients"]["b1"]["status"] == "revoked"


# ---------- (b) replay: upstream_error — отдельное состояние ----------


def test_replay_keeps_upstream_error_separate_from_intent_only(tmp_path, capsys):
    base, _cfg, data, _cakey = _setup(tmp_path)
    chain = AuditChain(FileSink(data / "audit" / "audit.log"))
    chain.append("request_intent", {"client": "a", "api": "sendMessage", "provider": "t",
                                    "ip": "1.1.1.1", "rid": "r-up", "seal": "ab" * 8})
    chain.append("upstream_error", {"client": "a", "api": "sendMessage", "provider": "t",
                                    "ip": "1.1.1.1", "rid": "r-up", "reason": "timeout"},
                 Severity.WARNING)
    capsys.readouterr()

    assert main([*base, "replay", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    item = next(r for r in doc["requests"] if r["rid"] == "r-up")
    assert item["outcome"] == "upstream-error"
    assert item["detail"] == "timeout"

    assert main([*base, "replay"]) == 0
    out = capsys.readouterr()
    text = out.out + out.err
    assert "upstream-error" in text and "timeout" in text
    assert "intent-only" not in text
    assert "executed state unknown" not in text


# ---------- (c) права каталога конфигурации ----------


def test_init_config_dir_is_0700_like_doctor_requires(tmp_path):
    _base, cfg, data, _cakey = _setup(tmp_path)
    if os.name != "nt":
        assert _mode(cfg) == 0o700
        assert _mode(data) == 0o700
    unit = UNIT.read_text(encoding="utf-8")
    assert "0750" not in unit
    assert "0700 /etc/gatekeeper" in unit


# ---------- (d) status: отсутствующий файл якорей — предупреждение ----------


def test_status_missing_anchor_file_is_a_warning(tmp_path, capsys):
    base, cfg, _data, _cakey = _setup(tmp_path)
    missing = tmp_path / "no-anchors-yet.log"
    with (cfg / "config.toml").open("a", encoding="utf-8") as fh:
        fh.write(f"\n[audit]\nanchor_file = {json.dumps(str(missing))}\n")
    capsys.readouterr()

    assert main([*base, "status"]) == 0
    out = capsys.readouterr()
    assert "warning: audit anchors:" in out.out and "does not exist yet" in out.out
    assert "cannot read anchor file" not in out.out + out.err
    assert "error: anchors:" not in out.err

    assert main([*base, "status", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True and doc["exit_code"] == 0
    anchor_lines = [ln for ln in doc["lines"] if "audit anchors:" in ln["message"]]
    assert anchor_lines and anchor_lines[0]["level"] == "warning"
    assert any(ln["level"] == "error" for ln in doc["lines"]) is False
    assert doc["audit_anchors"]["ok"] is True


# ---------- (e) шифрованный реестр без ключа ----------


def test_encrypted_registry_without_key_fails_cleanly_for_all_commands(
        tmp_path, monkeypatch, capsys):
    base, cfg, _data, cakey = _setup(tmp_path)
    assert main([*base, "add-client", "--id", "b1", "--ca-key", str(cakey),
                 "--out", str(tmp_path / "b1")]) == 0
    key_file = tmp_path / "registry.key"
    key_file.write_bytes(bytes(range(32)))
    os.chmod(key_file, 0o600)
    monkeypatch.setenv(ENV_KEY_FILE, str(key_file))
    assert main([*base, "encrypt-registry"]) == 0
    clients = cfg / "clients.json"
    before = clients.read_bytes()
    assert "master_secret_enc" in before.decode("utf-8")
    monkeypatch.delenv(ENV_KEY_FILE)
    capsys.readouterr()

    cases = [
        ([*base, "list-clients"], tmp_path / "b2"),
        ([*base, "add-client", "--id", "b2", "--ca-key", str(cakey),
          "--out", str(tmp_path / "b2")], tmp_path / "b2"),
        ([*base, "renew", "--id", "b1", "--ca-key", str(cakey),
          "--out", str(tmp_path / "new-b1")], tmp_path / "new-b1"),
        ([*base, "decoy-create", "--name", "d1", "--ca-key", str(cakey),
          "--out", str(tmp_path / "d1")], tmp_path / "d1"),
    ]
    for argv, out_dir in cases:
        capsys.readouterr()
        assert main(argv) == 1
        out = capsys.readouterr()
        err = out.err
        assert "clients.json is encrypted" in err
        assert ENV_KEY_FILE in err
        assert "for example" in err and f"{ENV_KEY_FILE}=" in err
        assert "gatekeeper list-clients" in err
        assert "Traceback" not in out.out + out.err
        assert clients.read_bytes() == before
        assert not out_dir.exists()
