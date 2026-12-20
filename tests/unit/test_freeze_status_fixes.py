"""Регрессии по находкам отчёта: freeze отозванного/замороженного и код 2 у status."""
from __future__ import annotations

import json

from gatekeeper.cli.main import main
from gatekeeper.server.audit.anchor import Anchor, append_anchor
from gatekeeper.server.audit.chain import AuditChain
from gatekeeper.server.audit.sink import FileSink


def _init_gateway(tmp_path):
    cfg, data, cakey = tmp_path / "cfg", tmp_path / "data", tmp_path / "off" / "ca.key"
    cakey.parent.mkdir()
    base = ["--config-dir", str(cfg), "--data-dir", str(data)]
    assert main([*base, "init", "--host", "127.0.0.1", "--ca-key-out", str(cakey)]) == 0
    return base, cfg, data, cakey


def _setup_client(tmp_path):
    base, cfg, data, cakey = _init_gateway(tmp_path)
    assert main([*base, "add-client", "--id", "b1", "--ca-key", str(cakey),
                 "--out", str(tmp_path / "b1")]) == 0
    return base, cfg, data


def _client_status(cfg, cid="b1"):
    return json.loads((cfg / "clients.json").read_text())["clients"][cid]["status"]


def _configure_anchors(cfg, anchors_file):
    with (cfg / "config.toml").open("a", encoding="utf-8") as fh:
        fh.write(f"\n[audit]\nanchor_file = {str(anchors_file)!r}\n")


def test_freeze_revoked_client_refuses_before_the_journal(tmp_path, capsys):
    base, cfg, data = _setup_client(tmp_path)
    log = data / "audit" / "audit.log"
    assert main([*base, "revoke", "--id", "b1"]) == 0
    before = log.read_text(encoding="utf-8")
    capsys.readouterr()
    assert main([*base, "freeze", "--id", "b1"]) == 1
    err = capsys.readouterr().err
    assert "freeze: client is revoked" in err
    assert _client_status(cfg) == "revoked"
    after = log.read_text(encoding="utf-8")
    assert after == before
    assert "client_frozen" not in after and "request_aborted" not in after


def test_freeze_already_frozen_client_is_idempotent(tmp_path, capsys):
    base, cfg, data = _setup_client(tmp_path)
    log = data / "audit" / "audit.log"
    assert main([*base, "freeze", "--id", "b1"]) == 0
    before = log.read_text(encoding="utf-8")
    capsys.readouterr()
    assert main([*base, "freeze", "--id", "b1"]) == 0
    out = capsys.readouterr()
    assert "already frozen" in (out.out + out.err)
    assert _client_status(cfg) == "frozen"
    after = log.read_text(encoding="utf-8")
    assert after == before
    assert "request_aborted" not in after


def test_status_hash_mismatch_of_anchor_exits_2(tmp_path, capsys):
    base, cfg, data, _cakey = _init_gateway(tmp_path)
    anchors_file = tmp_path / "anchors.jsonl"
    chain = AuditChain(FileSink(data / "audit" / "audit.log"))
    seq, _digest = chain.head
    append_anchor(anchors_file, Anchor(seq, "a" * 64, 1, chain.segment_id))
    _configure_anchors(cfg, anchors_file)
    capsys.readouterr()
    assert main([*base, "status"]) == 2
    out = capsys.readouterr()
    assert "hash mismatch" in (out.out + out.err)


def test_status_missing_segment_anchor_exits_2(tmp_path, capsys):
    base, cfg, data, _cakey = _init_gateway(tmp_path)
    anchors_file = tmp_path / "anchors.jsonl"
    chain = AuditChain(FileSink(data / "audit" / "audit.log"))
    seq, digest = chain.head
    append_anchor(anchors_file, Anchor(500, "ab" * 32, 1, "cd" * 32))
    append_anchor(anchors_file, Anchor(seq, digest, 2, chain.segment_id))
    _configure_anchors(cfg, anchors_file)
    capsys.readouterr()
    assert main([*base, "status"]) == 2
    out = capsys.readouterr()
    assert "neither in the log nor among its archives" in (out.out + out.err)


def test_status_json_reports_anchor_failure(tmp_path, capsys):
    base, cfg, _data, _cakey = _init_gateway(tmp_path)
    anchors_file = tmp_path / "anchors.jsonl"
    append_anchor(anchors_file, Anchor(50, "a" * 64, 1, "a" * 64))
    _configure_anchors(cfg, anchors_file)
    capsys.readouterr()
    assert main([*base, "status", "--json"]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is False and doc["exit_code"] == 2
    assert doc["audit_anchors"]["ok"] is False
    assert any("ahead of the log" in line["message"] for line in doc["lines"])
