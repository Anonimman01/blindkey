"""Пломба ответа, DLP журнала, уведомления ALERT, loopback /metrics, replay и --json."""
import asyncio
import hashlib
import hmac
import json
import socket
import sys
import time

import pytest
from test_pipeline import audit_text, call, make_env, make_req

from gatekeeper.cli.main import main
from gatekeeper.core.dlp import apply_dlp, dlp_text
from gatekeeper.core.events import Severity
from gatekeeper.server import pipeline as pipeline_mod
from gatekeeper.server.audit.chain import AuditChain
from gatekeeper.server.audit.sink import FileSink
from gatekeeper.server.audit.verify import verify_file
from gatekeeper.server.config import (
    ConfigError,
    load_config,
    parse_metrics_listen,
    validate_webhook_url,
)
from gatekeeper.server.egress import ResponseSealer
from gatekeeper.server.notify import AlertNotifier, render_slack, safe_fields
from gatekeeper.server.observe import Metrics

# ---------- пломба ответа ----------


def _wire(status=200, ctype="application/json", body=b'{"ok":true}'):
    head = f"HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n"
    return head.encode() + body


def test_response_seal_roundtrip_and_tamper():
    s = ResponseSealer()
    seal = s.seal(200, "application/json", b'{"ok":true}')
    assert len(seal) == 64 and s.verify_wire(_wire(), seal)
    assert not s.verify_wire(_wire(body=b'{"ok":false}'), seal)      # тело
    assert not s.verify_wire(_wire(status=502), seal)                # статус
    assert not s.verify_wire(_wire(ctype="text/html"), seal)         # тип
    assert not s.verify_wire(_wire() + b"x", seal)                   # лишние байты
    assert not s.verify_wire(_wire(), "0" * 64)
    assert not ResponseSealer().verify_wire(_wire(), seal)           # чужой ключ
    assert not s.verify_wire(b"garbage", seal)


def test_response_seal_recorded_in_request_ok(tmp_path):
    env = make_env(tmp_path)
    env.p.response_sealer = ResponseSealer()
    assert call(env, make_req(env.fp))[0] == 200
    log = audit_text(env)
    assert '"resp_seal":"' in log.replace(", ", ",") and "response_seal_violation" not in log


def test_response_seal_violation_withholds_response(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    env.p.response_sealer = ResponseSealer()
    real = pipeline_mod.build_response

    def evil(status, body=b"", content_type=None, extra=None):
        return real(status, body + b" ", content_type, extra)  # тело изменено после фильтра
    monkeypatch.setattr(pipeline_mod, "build_response", evil)
    status, resp = call(env, make_req(env.fp))
    assert status == 502 and b" " not in resp.split(b"\r\n\r\n", 1)[1]
    assert b'{"ok":false}' in resp
    log = audit_text(env)
    assert "response_seal_violation" in log and '"sev":"alert"' in log
    assert '"executed":true' in log.replace(" ", "")


# ---------- DLP ----------


def test_dlp_masks_pii_but_not_valid_text():
    text, hits = dlp_text("a@b.com +7 916 123-45-67 4111 1111 1111 1111 "
                          "GB82 WEST 1234 5698 7654 32 eyJhbGciOiJI.eyJzdWIiOiIx.abcdefghijkl "
                          "AKIAABCDEFGHIJKLMNOP", "mask")
    assert hits == 6 and "@" not in text and "4111" not in text and "AKIA" not in text
    plain = "order 1234 5678 9012 3456 shipped"  # не проходит Luhn
    assert dlp_text(plain, "mask") == (plain, 0)
    assert dlp_text("a@b.com", "off") == ("a@b.com", 0)


def test_dlp_protects_identifiers_and_strict_truncates_ip():
    data = {"rid": "4111111111111111", "ip": "203.0.113.77", "reason": "mail a@b.com"}
    masked, _ = apply_dlp(data, "mask")
    assert masked["rid"] == data["rid"] and masked["ip"] == "203.0.113.77"
    assert masked["reason"] == "mail [DLP]"
    strict, _ = apply_dlp(data, "strict")
    assert strict["ip"] == "203.0.113.0/24" and strict["rid"] == data["rid"]
    assert apply_dlp({"ip": "2001:db8:abcd:12::5"}, "strict")[0]["ip"] == "2001:db8:abcd::/48"


def test_dlp_in_journal_keeps_chain_valid(tmp_path):
    path = tmp_path / "audit.log"
    chain = AuditChain(FileSink(path), dlp="mask")
    chain.append("deny_policy", {"reason": "user bob@example.org sent card 4111111111111111",
                                 "rid": "ab12"}, Severity.WARNING)
    text = path.read_text()
    assert "bob@example.org" not in text and "4111111111111111" not in text
    assert '"dlp":2' in text and verify_file(path, tmp_path / "audit.log.head").ok
    with pytest.raises(ValueError):
        AuditChain(FileSink(tmp_path / "x.log"), dlp="paranoid")


# ---------- уведомления ----------


class Recorder:
    def __init__(self):
        self.sent = []

    def __call__(self, url, body, headers, timeout):
        self.sent.append((url, body, headers))


def test_notifier_sends_safe_fields_only_and_signs():
    rec, metrics = Recorder(), Metrics()
    n = AlertNotifier("https://hooks.example/x", secret="s3cret", sender=rec, metrics=metrics,
                      start=False)
    n.on_alert("decoy_triggered", {"ip": "1.2.3.4", "client": "bob", "reason": "r",
                                   "body": "SECRET-BODY", "fingerprint": "ff"},
               {"seq": 5, "hash": "ab" * 32})
    msg = n._queue.get_nowait()
    assert n.deliver(msg)
    _url, body, headers = rec.sent[0]
    doc = json.loads(body)
    assert doc["type"] == "decoy_triggered" and doc["seq"] == 5
    assert doc["data"] == {"client": "bob", "reason": "r", "ip": "1.2.3.4"}
    assert b"SECRET-BODY" not in body and b"fingerprint" not in body
    mac = hmac.new(b"s3cret", headers["X-Gatekeeper-Timestamp"].encode() + b"." + body,
                   hashlib.sha256).hexdigest()
    assert headers["X-Gatekeeper-Signature"] == f"sha256={mac}"
    assert 'gk_alert_notify_total{result="sent"} 1' in metrics.render()


def test_notifier_throttles_per_type_and_reports_suppressed():
    clock = [0.0]
    n = AlertNotifier("https://h.example/x", min_interval=30, sender=Recorder(),
                      clock=lambda: clock[0], start=False)
    for _ in range(4):
        n.on_alert("deny_x", {"client": "a"}, {"seq": 1, "hash": "0" * 64})
    assert n._queue.qsize() == 1                    # три подавлены
    clock[0] = 31
    n.on_alert("deny_x", {"client": "a"}, {"seq": 9, "hash": "0" * 64})
    n._queue.get_nowait()
    second = n._queue.get_nowait()
    assert second["data"]["suppressed"] == 3
    n.on_alert("other", {}, {"seq": 2, "hash": "0" * 64})   # другой тип не подавляется
    assert n._queue.qsize() == 1


def test_notifier_queue_full_drops_and_failure_is_counted():
    metrics = Metrics()

    def boom(*a):
        raise OSError("down")
    n = AlertNotifier("https://h.example/x", sender=boom, metrics=metrics, min_interval=0,
                      start=False)
    for i in range(150):
        n.on_alert(f"t{i}", {}, {"seq": i, "hash": "0" * 64})
    assert n._queue.qsize() == 100 and 'result="dropped"} 50' in metrics.render()
    assert n.deliver({"type": "t", "severity": "alert", "seq": 1, "hash": "0", "data": {}}) is False
    assert 'result="failed"} 1' in metrics.render()


def test_slack_rendering_escapes_markup():
    body = render_slack({"type": "x<y>", "severity": "alert", "seq": 3,
                         "data": safe_fields({"reason": "<!channel> & co"})})
    text = json.loads(body)["text"]
    assert "<!channel>" not in text and "&lt;!channel&gt;" in text and "&amp;" in text


def test_notifier_thread_end_to_end():
    rec = Recorder()
    n = AlertNotifier("https://h.example/x", sender=rec, min_interval=0)
    n.on_alert("a", {"client": "c"}, {"seq": 1, "hash": "0" * 64})
    n.send_anchor(4, "ab" * 32, "cd" * 32, 1700000000)
    deadline = time.time() + 3
    while len(rec.sent) < 2 and time.time() < deadline:
        time.sleep(0.01)
    n.close()
    docs = [json.loads(b) for _, b, _ in rec.sent]
    assert [d["type"] for d in docs] == ["a", "audit_anchor"]
    assert docs[1]["hash"] == "ab" * 32 and docs[1]["segment"] == "cd" * 32


def test_chain_calls_on_alert_only_for_alerts(tmp_path):
    seen = []
    chain = AuditChain(FileSink(tmp_path / "audit.log"),
                       on_alert=lambda t, d, r: seen.append((t, r["seq"])))
    chain.append("deny_policy", {}, Severity.WARNING)
    chain.append("decoy_triggered", {"ip": "1.1.1.1"}, Severity.ALERT)
    assert seen == [("decoy_triggered", 1)]

    def bad(*a):
        raise RuntimeError("receiver exploded")
    (tmp_path / "b").mkdir()
    chain2 = AuditChain(FileSink(tmp_path / "b" / "audit.log"), on_alert=bad)
    assert chain2.append("x", {}, Severity.ALERT)["seq"] == 0   # журнал не пострадал


@pytest.mark.parametrize("url", ["https://hooks.slack.com/services/T/B/x", "http://127.0.0.1:9/x"])
def test_webhook_url_accepted(url):
    validate_webhook_url(url)


@pytest.mark.parametrize("url", ["http://example.com/x", "ftp://example.com/x",
                                 "https://user:pw@example.com/x", "https://", "javascript:1"])
def test_webhook_url_rejected(url):
    with pytest.raises(ConfigError):
        validate_webhook_url(url)


# ---------- конфиг ----------


def _cfg(tmp_path, body):
    p = tmp_path / "config.toml"
    p.write_text(body, "utf-8")
    return load_config(p)


def test_config_alerts_dlp_and_metrics_listen(tmp_path):
    cfg = _cfg(tmp_path, '[server]\nmetrics_listen = "127.0.0.1:9464"\n'
               '[audit]\ndlp = "strict"\nanchor_file = "/mnt/a.log"\n'
               '[alerts]\nwebhook_url = "https://hooks.example/x"\nformat = "slack"\n'
               'min_interval = 10\npush_anchors = true\n')
    assert (cfg.metrics_listen, cfg.audit_dlp) == ("127.0.0.1:9464", "strict")
    assert cfg.alert_format == "slack" and cfg.alert_min_interval == 10.0
    assert cfg.alert_push_anchors


@pytest.mark.parametrize("body", [
    '[server]\nmetrics_listen = "0.0.0.0:9464"\n',
    '[server]\nmetrics_listen = "example.com:9464"\n',
    '[server]\nmetrics_listen = "127.0.0.1"\n',
    '[audit]\ndlp = "paranoid"\n',
    '[alerts]\nformat = "teams"\nwebhook_url = "https://h.example/x"\n',
    '[alerts]\nwebhook_url = "https://h.example/x"\nwebhook_url_env = "X"\n',
    '[alerts]\npush_anchors = true\n',
    '[alerts]\nwebhook_url = "https://h.example/x"\npush_anchors = true\n',  # нет anchor_file
    '[alerts]\nwebhook_url = "http://evil.example/x"\n',
    '[alerts]\nwebhook_url = "https://h.example/x"\ntimeout = 0\n',
])
def test_config_rejects_bad_new_options(tmp_path, body):
    with pytest.raises(ConfigError):
        _cfg(tmp_path, body)


def test_parse_metrics_listen_variants():
    assert parse_metrics_listen("localhost:1") == ("localhost", 1)
    with pytest.raises(ConfigError):
        parse_metrics_listen("127.0.0.1:70000")


# ---------- /metrics на loopback ----------


@pytest.mark.skipif(sys.platform == "win32", reason="сокеты")
def test_loopback_metrics_endpoint():
    from types import SimpleNamespace

    from gatekeeper.server.app import GatekeeperApp
    from gatekeeper.server.nonce_cache import NonceCache

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    app = GatekeeperApp.__new__(GatekeeperApp)
    app.metrics, app.metrics_socket, app.metrics_listen = Metrics(), None, f"127.0.0.1:{port}"
    app.limiter, app.audit = SimpleNamespace(total=1), SimpleNamespace(next_seq=3)
    app.pipeline = SimpleNamespace(nonces=NonceCache(max_entries=10))
    app.server_cert, app._cert_expiry = None, None
    app.metrics.inc("gk_requests_total", status=200)

    async def ask(line):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(line)
        await w.drain()
        data = await asyncio.wait_for(r.read(), 3)
        w.close()
        return data

    async def scenario():
        srv = await app._start_ops_tcp()
        try:
            return (await ask(b"GET /metrics HTTP/1.1\r\n\r\n"),
                    await ask(b"GET /healthz HTTP/1.1\r\n\r\n"),
                    await ask(b"GET /etc/passwd HTTP/1.1\r\n\r\n"))
        finally:
            srv.close()
    metrics, health, other = asyncio.run(scenario())
    assert b'gk_requests_total{status="200"} 1' in metrics and b"200 OK" in health
    assert other.startswith(b"HTTP/1.1 404")
    app.metrics_listen = None
    assert asyncio.run(app._start_ops_tcp()) is None


# ---------- --json и replay ----------


@pytest.fixture()
def gw(tmp_path):
    cfg, data, cakey = tmp_path / "cfg", tmp_path / "data", tmp_path / "off" / "ca.key"
    cakey.parent.mkdir()
    base = ["--config-dir", str(cfg), "--data-dir", str(data)]
    assert main([*base, "init", "--host", "127.0.0.1", "--ca-key-out", str(cakey)]) == 0
    return base, cfg, data


def test_status_json(gw, capsys):
    base, _cfg, _data = gw
    capsys.readouterr()
    assert main([*base, "status", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["command"] == "status" and doc["ok"] is True and doc["exit_code"] == 0
    assert doc["audit"]["ok"] is True and doc["clients"]["total"] == 0
    assert doc["server_certificate_days_left"] > 300 and doc["lines"]


def test_status_json_reports_broken_journal(gw, capsys):
    base, _cfg, data = gw
    log = data / "audit" / "audit.log"
    log.write_bytes(log.read_bytes().replace(b'"type":"', b'"type":"x', 1))
    capsys.readouterr()
    assert main([*base, "status", "--json"]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is False and doc["audit"]["ok"] is False and doc["exit_code"] == 2


def test_doctor_json(gw, capsys):
    base, _cfg, _data = gw
    capsys.readouterr()
    code = main([*base, "doctor", "--json"])
    out = capsys.readouterr().out
    doc = json.loads(out)                                   # весь stdout — один JSON
    assert doc["command"] == "doctor" and doc["exit_code"] == code
    assert {c["status"] for c in doc["checks"]} <= {"ok", "warn", "fail"}
    text = " ".join(c["message"] for c in doc["checks"])
    assert "response seal is on" in text and "audit DLP mode: off" in text
    assert "no webhook configured" in text


def test_doctor_json_missing_config(tmp_path, capsys):
    code = main(["--config-dir", str(tmp_path / "e"), "--data-dir", str(tmp_path / "d"),
                 "doctor", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert code == 1 and doc["ok"] is False and doc["failures"] >= 1


def _journal(data):
    chain = AuditChain(FileSink(data / "audit" / "audit.log"))
    chain.append("request_intent", {"client": "a", "api": "sendMessage", "provider": "t",
                                    "ip": "1.1.1.1", "rid": "r1", "seal": "ab" * 8})
    chain.append("request_ok", {"client": "a", "api": "sendMessage", "provider": "t",
                                "rid": "r1", "resp_seal": "cd" * 8})
    chain.append("request_intent", {"client": "b", "api": "sendMessage", "provider": "t",
                                    "ip": "2.2.2.2", "rid": "r2"})           # итога нет
    chain.append("request_intent", {"client": "a", "api": "x", "provider": "t", "rid": "r3"})
    chain.append("request_aborted", {"client": "a", "api": "x", "provider": "t", "rid": "r3",
                                     "reason": "confirm_consumed", "executed": False},
                 Severity.WARNING)
    chain.append("deny_policy", {"client": "b", "reason": "not_allowed", "rid": "r4"},
                 Severity.WARNING)
    chain.append("egress_seal_violation", {"client": "a", "rid": "r5", "executed": False},
                 Severity.ALERT)
    chain.append("server_started", {"action": "run"})


def test_replay_outcomes(gw, capsys):
    base, _cfg, data = gw
    _journal(data)
    capsys.readouterr()
    assert main([*base, "replay", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    got = {r["rid"]: r["outcome"] for r in doc["requests"]}
    assert got == {"r1": "executed", "r2": "intent-only", "r3": "aborted",
                   "r4": "denied", "r5": "not-sent"}
    assert doc["verified"] and any(e["type"] == "server_started" for e in doc["unattributed_events"])
    r1 = next(r for r in doc["requests"] if r["rid"] == "r1")
    assert r1["seal"] == "ab" * 8 and r1["resp_seal"] == "cd" * 8


def test_replay_filters_and_text(gw, capsys):
    base, _cfg, data = gw
    _journal(data)
    capsys.readouterr()
    assert main([*base, "replay", "--rid", "r1"]) == 0
    out = capsys.readouterr().out
    assert "r1" in out and "request_intent" in out and "r2" not in out
    assert main([*base, "replay", "--client", "b"]) == 0
    out = capsys.readouterr()
    assert "intent-only" in out.out and "r1" not in out.out
    assert "executed state unknown" in out.out + out.err
    assert main([*base, "replay", "--since", "2999-01-01T00:00:00"]) == 0
    assert "0 request(s)" in capsys.readouterr().out
    assert main([*base, "replay", "--since", "yesterday-ish"]) == 1


def test_replay_refuses_a_tampered_journal(gw, capsys):
    base, _cfg, data = gw
    _journal(data)
    log = data / "audit" / "audit.log"
    log.write_bytes(log.read_bytes().replace(b'"rid":"r1"', b'"rid":"rX"', 1))
    capsys.readouterr()
    assert main([*base, "replay"]) == 2
    assert "BROKEN" in capsys.readouterr().err
