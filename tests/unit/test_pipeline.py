import asyncio
from types import SimpleNamespace

from cryptography.hazmat.primitives.serialization import Encoding

from gatekeeper.core.kdf import derive_signing_key
from gatekeeper.core.signing import build_headers, new_nonce
from gatekeeper.pki import ca
from gatekeeper.pki.fingerprint import cert_fingerprint
from gatekeeper.server.audit.chain import AuditChain
from gatekeeper.server.audit.sink import FileSink
from gatekeeper.server.egress import EgressSealer
from gatekeeper.server.http_io import ParsedRequest
from gatekeeper.server.identity import IdentityStore
from gatekeeper.server.limits import DailyBudget, IpBanList, RateLimiter
from gatekeeper.server.nonce_cache import NonceCache
from gatekeeper.server.pipeline import Pipeline
from gatekeeper.server.providers.base import UpstreamResponse
from gatekeeper.server.providers.telegram import TelegramProvider
from gatekeeper.server.upstream import UpstreamError
from gatekeeper.store.registry import Registry

TOKEN = "123456789:AAH-fakeFAKEfakeFAKEfakeFAKEfake12345"
MASTER = bytes.fromhex("22" * 32)
IP = "203.0.113.7"
# Фиксированное время: тесты не должны зависеть от даты запуска. Часы передаются
# в лимитеры, кэш nonce, реестр и Pipeline явно, а не берутся из системных.
NOW = 1_700_000_000


class FakeUpstream:
    def __init__(self):
        self.calls = []
        self.response = UpstreamResponse(200, "application/json", b'{"ok":true}')

    def begin_filter(self, resp):
        return True

    def release_response(self, resp):
        return None

    async def fetch(self, req, timeout=None, *, hold=False):
        self.calls.append(req)
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def make_env(tmp_path, burst=10, budget=100, decoy=False, now=NOW):
    ca_cert, ca_key = ca.create_ca()
    cert, _ = ca.issue_client_cert(ca_cert, ca_key, "alice")
    fp = cert_fingerprint(cert)
    reg = Registry(tmp_path / "clients.json")
    reg.init_empty()
    reg.add("alice", {"fingerprint": fp, "master_secret": MASTER.hex(), "status": "active",
                      "created": 0, "expires": now + 10_000,
                      "allow": ["POST:sendMessage", "GET:getMe"]})
    prov = TelegramProvider(TOKEN)
    up = FakeUpstream()
    audit_path = tmp_path / "audit.log"
    bans = IpBanList(clock=lambda: now)
    p = Pipeline(
        identity=IdentityStore(reg, ca_cert, clock=lambda: now), provider=prov, upstream=up,
        audit=AuditChain(FileSink(audit_path), secrets=prov.known_secrets()),
        nonces=NonceCache(clock=lambda: now),
        client_limiter=RateLimiter(0.001, burst, clock=lambda: 0.0),
        budget=DailyBudget(budget, clock=lambda: now),
        bans=bans, clock=lambda: now, decoy_check=(lambda f: f == fp) if decoy else None)
    return SimpleNamespace(p=p, up=up, fp=fp, der=cert.public_bytes(Encoding.DER),
                           bans=bans, audit_path=audit_path, ca=(ca_cert, ca_key))


def make_req(fp, method="POST", target="/sendMessage", body=b'{"chat_id":1,"text":"hi"}', *,
             ts=None, nonce=None, key=None, client="alice"):
    key = key or derive_signing_key(MASTER)
    hdr = build_headers(key=key, client_id="alice", cert_fingerprint=fp, epoch=0,
                        timestamp=NOW if ts is None else ts, nonce=nonce or new_nonce(),
                        method=method, path=target, body=body)
    headers = {k.lower(): v for k, v in hdr.items()}
    headers["x-gk-client"] = client
    headers.update({"content-type": "application/json", "host": "gw"})
    return ParsedRequest(method, target, headers, body)


def call(env, req, der=None):
    resp = asyncio.run(env.p.handle(req, IP, env.der if der is None else der))
    return int(resp.split(b" ", 2)[1]), resp


def audit_text(env):
    return env.audit_path.read_text()


def test_ok_request_reaches_upstream_with_token(tmp_path):
    env = make_env(tmp_path)
    status, _ = call(env, make_req(env.fp))
    assert status == 200
    assert env.up.calls[0].path == f"/bot{TOKEN}/sendMessage"
    assert "request_ok" in audit_text(env) and TOKEN not in audit_text(env)


def test_bad_signature(tmp_path):
    env = make_env(tmp_path)
    status, _ = call(env, make_req(env.fp, key=bytes(32)))
    assert status == 403 and not env.up.calls and "deny_bad_signature" in audit_text(env)


def test_tampered_body_rejected(tmp_path):
    env = make_env(tmp_path)
    req = make_req(env.fp)
    bad = ParsedRequest(req.method, req.target, req.headers, b'{"chat_id":2,"text":"evil"}')
    assert call(env, bad)[0] == 403 and not env.up.calls


def test_rejected_body_does_not_spend_daily_budget(tmp_path):
    """Тело отвергнуто до upstream: суточная квота не должна уменьшаться."""
    env = make_env(tmp_path)
    req = make_req(env.fp)
    bad = ParsedRequest(req.method, req.target,
                        {**req.headers, "content-type": "text/html"}, req.body)
    assert call(env, bad)[0] == 400 and not env.up.calls
    assert env.p.budget.used("alice") == 0


def test_replay(tmp_path):
    env = make_env(tmp_path)
    req = make_req(env.fp)
    assert call(env, req)[0] == 200
    assert call(env, req)[0] == 403 and len(env.up.calls) == 1
    assert "deny_replay" in audit_text(env)


def test_stale_time(tmp_path):
    env = make_env(tmp_path)
    assert call(env, make_req(env.fp, ts=NOW - 600))[0] == 403
    assert "deny_stale_time" in audit_text(env)


def test_client_header_mismatch(tmp_path):
    env = make_env(tmp_path)
    assert call(env, make_req(env.fp, client="bob"))[0] == 403 and not env.up.calls


def test_policy_denies_unlisted_method(tmp_path):
    env = make_env(tmp_path)
    assert call(env, make_req(env.fp, target="/deleteWebhook"))[0] == 403
    assert call(env, make_req(env.fp, method="GET", target="/sendMessage", body=b""))[0] == 403
    assert not env.up.calls and "deny_policy" in audit_text(env)


def test_unknown_and_missing_cert(tmp_path):
    env = make_env(tmp_path)
    other_ca, other_key = ca.create_ca()
    foreign, _ = ca.issue_client_cert(other_ca, other_key, "alice")
    assert call(env, make_req(env.fp), der=foreign.public_bytes(Encoding.DER))[0] == 403
    assert call(env, make_req(env.fp), der=b"")[0] == 403
    assert not env.up.calls and "deny_unknown_client" in audit_text(env)


def test_decoy_bans_ip(tmp_path):
    env = make_env(tmp_path, decoy=True)
    assert call(env, make_req(env.fp))[0] == 403
    assert env.bans.is_banned(IP) and not env.up.calls
    assert "decoy_triggered" in audit_text(env)


def test_rate_limit(tmp_path):
    env = make_env(tmp_path, burst=1)
    assert call(env, make_req(env.fp))[0] == 200
    assert call(env, make_req(env.fp))[0] == 429


def test_daily_budget(tmp_path):
    env = make_env(tmp_path, budget=1)
    assert call(env, make_req(env.fp))[0] == 200
    assert call(env, make_req(env.fp))[0] == 429 and "deny_budget" in audit_text(env)


def test_upstream_secret_leak_blocked(tmp_path):
    env = make_env(tmp_path)
    env.up.response = UpstreamResponse(200, "application/json", b'{"x":"' + TOKEN.encode() + b'"}')
    status, resp = call(env, make_req(env.fp))
    assert status == 502 and TOKEN.encode() not in resp
    assert "response_secret_blocked" in audit_text(env) and TOKEN not in audit_text(env)


def test_upstream_failure_is_neutral_502(tmp_path):
    env = make_env(tmp_path)
    env.up.response = UpstreamError("timeout")
    status, resp = call(env, make_req(env.fp))
    assert status == 502 and resp.endswith(b'{"ok":false}')


def test_bad_content_type_is_400(tmp_path):
    env = make_env(tmp_path)
    req = make_req(env.fp)
    req.headers["content-type"] = "text/html"
    assert call(env, req)[0] == 400 and not env.up.calls


def test_intent_is_written_before_the_upstream_call(tmp_path):
    """C-07: запись намерения идёт раньше действия."""
    env = make_env(tmp_path)
    assert call(env, make_req(env.fp))[0] == 200
    text = audit_text(env)
    assert text.index("request_intent") < text.index("request_ok")


def test_audit_failure_prevents_the_upstream_call(tmp_path, monkeypatch):
    """C-07: если намерение не записалось, провайдер не вызывается."""
    from gatekeeper.core.errors import AuditError

    env = make_env(tmp_path)

    def boom(*_args, **_kwargs):
        raise AuditError("disk full")

    monkeypatch.setattr(env.p.audit, "_flush", boom)
    status, _ = call(env, make_req(env.fp))
    assert status == 500 and not env.up.calls


def _fail_requests(env, monkeypatch, failures: int | None, counter: list[int]):
    """Проваливать запись `request_ok`: failures=None — всегда, иначе только N раз."""
    from gatekeeper.core.errors import AuditError

    real = env.p.audit.append

    def append(etype, data=None, severity=None):
        if getattr(etype, "value", etype) == "request_ok":
            counter.append(1)
            if failures is None or len(counter) <= failures:
                raise AuditError("disk full")
        return real(etype, data, severity)

    monkeypatch.setattr(env.p.audit, "append", append)


def test_unlogged_result_returns_the_upstream_answer_not_500(tmp_path, monkeypatch):
    """A2: действие выполнено — клиент получает ответ upstream и метку, а не 500.

    500 подтолкнул бы к повтору неидемпотентного действия (sendMessage), поэтому статус
    и тело берутся у upstream, а заголовок X-Gatekeeper-Audit говорит «выполнено,
    журнал не обновлён».
    """
    env = make_env(tmp_path)
    tries: list[int] = []
    _fail_requests(env, monkeypatch, None, tries)
    status, resp = call(env, make_req(env.fp))
    assert status == 200 and resp.endswith(b'{"ok":true}')
    assert b"X-Gatekeeper-Audit: failed" in resp
    assert len(tries) == 3                  # ограниченный повтор, не бесконечный
    assert len(env.up.calls) == 1           # upstream повторно НЕ вызывался
    log = audit_text(env)
    assert "request_intent" in log and "request_unlogged" in log
    assert '"executed":true' in log.replace(" ", "")
    assert "request_ok" not in log


def test_transient_audit_failure_is_retried_and_leaves_no_header(tmp_path, monkeypatch):
    """A2: одна неудачная запись результата лечится повтором."""
    env = make_env(tmp_path)
    tries: list[int] = []
    _fail_requests(env, monkeypatch, 1, tries)
    status, resp = call(env, make_req(env.fp))
    assert status == 200 and b"X-Gatekeeper-Audit" not in resp
    assert len(tries) == 2 and "request_ok" in audit_text(env)
    assert "request_unlogged" not in audit_text(env)


def test_egress_seal_is_attached_and_recorded(tmp_path):
    """PK-08: пломба ставится на уходящий запрос, а её отпечаток попадает в намерение."""
    env = make_env(tmp_path)
    env.p.sealers = {"telegram": EgressSealer()}
    assert call(env, make_req(env.fp))[0] == 200
    sent = env.up.calls[0]
    assert len(sent.seal) == 64 and env.p.sealers["telegram"].verify(sent)
    log = audit_text(env)
    assert "request_intent" in log and '"seal":"' + sent.seal[:16] + '"' in log.replace(", ", ",")


def test_seal_violation_is_alert_and_never_reaches_upstream(tmp_path):
    """PK-08: несошедшаяся пломба — тревога, запрос не выполнен, отказ клиенту."""
    env = make_env(tmp_path)
    env.up.response = UpstreamError("seal_mismatch")
    status, _ = call(env, make_req(env.fp))
    assert status == 502
    log = audit_text(env)
    assert "egress_seal_violation" in log
    assert '"executed":false' in log.replace(", ", "").replace(" ", "")
    assert "request_ok" not in log
