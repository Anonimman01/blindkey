"""Регрессии по независимому аудиту 0.5.2 (BK-01..BK-04)."""
from __future__ import annotations

import asyncio
import gzip
import json
import socket
import threading

import pytest

from gatekeeper.server.limits import DailyBudget
from gatekeeper.server.nonce_cache import NonceCache, NonceResult
from gatekeeper.server.providers.base import UpstreamRequest, UpstreamResponse
from gatekeeper.server.providers.jsonscan import response_must_be_blocked
from gatekeeper.server.state import StateStore
from gatekeeper.server.upstream import Upstream, UpstreamError

SECRET = "sk-" + "A" * 30


def _leaks(text: str) -> bool:
    return SECRET in text


def _mixed_escaped(secret: str) -> str:
    """Первые символы буквально, остальные как \\uXXXX: сырой подстроки секрета нет."""
    return secret[:4] + "".join(f"\\u{ord(c):04x}" for c in secret[4:])


# --- BK-01: повторные Content-Encoding / Content-Type -----------------------------------

def _serve_once(raw: bytes) -> tuple[int, threading.Thread]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run() -> None:
        conn, _ = srv.accept()
        conn.settimeout(5)
        conn.recv(65536)
        conn.sendall(raw)
        conn.close()
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv.getsockname()[1], t


def _fetch(headers: list[bytes], body: bytes):
    head = b"HTTP/1.1 200 OK\r\n" + b"".join(h + b"\r\n" for h in headers)
    raw = head + b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
    port, t = _serve_once(raw)
    up = Upstream("127.0.0.1", port, use_tls=False)
    req = UpstreamRequest("GET", "/x", [(b"host", b"x")], b"")
    try:
        return asyncio.run(up.fetch(req))
    finally:
        t.join(timeout=5)


@pytest.mark.parametrize("order", [
    [b"Content-Encoding: gzip", b"Content-Encoding: identity"],
    [b"Content-Encoding: identity", b"Content-Encoding: gzip"],
    [b"Content-Encoding: identity", b"Content-Encoding: identity"],
])
def test_duplicate_content_encoding_is_rejected(order):
    body = gzip.compress(json.dumps({"t": SECRET}).encode())
    with pytest.raises(UpstreamError, match="duplicate_content_encoding"):
        _fetch([*order, b"Content-Type: application/octet-stream"], body)


def test_duplicate_content_type_is_rejected():
    with pytest.raises(UpstreamError, match="duplicate_content_type"):
        _fetch([b"Content-Type: application/json", b"Content-Type: application/octet-stream"], b"{}")


def test_single_identity_content_encoding_still_works():
    resp = _fetch([b"Content-Encoding: identity", b"Content-Type: application/json"], b'{"ok":1}')
    assert resp.status == 200 and resp.body == b'{"ok":1}'


def test_single_gzip_is_still_rejected():
    with pytest.raises(UpstreamError, match="unsupported_content_encoding"):
        _fetch([b"Content-Encoding: gzip"], gzip.compress(b"{}"))


# --- BK-02: JSON под бинарным Content-Type -----------------------------------------------

def _body(escaped: bool) -> bytes:
    value = _mixed_escaped(SECRET) if escaped else SECRET
    return ('{"token": "' + value + '"}').encode()


@pytest.mark.parametrize("ctype", ["application/octet-stream", "application/json",
                                    "application/pdf", "image/png"])
def test_mixed_escaped_secret_is_blocked_for_any_content_type(ctype):
    body = _body(escaped=True)
    assert SECRET.encode() not in body  # сырой подстроки нет: нужен именно разбор JSON
    resp = UpstreamResponse(200, ctype, body)
    assert response_must_be_blocked(resp, (SECRET,), _leaks) is True


def test_clean_json_under_octet_stream_is_allowed():
    resp = UpstreamResponse(200, "application/octet-stream", b'{"ok": true}')
    assert response_must_be_blocked(resp, (SECRET,), _leaks) is False


def test_real_binary_is_not_parsed_or_blocked():
    resp = UpstreamResponse(200, "application/octet-stream", b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    assert response_must_be_blocked(resp, (SECRET,), _leaks) is False


def test_binary_starting_with_brace_but_not_json_is_allowed():
    resp = UpstreamResponse(200, "application/octet-stream", b"{\x00\x01\x02 not json")
    assert response_must_be_blocked(resp, (SECRET,), _leaks) is False


# --- BK-04: общий state.db у двух экземпляров ---------------------------------------------

def test_two_nonce_caches_on_one_db_accept_a_nonce_only_once(tmp_path):
    db = tmp_path / "state.db"
    s1, s2 = StateStore(db), StateStore(db)
    try:
        now = lambda: 1_000  # noqa: E731
        c1 = NonceCache(60, 100, now, store=s1)
        c2 = NonceCache(60, 100, now, store=s2)
        results = [c1.add("alice", "n1"), c2.add("alice", "n1")]
        assert results.count(NonceResult.NEW) == 1
        assert results.count(NonceResult.REPLAY) == 1
    finally:
        s1.close()
        s2.close()


def test_expired_nonce_row_does_not_block_reuse(tmp_path):
    db = tmp_path / "state.db"
    s = StateStore(db)
    try:
        t = [1_000]
        c = NonceCache(10, 100, lambda: t[0], store=s)
        assert c.add("alice", "n1") is NonceResult.NEW
        t[0] = 2_000  # nonce просрочен, строка в базе ещё может лежать
        c2 = NonceCache(10, 100, lambda: t[0], store=s)
        assert c2.add("alice", "n1") is NonceResult.NEW
    finally:
        s.close()


def test_two_daily_budgets_on_one_db_never_exceed_the_limit(tmp_path):
    db = tmp_path / "state.db"
    s1, s2 = StateStore(db), StateStore(db)
    try:
        b1 = DailyBudget(2, lambda: 86_400 * 10, store=s1)
        b2 = DailyBudget(2, lambda: 86_400 * 10, store=s2)
        results = [b1.try_spend("alice"), b2.try_spend("alice"),
                   b1.try_spend("alice"), b2.try_spend("alice")]
        assert results.count(True) == 2
        assert s1.load_budget(10) == {"alice": 2}
    finally:
        s1.close()
        s2.close()


def test_daily_budget_new_day_resets_in_the_database(tmp_path):
    s = StateStore(tmp_path / "state.db")
    try:
        t = [86_400 * 10]
        b = DailyBudget(1, lambda: t[0], store=s)
        assert b.try_spend("alice") is True
        assert b.try_spend("alice") is False
        t[0] += 86_400
        assert b.try_spend("alice") is True
    finally:
        s.close()


# --- F1 (аудит 2): secret_part токена Telegram ----------------------------------------------

TG_TOKEN = "123456789:" + "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0Kk1Ll"
TG_PART = TG_TOKEN.split(":", 1)[1]


def _tg():
    from gatekeeper.server.providers.telegram import TelegramProvider
    return TelegramProvider(TG_TOKEN)


@pytest.mark.parametrize("make", [
    lambda: (('{"text":"leak: ' + TG_PART + '"}').encode(), "application/json"),
    lambda: (TG_PART.encode(), "text/plain"),
    lambda: (__import__("base64").b64encode(TG_PART.encode()), "text/plain"),
    lambda: (TG_PART.encode().hex().encode(), "text/plain"),
])
def test_telegram_filter_blocks_the_secret_part_alone(make):
    body, ct = make()
    assert _tg().filter_response(UpstreamResponse(200, ct, body)) is None


def test_telegram_filter_still_passes_the_public_bot_id_and_normal_text():
    p = _tg()
    ok = UpstreamResponse(200, "application/json", b'{"ok":true,"result":{"id":123456789}}')
    assert p.filter_response(ok) is ok


# --- F2 (аудит 2): UTF-16/32 ------------------------------------------------------------------

@pytest.mark.parametrize("codec", ["utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le"])
@pytest.mark.parametrize("ctype", ["text/plain", "application/octet-stream"])
def test_wide_encoded_secret_is_blocked(codec, ctype):
    body = ("file: " + TG_TOKEN).encode(codec)
    assert _tg().filter_response(UpstreamResponse(200, ctype, body)) is None


def test_wide_encoded_text_without_secret_is_allowed():
    body = "hello, world".encode("utf-16")
    resp = UpstreamResponse(200, "text/plain", body)
    assert _tg().filter_response(resp) is resp


# --- F2/F3 (аудит 3): глубина DLP и redact ---------------------------------------------------

def test_dlp_masks_instead_of_passing_through_beyond_the_depth_limit():
    from gatekeeper.core.dlp import _MAX_DEPTH, _walk
    data = {"m": "user@example.com"}
    for _ in range(_MAX_DEPTH + 5):
        data = {"k": data}
    out, _n = _walk(data, "mask", 0)
    assert "user@example.com" not in str(out)


def test_redact_obj_survives_extreme_nesting_and_hides_the_value():
    from gatekeeper.core.redact import redact_obj
    deep: object = "x"
    for _ in range(5000):
        deep = [deep]
    redact_obj(deep)  # не RecursionError
    shallow = {"a": {"b": ["tok-123"]}}
    assert redact_obj(shallow, ["tok-123"]) == {"a": {"b": ["[REDACTED]"]}}


# --- F5, F7 (аудит 3) -----------------------------------------------------------------------

def test_identify_returns_bad_cert_for_any_parse_failure(monkeypatch):
    from cryptography import x509

    from gatekeeper.server import identity

    def boom(_der):
        raise x509.InvalidVersion("bad version", 5)
    monkeypatch.setattr(identity.x509, "load_der_x509_certificate", boom)
    store = identity.IdentityStore.__new__(identity.IdentityStore)
    assert store.identify(b"\x30\x00").reason == "bad_cert"


def test_padding_leaves_non_json_bodies_untouched():
    from gatekeeper.server.egress import EgressSealer
    s = EgressSealer(pad_bucket=256)
    form = b"[x]=1&chat_id=42&text=hi"
    assert s.pad(form) == form
    js = b'{"a":1}'
    padded = s.pad(js)
    assert len(padded) % 256 == 0 and padded.rstrip() == js


# --- остаток: HTML-сущности, пробелы в base64, токен между JSON-строками ----------------------

def _blocked(body: bytes, ct: str) -> bool:
    return _tg().filter_response(UpstreamResponse(200, ct, body)) is None


@pytest.mark.parametrize("fmt", ["&#x{:x};", "&#{};", "&#X{:X};"])
def test_html_numeric_entities_are_blocked(fmt):
    body = "".join(fmt.format(ord(c)) for c in TG_TOKEN).encode()
    assert _blocked(body, "text/html")
    assert _blocked(b"<p>" + body + b"</p>", "text/plain")


def test_html_entities_without_secret_are_allowed():
    resp = UpstreamResponse(200, "text/html", b"<p>caf&#233; &amp; &#x41;</p>")
    assert _tg().filter_response(resp) is resp


def test_base64_split_by_spaces_is_blocked():
    import base64
    enc = base64.b64encode(TG_TOKEN.encode()).decode()
    spaced = " ".join(enc[i:i + 7] for i in range(0, len(enc), 7))
    assert _blocked(spaced.encode(), "text/plain")
    assert _blocked(("data: " + spaced + " end").encode(), "text/plain")


def test_raw_token_split_by_tabs_and_spaces_is_blocked():
    cut = TG_TOKEN[:14] + " \t " + TG_TOKEN[14:]
    assert _blocked(cut.encode(), "text/plain")


def test_token_split_between_two_json_strings_is_blocked():
    a, b = TG_TOKEN[:17], TG_TOKEN[17:]
    for doc in ({"a": a, "b": b}, [a, b], {"x": [a], "y": {"z": b}}, {a: b}):
        assert _blocked(json.dumps(doc).encode(), "application/json"), doc


def test_base64_token_split_between_two_json_strings_is_blocked():
    import base64
    enc = base64.b64encode(TG_TOKEN.encode()).decode()
    body = json.dumps({"p1": enc[:20], "p2": enc[20:]}).encode()
    assert _blocked(body, "application/json")


def test_ordinary_json_with_many_strings_is_allowed():
    doc = {"ok": True, "result": [{"id": 1, "text": "hello"}, {"id": 2, "text": "world"}]}
    resp = UpstreamResponse(200, "application/json", json.dumps(doc).encode())
    assert _tg().filter_response(resp) is resp


def test_audit_verify_warns_when_head_is_missing(tmp_path, capsys):
    from test_audit_anchor import make_chain
    log, head = tmp_path / "audit" / "audit.log", tmp_path / "audit" / "chain.head"
    make_chain((log, head), 3)
    head.unlink()
    from gatekeeper.cli.main import main
    rc = main(["--config-dir", str(tmp_path / "etc"), "--data-dir", str(tmp_path), "audit-verify"])
    cap = capsys.readouterr()
    assert rc == 0
    assert "head checked: False" in cap.out
    assert "chain.head is missing" in cap.out + cap.err


def test_wide_secret_inside_binary_noise_is_blocked_at_any_offset():
    import random
    rnd = random.Random(7)
    noise = bytes(rnd.getrandbits(8) | 1 for _ in range(500))  # без NUL: чужих нулей нет
    for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
        for pad in (0, 1, 2, 3):
            body = noise + b"\x07" * pad + TG_TOKEN.encode(codec) + noise
            assert _blocked(body, "application/octet-stream"), (codec, pad)


def test_random_binary_is_not_treated_as_wide_text():
    import random

    from gatekeeper.server.providers.jsonscan import _looks_wide
    rnd = random.Random(3)
    assert not _looks_wide(bytes(rnd.getrandbits(8) for _ in range(100_000)))
    assert _looks_wide("hello world, plain ascii".encode("utf-16-le"))
