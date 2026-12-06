"""PK-06b: секрет внутри БОЛЬШЕГО закодированного текста и с переносами строк.

Base64 кодирует по 3 байта, поэтому закодированный секрет внутри текста зависит от смещения
и от соседних байтов, а API переносят base64 по 60/76 знаков (в JSON перенос приходит как `\\n`).
Простое сравнение с `b64encode(secret)` ловило лишь малую долю таких ответов.
"""
import base64
import json
import random
import string
import urllib.parse

import pytest

from gatekeeper.server.providers.jsonscan import body_contains_secret, secret_needles

ALPHABET = string.ascii_letters + string.digits + "-_"


def _token(rnd: random.Random, lo: int, hi: int) -> str:
    return "".join(rnd.choice(ALPHABET) for _ in range(rnd.randint(lo, hi)))


def _wrap(text: str, width: int, sep: str) -> str:
    return sep.join(text[i:i + width] for i in range(0, len(text), width))


def _surrounded(rnd: random.Random, secret: str) -> bytes:
    return (_token(rnd, 0, 80).encode() + secret.encode() + _token(rnd, 0, 80).encode())


@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode])
def test_embedded_base64_any_alignment_is_caught(encode):
    rnd = random.Random(20261206)
    for _ in range(1500):
        secret = _token(rnd, 30, 60)
        body = encode(_surrounded(rnd, secret))
        assert body_contains_secret(body, (secret,)), (secret, body)


@pytest.mark.parametrize("width", [60, 64, 76])
@pytest.mark.parametrize("sep", ["\n", "\r\n"])
def test_wrapped_base64_is_caught(width, sep):
    rnd = random.Random(width)
    for _ in range(600):
        secret = _token(rnd, 30, 60)
        text = base64.b64encode(_surrounded(rnd, secret)).decode()
        body = json.dumps({"content": _wrap(text, width, sep), "encoding": "base64"}).encode()
        # в JSON перенос приходит как \n (две буквы), а не как сырой байт
        assert b"\\n" in body or width >= len(text)
        assert body_contains_secret(body, (secret,)), (secret, width)


def test_hex_percent_and_unicode_escapes_are_caught():
    secret = "123456789:AAH-fake_telegram_token_value_0123456789"
    quoted = urllib.parse.quote(secret, safe="")
    forms = [secret.encode().hex(), secret.encode().hex().upper(), quoted,
             "".join(f"\\u{ord(c):04x}" for c in secret)]
    for form in forms:
        assert body_contains_secret(f"x {form} y".encode(), (secret,)), form


def test_lowercase_percent_encoding_is_caught():
    secret = "123456789:AAH-fake_telegram_token_value_0123456789"
    lower = urllib.parse.quote(secret, safe="").replace("%3A", "%3a")
    assert "%3a" in lower and "%3A" not in lower
    assert body_contains_secret(lower.encode(), (secret,))


def test_unrelated_base64_and_tokens_are_not_flagged():
    rnd = random.Random(7)
    secret = _token(rnd, 40, 50)
    for _ in range(2000):
        other = _token(rnd, 40, 50)
        text = base64.b64encode(_surrounded(rnd, other))
        body = json.dumps({"c": _wrap(text.decode(), 60, "\n"), "t": other}).encode()
        assert not body_contains_secret(body, (secret,))


def test_short_secret_skips_ambiguous_base64_form_but_keeps_exact_ones():
    secret = "short-tok"  # 9 байт: усечённый base64-фрагмент короче порога и не используется
    needles = secret_needles(secret)
    assert secret.encode() in needles
    assert all(len(n) >= 9 for n in needles)
    assert body_contains_secret(base64.b64encode(secret.encode()), (secret,))


def test_secret_in_plain_body_with_newlines_still_caught():
    secret = "ghp_" + "a1B2c3D4" * 5
    assert body_contains_secret(f"line1\n{secret}\nline3".encode(), (secret,))
