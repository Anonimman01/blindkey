"""PK-06/PK-06b: фильтр ответа ловит секрет и в закодированном виде.

Токен может утечь не только как есть: upstream (или баг в нём) способен вернуть его в
base64, hex, URL-кодировке или JSON-экранировании. Эти формы проверяются побайтово до
разбора JSON, поэтому не зависят от Content-Type.
"""
import base64
import json
import urllib.parse

import pytest

from gatekeeper.server.providers.base import UpstreamResponse
from gatekeeper.server.providers.jsonscan import response_must_be_blocked, secret_needles

TOKEN = "123456789:AAH-fakeFAKEfakeFAKEfakeFAKEfake12345"
OTHER = "987654321:ZZZ-otherOTHERotherOTHERotherOTHERother99"


def blocked(body: bytes, secret: str = TOKEN, ct: str = "application/json") -> bool:
    return response_must_be_blocked(
        UpstreamResponse(200, ct, body), (secret,), lambda text: secret in text)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


ENCODERS = {
    "base64": _b64,
    "base64_unpadded": lambda raw: _b64(raw).rstrip("="),
    "base64_urlsafe": _b64_url,
    "base64_urlsafe_unpadded": lambda raw: _b64_url(raw).rstrip("="),
    "hex": lambda raw: raw.hex(),
    "hex_upper": lambda raw: raw.hex().upper(),
    "percent": lambda raw: urllib.parse.quote(TOKEN, safe=""),
    "percent_plus": lambda raw: urllib.parse.quote_plus(TOKEN),
    "json_u_lower": lambda raw: "".join(f"\\u{ord(c):04x}" for c in TOKEN),
    "json_u_upper": lambda raw: "".join(f"\\u{ord(c):04X}" for c in TOKEN),
}


@pytest.mark.parametrize("name", sorted(ENCODERS))
def test_encoded_token_is_blocked(name):
    encoded = ENCODERS[name](TOKEN.encode())
    assert TOKEN not in encoded  # варианты действительно отличаются от исходника
    if name.startswith("json_u"):
        # \uXXXX — это escape внутри JSON-строки, а не текст из обратных слэшей:
        # json.dumps() закодировал бы сам слэш (\\u), и тело перестало бы быть escape.
        body = ('{"result":{"text":"' + encoded + '"}}').encode()
    else:
        body = json.dumps({"result": {"text": encoded}}).encode()
    assert blocked(body), name


@pytest.mark.parametrize("name", ["base64", "hex", "percent"])
def test_encoded_token_in_plain_text_is_blocked(name):
    encoded = ENCODERS[name](TOKEN.encode())
    assert blocked(encoded.encode(), ct="text/plain"), name


def test_raw_and_json_escaped_token_still_blocked():
    assert blocked(TOKEN.encode())
    escaped = "".join(f"\\u{ord(c):04x}" for c in TOKEN)
    assert blocked(('{"t":"' + escaped + '"}').encode())


def test_variants_include_the_raw_value():
    assert TOKEN.encode() in secret_needles(TOKEN)


def test_other_encoded_secret_does_not_block():
    encoded = _b64(OTHER.encode())
    assert TOKEN not in encoded
    assert not blocked(json.dumps({"ok": True, "blob": encoded}).encode())


def test_harmless_content_stays_allowed():
    assert not blocked(json.dumps({"ok": True, "result": "hello"}).encode())
    assert not blocked(b"hello world", ct="text/plain")
    assert not blocked(b"", ct="application/json")
    assert not blocked(b"\x00\x01binary", ct="application/octet-stream")


def test_short_secret_is_not_matched_by_its_own_prefix():
    secret = "shortkey"
    assert not blocked(b'{"text":"short"}', secret=secret)
    assert blocked(b'{"text":"shortkey"}', secret=secret)
