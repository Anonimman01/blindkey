"""Регрессии, найденные property-тестами (Hypothesis) в 0.5.4.

Каждый случай — минимальный контрпример, на котором фильтр 0.5.3 пропускал секрет.
Это обычные тесты без Hypothesis: контрпример должен падать/проходить всегда, независимо
от seed и версии библиотеки.

Разрезы перебираются по ВСЕМ позициям, а не по одной: иначе тест может быть зелёным на
старом коде из-за второй половины, которая сама содержит иголку (например, `PART`).
Каждый тест этого файла обязан падать на `jsonscan.py` версии 0.5.3.
"""
from __future__ import annotations

import base64
import json

import pytest

from gatekeeper.server.providers.base import UpstreamResponse
from gatekeeper.server.providers.jsonscan import response_must_be_blocked

TOKEN = "123456789:AAH-fakeFAKEfakeFAKEfakeFAKEfake12345"
PART = TOKEN.split(":", 1)[1]
BOT_ID, _SECRET = TOKEN.split(":", 1)
BOTH = [(TOKEN,), (TOKEN, PART)]
BOTH_IDS = ["token", "token-and-part"]


def _blocked(body: bytes, ct: str, secrets: tuple[str, ...] = (TOKEN, PART)) -> bool:
    return response_must_be_blocked(
        UpstreamResponse(200, ct, body), secrets,
        lambda text: any(secret in text for secret in secrets))


def _entities(value: str, fmt: str) -> str:
    return "".join(fmt.format(ord(ch)) for ch in value)


def _ndjson_split(first: str, second: str) -> bytes:
    return (json.dumps({"a": first}) + "\n" + json.dumps({"b": second})).encode()


# --- NDJSON и JSON-строки без заголовка: все позиции разреза ----------------------------------


@pytest.mark.parametrize("secrets", BOTH, ids=BOTH_IDS)
def test_ndjson_token_split_between_two_records_is_blocked(secrets):
    """Токен разрезан между двумя JSON-записями: склейка строк должна идти и между строками."""
    for cut in range(8, len(TOKEN) - 8):
        body = _ndjson_split(TOKEN[:cut], TOKEN[cut:])
        assert TOKEN.encode() not in body, cut
        assert _blocked(body, "application/x-ndjson", secrets), cut


@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode],
                         ids=["base64", "urlsafe"])
@pytest.mark.parametrize("secrets", BOTH, ids=BOTH_IDS)
def test_ndjson_base64_split_between_two_records_is_blocked(encode, secrets):
    encoded = encode(TOKEN.encode()).decode()
    for cut in range(8, len(encoded) - 8):
        body = _ndjson_split(encoded[:cut], encoded[cut:])
        assert encoded.encode() not in body, cut
        assert _blocked(body, "application/x-ndjson", secrets), cut


@pytest.mark.parametrize("secrets", BOTH, ids=BOTH_IDS)
def test_multiline_json_objects_split_under_text_plain_are_blocked(secrets):
    """Тот же NDJSON-подобный ответ без заголовка NDJSON: строки начинаются с `{`."""
    for cut in range(8, len(TOKEN) - 8):
        body = _ndjson_split(TOKEN[:cut], TOKEN[cut:])
        assert _blocked(body, "text/plain", secrets), cut


# --- токен, разрезанный между числом и строкой -----------------------------------------------


_QUOTED_PART = json.dumps(":" + PART)


@pytest.mark.parametrize(("body", "ct"), [
    (('{"id":' + BOT_ID + ',"t":' + _QUOTED_PART + '}').encode(), "application/json"),
    (('[' + BOT_ID + ',' + _QUOTED_PART + ']').encode(), "application/json"),
    (('{"a":{"id":' + BOT_ID + '},"b":{"t":' + _QUOTED_PART + '}}').encode(),
     "application/json"),
    (_ndjson_split(BOT_ID, ":" + PART), "application/x-ndjson"),
], ids=["object", "array", "nested", "ndjson"])
def test_token_split_between_number_and_string_is_blocked(body, ct):
    """`{"id":123456789,"t":":AAH-..."}`: склейка только строк токен не находит.

    Секрет здесь один (`TOKEN`): с `PART` текст уже содержит вторую половину целиком,
    и такой тест был бы зелёным на старом коде по чужой причине.
    """
    assert TOKEN.encode() not in body
    assert _blocked(body, ct, (TOKEN,))


# --- HTML-сущности, разрезанные переносом или между строками ---------------------------------


@pytest.mark.parametrize("fmt", ["&#x{:x};", "&#{};"])
def test_html_entities_split_across_lines_are_blocked(fmt):
    encoded = _entities(TOKEN, fmt)
    for cut in range(8, len(encoded) - 8):
        body = (encoded[:cut] + "\n" + encoded[cut:]).encode()
        assert TOKEN.encode() not in body, cut
        assert _blocked(body, "text/plain"), cut


@pytest.mark.parametrize("fmt", ["&#x{:x};", "&#{};"])
def test_html_entities_split_between_adjacent_json_strings_are_blocked(fmt):
    encoded = _entities(TOKEN, fmt)
    for cut in range(1, len(encoded) - 1):
        body = ('{"a":"' + encoded[:cut] + '","b":"' + encoded[cut:] + '"}').encode()
        assert TOKEN.encode() not in body, cut
        assert _blocked(body, "application/json"), cut


@pytest.mark.parametrize("fmt", ["&#x{:x};", "&#{};"])
def test_html_entities_split_by_single_spaces_are_blocked(fmt):
    """Сущность `&#49;` разрезана пробелом: `& # 4 9 ;` — склейка нужна до раскрытия."""
    encoded = _entities(TOKEN, fmt)
    body = " ".join(encoded).encode()
    assert b"&#" not in body
    assert _blocked(body, "text/plain")


@pytest.mark.parametrize("fmt", ["&#x{:x};", "&#{};", "&#X{:X};"])
@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_html_entities_inside_wide_encoded_body_are_blocked(fmt, codec):
    """`&#` в UTF-16/32 не виден побайтово: раскрытие сущностей должно идти после перекодировки."""
    body = _entities(TOKEN, fmt).encode(codec)
    assert b"&#" not in body
    assert _blocked(body, "text/plain")


# --- \v и \f (сырые и JSON-экранированные) ---------------------------------------------------


@pytest.mark.parametrize("sep", ["\v", "\f"], ids=["vertical-tab", "form-feed"])
@pytest.mark.parametrize("secrets", BOTH, ids=BOTH_IDS)
def test_token_split_by_vertical_tab_and_form_feed_is_blocked(sep, secrets):
    for cut in range(8, len(TOKEN) - 8):
        body = (TOKEN[:cut] + sep + TOKEN[cut:]).encode()
        assert TOKEN.encode() not in body, cut
        assert _blocked(body, "text/plain", secrets), cut


@pytest.mark.parametrize("escape", ["\\u000b", "\\u000c", "\\u000B", "\\u000C"])
def test_token_split_by_json_escaped_vertical_tab_and_form_feed_is_blocked(escape):
    for cut in range(8, len(TOKEN) - 8):
        body = ('{"t":"' + TOKEN[:cut] + escape + TOKEN[cut:] + '"}').encode()
        assert TOKEN.encode() not in body, cut
        assert _blocked(body, "application/json"), cut


# --- Unicode-пробелы и нулевой ширины внутри токена -------------------------------------------

UNICODE_SPACES = ["\u00a0", "\u200b", "\u2028", "\u2029", "\u3000", "\u2007"]


@pytest.mark.parametrize("sep", UNICODE_SPACES, ids=[f"U+{ord(c):04X}" for c in UNICODE_SPACES])
@pytest.mark.parametrize("secrets", BOTH, ids=BOTH_IDS)
def test_token_split_by_unicode_space_is_blocked(sep, secrets):
    for cut in range(8, len(TOKEN) - 8):
        body = (TOKEN[:cut] + sep + TOKEN[cut:]).encode()
        assert TOKEN.encode() not in body, cut
        assert _blocked(body, "text/plain", secrets), cut


@pytest.mark.parametrize("sep", UNICODE_SPACES, ids=[f"U+{ord(c):04X}" for c in UNICODE_SPACES])
def test_token_split_by_unicode_space_inside_json_string_is_blocked(sep):
    for cut in range(8, len(TOKEN) - 8):
        body = ('{"t":"' + TOKEN[:cut] + sep + TOKEN[cut:] + '"}').encode()
        assert TOKEN.encode() not in body, cut
        assert _blocked(body, "application/json"), cut
