"""Property-тесты (Hypothesis) для фильтра утечек в ответах upstream.

Цель — не примеры, а свойства: любой секрет в любой заявленной форме (CHANGELOG 0.5.3,
«Known / not changed») блокируется в любом окружении; чужие токены и случайный текст — нет;
вердикт монотонен по префиксу/суффиксу; вход не роняет фильтр и не даёт квадратичного времени.

Профиль Hypothesis:

* по умолчанию ``derandomize=True`` и ``max_examples=200`` — то же в CI на всех ОС;
* ``BLINDKEY_FUZZ_EXAMPLES=2000 python -m pytest tests/unit/test_jsonscan_fuzz_properties.py``
  задаёт длинный локальный прогон (seed по-прежнему фиксирован: derandomize=True);
* ``BLINDKEY_FUZZ_RANDOM=1`` выключает derandomize: так работает ночной workflow, он ищет
  новые случаи, а не повторяет те же 200. ``print_blob=True`` печатает упавший пример;
* ``BLINDKEY_FUZZ_TIME_LIMIT`` задаёт порог теста времени (по умолчанию 4 с: медленный
  Windows-раннер не должен давать ложные падения).

Формы кодирования строятся библиотечными функциями (base64, binascii, urllib.parse, html),
а не своей реализацией, иначе баг энкодера и баг фильтра совпали бы. Для ``\\uXXXX`` и
HTML-сущностей проверяется обратное преобразование штатным декодером (``json.loads``,
``html.unescape``): такие строки не порождает ни одна библиотека одним вызовом, но именно
они приходят с upstream.
"""
from __future__ import annotations

import base64
import binascii
import html
import json
import os
import string
import time
import urllib.parse
from collections.abc import Callable

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from gatekeeper.server.providers.base import UpstreamResponse
from gatekeeper.server.providers.jsonscan import response_must_be_blocked

MAX_EXAMPLES = int(os.environ.get("BLINDKEY_FUZZ_EXAMPLES", "200"))
# Ночной фаззинг: BLINDKEY_FUZZ_RANDOM=1. Без него seed фиксирован, и CI воспроизводим.
RANDOMIZE = os.environ.get("BLINDKEY_FUZZ_RANDOM") == "1"
TIME_LIMIT = float(os.environ.get("BLINDKEY_FUZZ_TIME_LIMIT", "4.0"))
settings.register_profile(
    "jsonscan",
    max_examples=MAX_EXAMPLES,
    derandomize=not RANDOMIZE,
    deadline=None,  # 1 МБ входы проверяются отдельным тестом времени
    print_blob=True,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile("jsonscan")

ALPHABET = string.ascii_letters + string.digits + "_-"
CONTENT_TYPES = ["application/json", "text/plain", "application/octet-stream", "",
                 "application/x-ndjson"]
SEPARATORS = [" ", "\t", "\n", "\r\n"]


# --- кодировщики: только библиотечные функции ------------------------------------------------


def _json_u_lower(raw: bytes) -> bytes:
    return b"".join(b"\\u%04x" % byte for byte in raw)


def _json_u_upper(raw: bytes) -> bytes:
    return b"".join(b"\\u%04X" % byte for byte in raw)


def _html_hex(raw: bytes) -> bytes:
    return b"".join(b"&#x%x;" % byte for byte in raw)


def _html_dec(raw: bytes) -> bytes:
    return b"".join(b"&#%d;" % byte for byte in raw)


def _quote_plus(raw: bytes) -> bytes:
    return urllib.parse.quote_plus(raw.decode("latin-1")).encode("ascii")


# name -> (bytes -> encoded bytes, нужен ли ASCII-префикс для встраивания)
FORMS: dict[str, Callable[[bytes], bytes]] = {
    "raw": lambda raw: raw,
    "base64": base64.b64encode,
    "base64_unpadded": lambda raw: base64.b64encode(raw).rstrip(b"="),
    "base64_urlsafe": base64.urlsafe_b64encode,
    "base64_urlsafe_unpadded": lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"="),
    "hex": binascii.hexlify,
    "hex_upper": lambda raw: binascii.hexlify(raw).upper(),
    "percent": lambda raw: urllib.parse.quote_from_bytes(raw, safe="").encode("ascii"),
    "quote_plus": _quote_plus,
    "json_u_lower": _json_u_lower,
    "json_u_upper": _json_u_upper,
    "html_hex": _html_hex,
    "html_dec": _html_dec,
}
EMBEDDABLE = FORMS


def _decodes_back(name: str, raw: bytes, encoded: bytes) -> bool:
    """Штатный декодер возвращает исходные байты: форма построена корректно."""
    if name in ("json_u_lower", "json_u_upper"):
        return json.loads('"' + encoded.decode("ascii") + '"').encode() == raw
    if name in ("html_hex", "html_dec"):
        return html.unescape(encoded.decode("ascii")).encode() == raw
    return True


# --- стратегии ---------------------------------------------------------------------------------


@st.composite
def telegram_secret(draw) -> str:
    """Secret part токена BotFather: 35 символов [A-Za-z0-9_-]."""
    return draw(st.text(alphabet=ALPHABET, min_size=35, max_size=42))


@st.composite
def telegram_token(draw) -> str:
    return f"{draw(st.integers(min_value=1, max_value=10**10))}:{draw(telegram_secret())}"


@st.composite
def any_content_type(draw) -> str:
    return draw(st.sampled_from(CONTENT_TYPES))


def _blocked(body: bytes, ct: str, secrets: tuple[str, ...]) -> bool:
    return response_must_be_blocked(
        UpstreamResponse(200, ct, body), secrets,
        lambda text: any(secret in text for secret in secrets))


# --- 1. полнота: заявленная форма в теле, JSON-строке, ключе, вложенности -----------------------


def _json_doc_with(payload: str, kind: str, depth: int) -> bytes:
    """JSON-документ с payload внутри строки/ключа/массива/вложенного объекта.

    Подстановка идёт в уже сериализованный документ: ``\\uXXXX`` и HTML-сущности должны
    остаться теми же символами, что придут от upstream, а не быть экранированы второй раз.
    """
    if kind == "key":
        return json.dumps({"PAYLOAD": 1}).replace('"PAYLOAD"', '"' + payload + '"').encode()
    if kind == "array":
        return json.dumps(["PAYLOAD"]).replace('"PAYLOAD"', '"' + payload + '"').encode()
    node: object = "PAYLOAD"
    for _ in range(depth):
        node = {"key": node}
    return json.dumps(node).replace('"PAYLOAD"', '"' + payload + '"').encode()


def _place_whole(payload: bytes, kind: str, depth: int) -> bytes:
    if kind == "whole":
        return payload
    if kind == "ndjson":
        line = _json_doc_with(payload.decode("utf-8", "surrogateescape"),
                              "value", 0)
        return line + b"\n" + json.dumps({"ok": True}).encode() + b"\n"
    return _json_doc_with(payload.decode("utf-8", "surrogateescape"),
                          "key" if kind == "key" else kind, depth)


@pytest.mark.parametrize("name", sorted(FORMS))
@given(data=st.data())
def test_declared_form_is_blocked_in_any_json_placement(name, data):
    secret = data.draw(telegram_secret())
    token = data.draw(telegram_token())
    form = FORMS[name](token.encode()).decode("ascii")
    depth = data.draw(st.integers(min_value=0, max_value=20))
    kind = data.draw(st.sampled_from(["whole", "value", "key", "nested", "array", "ndjson"]))
    ct = data.draw(any_content_type())
    body = _place_whole(form.encode("ascii"), kind, depth)
    assert _decodes_back(name, token.encode(), form.encode("ascii"))
    assert _blocked(body, ct, (token, secret)) is True


# --- 2. полнота: форма внутри большего закодированного текста при смещении 0/1/2 ----------------


@pytest.mark.parametrize("name", sorted(EMBEDDABLE))
@given(data=st.data())
def test_embedded_form_with_arbitrary_prefix_and_suffix_is_blocked(name, data):
    token = data.draw(telegram_token())
    shift = data.draw(st.integers(min_value=0, max_value=2))
    prefix = bytearray(data.draw(st.binary(max_size=200)))
    suffix = data.draw(st.binary(max_size=200))
    prefix += b"x" * ((shift - len(prefix)) % 3)  # выравнивание base64: 0, 1 или 2 байта
    encoded = FORMS[name](bytes(prefix) + token.encode() + suffix)
    ct = data.draw(any_content_type())
    assert _blocked(encoded, ct, (token,)) is True


@pytest.mark.parametrize("name", sorted(EMBEDDABLE))
def test_embedded_form_at_every_byte_offset_is_blocked(name):
    """Детерминированное дополнение: все три смещения, фиксированный секрет."""
    token = "123456789:AAH-fakeFAKEfakeFAKEfakeFAKEfake12345"
    for shift in (0, 1, 2):
        prefix = b"p" * (200 - ((200 - shift) % 3)) + b"q"
        prefix += b"x" * ((shift - len(prefix)) % 3)
        encoded = FORMS[name](prefix + token.encode() + b"s" * 200)
        assert _blocked(encoded, "text/plain", (token,)) is True, (name, shift)


# --- 3. полнота: переносы, пробелы, табы каждые 1..80 знаков -----------------------------------


def _split_every(text: str, width: int, sep: str) -> str:
    return sep.join(text[i:i + width] for i in range(0, len(text), width))


@pytest.mark.parametrize("name", sorted(FORMS))
@given(data=st.data())
def test_form_split_by_whitespace_is_blocked(name, data):
    token = data.draw(telegram_token())
    form = FORMS[name](token.encode()).decode("ascii")
    width = data.draw(st.integers(min_value=1, max_value=80))
    sep = data.draw(st.sampled_from(SEPARATORS))
    escaped = data.draw(st.booleans())
    if escaped:
        # JSON-экранирование переноса/таба внутри строки: тело остаётся валидным JSON.
        json_sep = sep.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
        body = ('{"t":"' + _split_every(form, width, json_sep) + '"}').encode()
        ct = data.draw(st.sampled_from(["application/json", "application/x-ndjson",
                                        "application/octet-stream", ""]))
    else:
        body = _split_every(form, width, sep).encode()
        ct = data.draw(st.sampled_from(["text/plain", "application/octet-stream", ""]))
    assert _blocked(body, ct, (token,)) is True


# --- 4. полнота: форма разрезана между соседними JSON-строками ---------------------------------


@pytest.mark.parametrize("name", sorted(FORMS))
@given(data=st.data())
def test_form_split_between_adjacent_json_strings_is_blocked(name, data):
    token = data.draw(telegram_token())
    form = FORMS[name](token.encode()).decode("ascii")
    if name in ("json_u_lower", "json_u_upper", "html_hex", "html_dec"):
        cut = data.draw(st.integers(min_value=1, max_value=len(token) - 1))
        encoded_parts = [FORMS[name](token[:cut].encode()),
                         FORMS[name](token[cut:].encode())]
        first, second = (part.decode("ascii") for part in encoded_parts)
    else:
        cut = data.draw(st.integers(min_value=1, max_value=len(form) - 1))
        first, second = form[:cut], form[cut:]
    body = ('{"a":"' + first + '","b":"' + second + '"}').encode()
    ct = data.draw(st.sampled_from(["application/json", "text/plain",
                                    "application/octet-stream", ""]))
    assert _blocked(body, ct, (token,)) is True


# --- 5. полнота: UTF-16/32 LE и BE на любом смещении -------------------------------------------


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
@given(data=st.data())
def test_wide_encoded_token_at_any_offset_is_blocked(codec, data):
    token = data.draw(telegram_token())
    pad = data.draw(st.binary(max_size=64))
    prefix_text = data.draw(st.text(alphabet=string.printable, max_size=80))
    suffix_text = data.draw(st.text(alphabet=string.printable, max_size=80))
    ct = data.draw(any_content_type())
    whole = (prefix_text + token + suffix_text).encode(codec)
    body = pad + whole
    assert _blocked(body, ct, (token,)) is True


# --- 5b. токен, разрезанный между числом и строкой -------------------------------------------


@given(data=st.data())
def test_token_split_between_number_and_string_is_blocked(data):
    """Скаляры склеиваются в порядке документа: число берётся в JSON-представлении."""
    token = data.draw(telegram_token())
    bot_id, secret = token.split(":", 1)
    rest = ":" + secret
    shape = data.draw(st.sampled_from(["object", "array", "nested", "ndjson"]))
    quoted = json.dumps(rest)
    if shape == "object":
        body, ct = ('{"id":' + bot_id + ',"t":' + quoted + '}').encode(), "application/json"
    elif shape == "array":
        body, ct = ('[' + bot_id + ',' + quoted + ']').encode(), "application/json"
    elif shape == "nested":
        body = ('{"a":{"id":' + bot_id + '},"b":{"t":' + quoted + '}}').encode()
        ct = "application/json"
    else:
        body = (json.dumps({"a": int(bot_id)}) + "\n"
                + json.dumps({"b": rest})).encode()
        ct = "application/x-ndjson"
    assert token.encode() not in body
    for secrets in ((token,), (token, secret)):
        assert _blocked(body, ct, secrets) is True


# --- 5c. \v и \f: сырые и JSON-экранированные ------------------------------------------------


@given(data=st.data())
def test_token_split_by_vertical_tab_or_form_feed_is_blocked(data):
    token = data.draw(telegram_token())
    cut = data.draw(st.integers(min_value=1, max_value=len(token) - 1))
    sep = data.draw(st.sampled_from(["\v", "\f"]))
    escaped = data.draw(st.booleans())
    if escaped:
        escape = "\\u000b" if sep == "\v" else "\\u000c"
        body = ('{"t":"' + token[:cut] + escape + token[cut:] + '"}').encode()
        ct = "application/json"
    else:
        body = (token[:cut] + sep + token[cut:]).encode()
        ct = "text/plain"
    assert token.encode() not in body
    assert _blocked(body, ct, (token,)) is True


# --- 5d. Unicode-пробелы и нулевой ширины внутри токена ---------------------------------------


@given(data=st.data())
def test_token_split_by_unicode_space_is_blocked(data):
    token = data.draw(telegram_token())
    cut = data.draw(st.integers(min_value=1, max_value=len(token) - 1))
    sep = data.draw(st.sampled_from(["\u00a0", "\u200b", "\u200c", "\u200d", "\u2028",
                                     "\u2029", "\u3000", "\ufeff"]))
    inside_json = data.draw(st.booleans())
    split = token[:cut] + sep + token[cut:]
    if inside_json:
        body, ct = ('{"t":"' + split + '"}').encode(), "application/json"
    else:
        body, ct = split.encode(), "text/plain"
    assert token.encode() not in body
    assert _blocked(body, ct, (token,)) is True


# --- 6. отсутствие ложных срабатываний ---------------------------------------------------------


@given(text=st.text(alphabet=string.printable, max_size=500),
       other=telegram_token(), ct=st.sampled_from(["text/plain", "application/octet-stream", ""]))
def test_random_printable_text_is_not_blocked(text, other, ct):
    body = text.encode()
    if body[:1] in (b"{", b"["):
        return  # такой текст разбирается как JSON и при ошибке блокируется (fail closed)
    assert _blocked(body, ct, (other,)) is False


@given(secret=telegram_secret(), other=telegram_token())
def test_other_token_and_its_encoded_forms_are_not_blocked(secret, other):
    token = f"42424242:{secret}"
    forms = [other, base64.b64encode(other.encode()).decode(),
             binascii.hexlify(other.encode()).decode(),
             urllib.parse.quote(other, safe="")]
    body = json.dumps({"items": forms, "text": "hello", "n": 1}).encode()
    # Вырожденные токены (например, secret part из одних нулей) могут содержать secret
    # друг друга — это законная блокировка, а не ложное срабатывание.
    assume(secret not in body.decode())
    assert _blocked(body, "application/json", (token, secret)) is False


@given(secret=telegram_secret())
def test_public_bot_id_alone_is_not_blocked(secret):
    token = f"123456789:{secret}"
    body = json.dumps({"ok": True, "result": {"id": 123456789, "is_bot": True,
                                              "username": "some_bot"}}).encode()
    assert _blocked(body, "application/json", (token, secret)) is False


@given(data=st.data())
def test_clean_valid_json_documents_are_not_blocked(data):
    payload = data.draw(st.recursive(
        st.text(alphabet=string.ascii_letters + string.digits + " -_", max_size=30)
        | st.integers(min_value=-10**9, max_value=10**9) | st.booleans() | st.none(),
        lambda children: st.lists(children, max_size=4)
        | st.dictionaries(st.text(alphabet=string.ascii_letters, max_size=8), children, max_size=4),
        max_leaves=20))
    token = data.draw(telegram_token())
    body = json.dumps(payload).encode()
    assert _blocked(body, "application/json", (token,)) is False


# --- 7. монотонность ---------------------------------------------------------------------------


@given(data=st.data())
def test_blocked_body_stays_blocked_with_any_prefix_and_suffix(data):
    token = data.draw(telegram_token())
    name = data.draw(st.sampled_from(sorted(FORMS)))
    form = FORMS[name](token.encode())
    core = _json_doc_with(form.decode("ascii"), "value", 0)
    assert _blocked(core, "application/json", (token,)) is True
    prefix = data.draw(st.binary(max_size=100))
    suffix = data.draw(st.binary(max_size=100))
    ct = data.draw(any_content_type())
    assert _blocked(prefix + core + suffix, ct, (token,)) is True


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
@given(data=st.data())
def test_wide_blocked_body_stays_blocked_with_prefix_of_any_length(codec, data):
    token = data.draw(telegram_token())
    core = token.encode(codec)
    assert _blocked(core, "application/octet-stream", (token,)) is True
    for prefix_len in (0, 1, 2, 3):
        prefix = data.draw(st.binary(min_size=prefix_len, max_size=prefix_len))
        assert _blocked(prefix + core + b"\x00\x01", "application/octet-stream", (token,)) is True


# --- 8. устойчивость и время -------------------------------------------------------------------


@given(body=st.binary(max_size=20_000), ct=any_content_type())
def test_arbitrary_bytes_do_not_raise(body, ct):
    token = "123456789:AAH-fakeFAKEfakeFAKEfakeFAKEfake12345"
    result = _blocked(body, ct, (token,))
    assert isinstance(result, bool)


@pytest.mark.parametrize("body", [
    b"\xff\xfe\x00" + "123456789:AAH-fake".encode("utf-16-le"),
    b"\xc3\x28\xa0\xa1 broken utf-8 \xf0\x28\x8c\x28",
    b'{"a":' + b"9" * 5000 + b"}",
    b'{"a":1,"a":2}',
    b'{"value": NaN, "other": Infinity}',
    b'"\\ud800 \\udfff"',
    b"[" * 200 + b"]" * 200,
    b"{" * 5000 + b"}" * 5000,
])
def test_hostile_inputs_do_not_raise(body):
    token = "123456789:AAH-fakeFAKEfakeFAKEfakeFAKEfake12345"
    for ct in CONTENT_TYPES:
        result = _blocked(body, ct, (token,))
        assert isinstance(result, bool)


def _megabyte_bodies() -> list[bytes]:
    import random

    rnd = random.Random(20261212)
    random_bytes = bytes(rnd.getrandbits(8) for _ in range(1_000_000))
    wide = (b"hello wide world " * 80_000)[:1_000_000]
    wide_body = b"".join(bytes((byte, 0)) for byte in wide)[:1_000_000]
    json_body = (b"{" + b'"a":"x",' * 125_000 + b'"z":1}')[:1_000_000]
    entities = b"&#x41;&#66;" * 100_000
    return [random_bytes, wide_body, json_body, entities]


@pytest.mark.parametrize("body", _megabyte_bodies())
def test_megabyte_body_is_processed_within_time_limit(body):
    """Время — чтобы поймать квадратичное поведение, а не микрооптимизации.

    Порог из ``BLINDKEY_FUZZ_TIME_LIMIT`` (по умолчанию 4 с): на медленном Windows-раннере
    2 с могут мигать, а проверка остаётся.
    """
    token = "123456789:AAH-fakeFAKEfakeFAKEfakeFAKEfake12345"
    start = time.perf_counter()
    _blocked(body, "application/octet-stream", (token,))
    elapsed = time.perf_counter() - start
    assert elapsed < TIME_LIMIT, f"scan took {elapsed:.3f}s on {len(body)} bytes"
