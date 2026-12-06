"""Общая проверка ответа upstream на утечку секрета (Telegram, GitHub).

Блокировка (fail closed) в случаях:
- секрет найден побайтово, в тексте или в любой разобранной JSON-строке (в т. ч. в ключах),
  включая JSON-экранирование (\\u0041...);
- заявленный JSON не разбирается целиком (обрыв, мусор в хвосте): проверить нельзя;
- NDJSON: любая строка не JSON;
- JSON слишком глубоко вложен;
- в JSON-объекте повторяется ключ: `json.loads` оставил бы только последнее значение,
  и спрятанный в первом значении секрет не попал бы в проверяемое дерево.

JSON ищется по содержимому, а не только по заголовку: `text/json`, `application/x-ndjson`
и `text/plain` с телом `{...}` проверяются так же, как `application/json`.
"""
from __future__ import annotations

import base64
import json
import re
import urllib.parse
from collections.abc import Callable
from functools import lru_cache

from gatekeeper.server.providers.base import UpstreamResponse

# Глубина вложенности JSON-ответа: ответы Bot API / GitHub неглубокие. Лимит явный, чтобы
# блокировка не зависела от recursion limit и версии интерпретатора.
MAX_JSON_DEPTH = 64


class _DuplicateKey(Exception):
    """Не ValueError: иначе вызывающий код принял бы это за «не JSON»."""


def _json_too_deep(text: str, limit: int = MAX_JSON_DEPTH) -> bool:
    """True, если скобки вне строк вложены глубже limit.

    Один проход по символам, без регулярных выражений: шаблон строки с экранированием
    давал квадратичное время на враждебном вводе (ReDoS). Строки пропускаются целиком,
    экранированная кавычка строку не закрывает (X-01).
    """
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            depth -= 1
    return False


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    seen: set[str] = set()
    for key, _ in pairs:
        if key in seen:
            raise _DuplicateKey
        seen.add(key)
    return dict(pairs)


def _tree_leaks(data: object, leaks: Callable[[str], bool]) -> bool:
    """Обход разобранного JSON: секрет в значении или ключе любой глубины."""
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if leaks(node):
                return True
        elif isinstance(node, dict):
            for k, v in node.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(node, list):
            stack.extend(node)
    return False


def _parsed_leaks(text: str, leaks: Callable[[str], bool]) -> bool:
    """True = блокировать. Не-JSON текст не блокируется: сырой текст уже проверен."""
    try:
        return _tree_leaks(json.loads(text, object_pairs_hook=_strict_object), leaks)
    except _DuplicateKey:
        return True
    except RecursionError:
        return True
    except ValueError:
        return False


_MIN_B64_NEEDLE = 12  # короче: слишком много случайных совпадений, такую форму не ищем
_PCT = re.compile(rb"%[0-9A-F]{2}")


def _b64_fragments(raw: bytes) -> set[bytes]:
    """Base64-фрагменты секрета, устойчивые к тому, ЧТО стоит вокруг него в закодированном тексте.

    Base64 кодирует по 3 байта: секрет внутри большего текста даёт разные строки в зависимости
    от смещения (0, 1 или 2 байта) и от того, что идёт перед и после него. Поэтому для каждого
    смещения берётся только та часть, которая зависит исключительно от байтов секрета: в начале
    пропускаются знаки, смешанные с предыдущими байтами (2 при смещении 1, 3 при смещении 2), в
    конце — знак, смешанный со следующими байтами (если конец секрета не на границе группы).
    Для base64 и URL-safe base64; паддинг в середину текста не попадает.
    """
    out: set[bytes] = set()
    for shift in range(3):
        head = (0, 2, 3)[shift]
        tail = 0 if (shift + len(raw)) % 3 == 0 else 1
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            core = encode(b"\0" * shift + raw).rstrip(b"=")
            frag = core[head:len(core) - tail]
            if len(frag) >= _MIN_B64_NEEDLE:
                out.add(frag)
    return out


@lru_cache(maxsize=64)
def secret_needles(secret: str) -> tuple[bytes, ...]:
    """Байтовые формы, в которых секрет может попасть в ответ (PK-06/PK-06b).

    Точное значение ловится побайтово, но токен может быть закодирован: base64 (обычный и
    URL-safe) как отдельная строка и как часть большего закодированного текста при любом
    выравнивании, hex в обоих регистрах, процент-кодирование (оба регистра шестнадцатеричных
    цифр) и JSON-экранирование `\\uXXXX`. Все эти формы остаются ASCII, поэтому проверяются
    прямо по сырому телу — до разбора JSON и независимо от Content-Type. Секрет сравнивается
    целиком: чужие токеноподобные строки по-прежнему не блокируются.
    """
    raw = secret.encode("utf-8")
    variants = {raw}
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        encoded = encode(raw)
        variants.add(encoded)
        variants.add(encoded.rstrip(b"="))
    variants |= _b64_fragments(raw)
    variants.add(raw.hex().encode("ascii"))
    variants.add(raw.hex().upper().encode("ascii"))
    for quoted in (urllib.parse.quote(secret, safe="").encode("ascii"),
                   urllib.parse.quote_plus(secret).encode("ascii")):
        variants.add(quoted)
        variants.add(_PCT.sub(lambda m: m.group().lower(), quoted))
    if secret.isascii():
        # json.dumps(ensure_ascii=True) экранирует каждый символ как \\uXXXX (hex в нижнем
        # регистре); верхний регистр тоже встречается во внешних генераторах.
        variants.add("".join(f"\\u{ord(ch):04x}" for ch in secret).encode("ascii"))
        variants.add("".join(f"\\u{ord(ch):04X}" for ch in secret).encode("ascii"))
    return tuple(v for v in variants if v)


def _unwrapped(body: bytes) -> bytes | None:
    """Тело без переносов строк (сырых и JSON-экранированных) или None, если их нет.

    Base64 в API часто переносят по 60 или 76 знаков (GitHub Contents API, MIME), а в JSON
    перенос приходит как `\\n`: закодированный секрет оказывается разрезан. Для поиска переносы
    убираются; тело для клиента не меняется.
    """
    if not any(mark in body for mark in (b"\n", b"\r", b"\\n", b"\\r")):
        return None
    for escaped in (b"\\r", b"\\n"):
        body = body.replace(escaped, b"")
    return body.translate(None, b"\r\n")


def body_contains_secret(body: bytes, secrets: tuple[str, ...]) -> bool:
    """True, если в теле есть секрет в любой из поддерживаемых форм (в том числе с переносами)."""
    unwrapped = _unwrapped(body)
    for secret in secrets:
        for needle in secret_needles(secret):
            if needle in body or (unwrapped is not None and needle in unwrapped):
                return True
    return False


def response_must_be_blocked(resp: UpstreamResponse, secrets: tuple[str, ...],
                             leaks: Callable[[str], bool]) -> bool:
    """True = ответ нужно заблокировать (содержит секрет или не поддаётся надёжной проверке)."""
    if body_contains_secret(resp.body, secrets):
        return True
    ct = (resp.content_type or "").lower()
    texty = "json" in ct or ct.startswith("text/") or not ct  # нет Content-Type: смотрим тело
    if not texty:
        return False  # двоичные типы (файлы) не разбираем: только побайтовая проверка выше
    text = resp.body.decode("utf-8", "replace")
    if leaks(text):
        return True
    if not text.strip():
        return False  # пустое тело (204 и т. п.): скрывать нечего
    if "ndjson" in ct:
        # NDJSON: каждая строка обязана быть корректным JSON без утечки (fail closed, X-02).
        # Делим только по `\n`: splitlines() режет ещё на U+2028, \x85, \v и \f, а они
        # могут законно стоять внутри JSON-строки — запись развалилась бы на куски.
        for raw_line in text.split("\n"):
            line = raw_line.strip()
            if not line:
                continue
            if _json_too_deep(line):
                return True
            try:
                data = json.loads(line, object_pairs_hook=_strict_object)
            except (_DuplicateKey, RecursionError, ValueError):
                return True
            if _tree_leaks(data, leaks):
                return True
        return False
    if "json" not in ct and resp.body[:64].lstrip()[:1] not in (b"{", b"["):
        return False  # обычный текст (или тело без Content-Type, не похожее на JSON)
    if _json_too_deep(text):
        return True
    try:
        data = json.loads(text, object_pairs_hook=_strict_object)
    except (_DuplicateKey, RecursionError):
        return True
    except ValueError:
        if "json" in ct:
            # Заявлен JSON, но тело целиком не разбирается (обрыв, мусор в хвосте):
            # надёжно проверить его нельзя — блокируем (fail closed).
            return True
        # Не-JSON Content-Type: отдельные строки всё же могут быть JSON.
        for line in text.split("\n"):
            line = line.strip()
            if line[:1] in ("{", "[") and _parsed_leaks(line, leaks):
                return True
        return False
    return _tree_leaks(data, leaks)
