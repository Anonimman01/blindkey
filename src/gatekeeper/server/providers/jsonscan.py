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
import html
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


def _scalar_text(node: object) -> str | None:
    """Текстовый вид скаляра JSON: число, `true`/`false`/`null` или строка.

    Число берётся в JSON-представлении: `json.dumps` печатает его так же, как upstream.
    """
    if isinstance(node, str):
        return node
    if node is True:
        return "true"
    if node is False:
        return "false"
    if node is None:
        return "null"
    if isinstance(node, (int, float)):
        return json.dumps(node)
    return None


def _scalars_in_order(data: object) -> tuple[list[str], list[str], list[str]]:
    """Скаляры разобранного JSON в порядке документа: (все, только значения, только ключи).

    Числа и `true`/`false` нужны наравне со строками: токен можно разрезать между числом и
    строкой (`{"id":123456789,"t":":AAH-..."}`), и тогда склейка одних строк его не находит.
    """
    every: list[str] = []
    values: list[str] = []
    keys: list[str] = []
    stack: list[tuple[object, bool]] = [(data, False)]  # (узел, это ключ)
    while stack:
        node, is_key = stack.pop()
        if isinstance(node, dict):
            for k, v in reversed(list(node.items())):  # reversed: pop вернёт в прямом порядке
                stack.append((v, False))
                stack.append((k, True))
        elif isinstance(node, list):
            stack.extend((v, False) for v in reversed(node))
        else:
            text = _scalar_text(node)
            if text is not None:
                every.append(text)
                (keys if is_key else values).append(text)
    return every, values, keys


def _joined_leaks(groups: tuple[list[str], ...], leaks: Callable[[str], bool],
                  secrets: tuple[str, ...] = ()) -> bool:
    """Секрет в склейке строк группы: в сыром виде или в закодированной форме.

    Вынесено отдельно, потому что одна и та же проверка нужна и внутри одного JSON-документа,
    и между строками NDJSON: токен можно разрезать на два соседних поля даже в разных записях.
    """
    for group in groups:
        if len(group) < 2:
            continue
        joined = "".join(group)
        if leaks(joined):
            return True
        if secrets and body_contains_secret(joined.encode("utf-8", "replace"), secrets):
            return True
    return False


def _tree_leaks(data: object, leaks: Callable[[str], bool],
                secrets: tuple[str, ...] = ()) -> bool:
    """Обход разобранного JSON: секрет в значении или ключе любой глубины.

    Кроме отдельных строк проверяются и их склейки в порядке документа: токен можно разрезать
    между двумя полями (`{"a":"1234:Aa1B","b":"b2Cc..."}`), и ни одна строка по отдельности
    секрета не содержит. Склеиваются все строки, только значения (ключи между частями
    не мешают) и только ключи. Склейки сверяются и по закодированным формам, если переданы secrets.
    """
    every, values, keys = _scalars_in_order(data)
    for node in every:
        if leaks(node):
            return True
    return _joined_leaks((every, values, keys), leaks, secrets)


def _parsed_leaks(text: str, leaks: Callable[[str], bool],
                  secrets: tuple[str, ...] = ()) -> bool:
    """True = блокировать. Не-JSON текст не блокируется: сырой текст уже проверен."""
    try:
        return _tree_leaks(json.loads(text, object_pairs_hook=_strict_object), leaks, secrets)
    except _DuplicateKey:
        return True
    except RecursionError:
        return True
    except ValueError:
        return False


def _lines_leaks(text: str, leaks: Callable[[str], bool],
                 secrets: tuple[str, ...] = ()) -> bool:
    """True = блокировать тело из нескольких JSON-строк (NDJSON и подобное).

    Каждая строка проверяется отдельно, но токен может быть разрезан между двумя записями
    (`{"a":"1234"}\n{"b":"5678"}`): склеиваются строки всех разобранных записей. Строки,
    которые не начинаются с `{`/`[`, пропускаются, как и раньше; такой текст блокируется
    только если он объявлен NDJSON.
    """
    every: list[str] = []
    values: list[str] = []
    keys: list[str] = []
    for raw_line in text.split("\n"):
        line = raw_line.strip()
        if line[:1] not in ("{", "["):
            continue
        if _json_too_deep(line):
            return True
        try:
            data = json.loads(line, object_pairs_hook=_strict_object)
        except (_DuplicateKey, RecursionError):
            return True
        except ValueError:
            continue
        if _tree_leaks(data, leaks, secrets):
            return True
        line_every, line_values, line_keys = _scalars_in_order(data)
        every.extend(line_every)
        values.extend(line_values)
        keys.extend(line_keys)
    return _joined_leaks((every, values, keys), leaks, secrets)


# Пробельные и нулевой ширины символы Unicode, которыми можно разрезать токен в тексте:
# NBSP, ZWSP, ZWNJ, ZWJ, разделители строк U+2028/U+2029, узкий неразрывный и т. п.
# Для поиска они убираются; тело для клиента не меняется. Это один проход в C по тексту.
_UNICODE_SPACES = str.maketrans("", "", "\u00a0\u1680\u180e\u2000\u2001\u2002\u2003"
                               "\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u200b"
                               "\u200c\u200d\u2028\u2029\u202f\u205f\u2060\u3000\ufeff")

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
    """Тело без пробельных символов (сырых и JSON-экранированных) или None.

    Base64 в API часто переносят по 60 или 76 знаков (GitHub Contents API, MIME), а в JSON
    перенос приходит как `\\n`: закодированный секрет оказывается разрезан. Тот же приём
    работает с пробелом, табом, `\\v` и `\\f` (`\\u000b`, `\\u000c` в JSON) вместо переносов.
    Для поиска они убираются; тело для клиента не меняется. Иголка не короче нескольких
    десятков знаков, поэтому склейка соседних слов ложных срабатываний практически не даёт.
    """
    if not any(mark in body for mark in (b"\n", b"\r", b" ", b"\t", b"\v", b"\f",
                                         b"\\n", b"\\r", b"\\t",
                                         b"\\u000b", b"\\u000c", b"\\u000B", b"\\u000C")):
        return None
    for escaped in (b"\\r", b"\\n", b"\\t", b"\\u000b", b"\\u000c",
                    b"\\u000B", b"\\u000C"):
        body = body.replace(escaped, b"")
    return body.translate(None, b"\r\n \t\v\f")


def _strip_unicode_spaces(text: str) -> str:
    """Убрать из текста пробельные и нулевой ширины символы Unicode (NBSP, ZWSP, U+2028 и др.).

    Токен, разрезанный таким символом внутри JSON-строки, не находится ни побайтово, ни
    склейкой полей. Нормализуется только текстовая копия для поиска; в ответ клиенту и в
    журнал эти символы не попадают. Цена — один проход `str.translate`: по замеру на 20 МБ
    фильтр медленнее прежнего в 1,4 раза (text/plain 0,08 → 0,11 с, JSON 0,70 → 0,98 с),
    на 1 МБ — меньше 0,1 с.
    """
    return text.translate(_UNICODE_SPACES)


def body_contains_secret(body: bytes, secrets: tuple[str, ...]) -> bool:
    """True, если в теле есть секрет в любой из поддерживаемых форм (в том числе с переносами)."""
    unwrapped = _unwrapped(body)
    for secret in secrets:
        for needle in secret_needles(secret):
            if needle in body or (unwrapped is not None and needle in unwrapped):
                return True
    return False


def _wide_forms(secret: str) -> tuple[bytes, ...]:
    """Секрет как UTF-16/32 (LE и BE). Подстрока ищется на любом смещении, BOM не нужен."""
    if not secret.isascii() or not secret:
        return ()
    raw = secret.encode("ascii")
    return (b"".join(bytes((c, 0)) for c in raw), b"".join(bytes((0, c)) for c in raw),
            b"".join(bytes((c, 0, 0, 0)) for c in raw), b"".join(bytes((0, 0, 0, c)) for c in raw))


def _looks_wide(body: bytes) -> bool:
    """Тело похоже на текст в UTF-16/32: заметная доля NUL-байтов на одной чётности позиций.

    Случайный двоичный файл даёт ~0,4 %, ASCII в UTF-16 — около 50 %, в UTF-32 — 75 %.
    """
    if len(body) < 8 or b"\x00" not in body:
        return False
    half = len(body) // 2
    return max(body[0::2].count(0), body[1::2].count(0)) * 32 >= half


def _entity_joined_leaks(text: str, secrets: tuple[str, ...],
                         leaks: Callable[[str], bool]) -> bool:
    """True = блокировать: сущность разрезана JSON-синтаксисом между двумя строками.

    `&#x31;` может попасть в две строки как `"...&"` и `"#x31;..."`, а `&#65;` — как
    `"&#6"` и `"5;..."`. Раскрывать по частям нельзя: `html.unescape` принимает и обрывок
    `&#6` за символ. Поэтому сначала разбирается документ, скаляры склеиваются в порядке
    документа и только потом раскрываются. Вызывается и для сырого текста, и для уже
    раскрытого (сущность могла получиться после первой раскодировки).
    """
    try:
        data = json.loads(text, object_pairs_hook=_strict_object)
    except (_DuplicateKey, RecursionError, ValueError):
        return False
    every, values, keys = _scalars_in_order(data)
    for group in (every, values, keys):
        if len(group) < 2:
            continue
        joined = html.unescape("".join(group))
        if (leaks(joined)
                or body_contains_secret(joined.encode("utf-8", "replace"), secrets)):
            return True
    return False


def _html_leaks(body: bytes, secrets: tuple[str, ...],
                leaks: Callable[[str], bool]) -> bool:
    """True = блокировать: числовые HTML-сущности (`&#x31;`, `&#49;`) скрывают секрет.

    Проверяется и само тело, и перекодированное из UTF-16/32: `&#` в широкой кодировке
    побайтового поиска не видно. После раскрытия тело снова разбирается как JSON, иначе
    секрет, разрезанный сущностями между двумя JSON-строками, остался бы незамеченным.
    """
    if b"&" not in body:
        return False  # без `&` нет и сущностей: не тратим второй проход по телу
    candidates = [body]
    unwrapped = _unwrapped(body)
    if unwrapped is not None:
        # `& # 4 9 ;`: сущность, разрезанная пробелом или переносом, видна только после склейки.
        candidates.append(unwrapped)
    for candidate in candidates:
        if b"&#" not in candidate:
            continue
        text = candidate.decode("utf-8", "replace")
        unescaped = _strip_unicode_spaces(html.unescape(text))
        if unescaped == text:
            continue
        encoded = unescaped.encode("utf-8", "replace")
        if (body_contains_secret(encoded, secrets) or leaks(unescaped)
                or _parsed_leaks(unescaped, leaks, secrets)
                or _entity_joined_leaks(text, secrets, leaks)
                or _entity_joined_leaks(unescaped, secrets, leaks)):
            return True
    return False


def _wide_variants(body: bytes) -> list[bytes]:
    """Тело, перекодированное из UTF-16/32 в UTF-8 (для закодированных форм секрета).

    Секрет в UTF-16/32 даёт чередование нулевых байтов, и побайтовый поиск его не видит
    (F2 аудита). Сырой секрет ищется напрямую (`_wide_forms`); перекодировка нужна для
    base64, hex и прочих форм и делается только для тел, похожих на широкую кодировку.
    errors="ignore": мусорные единицы не должны мешать найти секрет рядом.
    """
    if not _looks_wide(body):
        return []
    out = []
    for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
        for shift in (0, 1):  # без BOM кодировка может начинаться с нечётного смещения
            out.append(body[shift:].decode(codec, "ignore").encode("utf-8"))
    return out


def response_must_be_blocked(resp: UpstreamResponse, secrets: tuple[str, ...],
                             leaks: Callable[[str], bool]) -> bool:
    """True = ответ нужно заблокировать (содержит секрет или не поддаётся надёжной проверке)."""
    if body_contains_secret(resp.body, secrets):
        return True
    if b"\x00" in resp.body:
        for secret in secrets:
            if any(form in resp.body for form in _wide_forms(secret)):
                return True
    for alt in _wide_variants(resp.body):
        alt_text = _strip_unicode_spaces(alt.decode("utf-8", "replace"))
        if body_contains_secret(alt, secrets) or leaks(alt_text):
            return True
        if _html_leaks(alt, secrets, leaks):
            return True
    if _html_leaks(resp.body, secrets, leaks):
        # Числовые HTML-сущности (`&#x31;`, `&#49;`): секрет в них не виден побайтовому поиску.
        return True
    ct = (resp.content_type or "").lower()
    texty = "json" in ct or ct.startswith("text/") or not ct  # нет Content-Type: смотрим тело
    json_shaped = resp.body[:64].lstrip()[:1] in (b"{", b"[")
    if not texty and not json_shaped:
        # Двоичные типы (файлы) не разбираем: только побайтовая проверка выше. Но тело,
        # похожее на JSON, разбираем при любом Content-Type: иначе секрет, записанный
        # смесью символов и \\uXXXX, проходит под `application/octet-stream` (BK-02).
        return False
    text = _strip_unicode_spaces(resp.body.decode("utf-8", "replace"))
    if leaks(text):
        return True
    if not text.strip():
        return False  # пустое тело (204 и т. п.): скрывать нечего
    if "ndjson" in ct:
        # NDJSON: каждая строка обязана быть корректным JSON без утечки (fail closed, X-02).
        # Делим только по `\n`: splitlines() режет ещё на U+2028, \x85, \v и \f, а они
        # могут законно стоять внутри JSON-строки — запись развалилась бы на куски.
        every: list[str] = []
        values: list[str] = []
        keys: list[str] = []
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
            if _tree_leaks(data, leaks, secrets):
                return True
            line_every, line_values, line_keys = _scalars_in_order(data)
            every.extend(line_every)
            values.extend(line_values)
            keys.extend(line_keys)
        return _joined_leaks((every, values, keys), leaks, secrets)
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
        return _lines_leaks(text, leaks, secrets)
    return _tree_leaks(data, leaks, secrets)
