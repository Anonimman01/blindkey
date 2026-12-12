"""Политика клиента: белый список «МЕТОД:путь» с необязательными параметрами.

Главное свойство (защита от SSRF): путь к upstream берётся из правила,
а не из запроса клиента. Запрос клиента только выбирает правило, причём
точным сравнением строк после строгой проверки символов.
Любая неясность = отказ.

Параметрические правила (`POST:sendMessage?chat_id=123,456`, docs/policy-params.md): правило
без `?` не смотрит на тело; правило с `?` требует JSON-тело, в котором каждый названный
параметр присутствует и равен одному из перечисленных значений (типы строгие).
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from gatekeeper.core.errors import PolicyError

ALLOWED_HTTP_METHODS = frozenset({"GET", "POST"})
MAX_RULE_LEN = 1024
MAX_RULE_PARAMS = 8
MAX_PARAM_VALUES = 64
_PARAM_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_INT_RE = re.compile(r"^-?(0|[1-9][0-9]{0,17})$")
# Строка без кавычек: буквы, цифры и знаки, нужные для @channel, parse_mode и подобного.
_BARE_RE = re.compile(r"^[A-Za-z0-9_@.:+-]{1,128}$")
# В кавычках: всё, кроме разделителей правила, кавычек, обратной косой и управляющих.
_QUOTED_RE = re.compile(r'^"([^"\\,&?=\x00-\x1f\x7f]{0,128})"$')
_MAX_INT = 10**18
# Токен, который выглядит как число или null, но не целое: без кавычек не принимается
# (1.5, 007, 1e3, null), чтобы «число» не стало молча строкой. Строку пишут в кавычках.
_NUMBERISH_RE = re.compile(r"^[-+.]?[0-9]|^(null|true|false)$", re.IGNORECASE)
# Имя метода API (Telegram: латиница и цифры, начинается с буквы).
_API_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_MAX_TARGET_LEN = 128


def is_valid_api_name(name: object) -> bool:
    return isinstance(name, str) and _API_NAME_RE.fullmatch(name) is not None


def literal(value: object) -> str | None:
    """Каноническая запись скаляра для сравнения (None = в правиле не выразим).

    Тип входит в запись: число 123 -> `123`, строка "123" -> `"123"`, true -> `true`,
    строка "true" -> `"true"`. Поэтому 123 и "123", 1 и true не совпадают, а bool не
    путается с int (в Python True == 1). Числа с дробью и экспонентой не выразимы.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value) if -_MAX_INT < value < _MAX_INT else None
    if isinstance(value, str):
        if _NUMBERISH_RE.match(value) is None and _BARE_RE.fullmatch(value):
            return value
        quoted = f'"{value}"'
        return quoted if _QUOTED_RE.fullmatch(quoted) else None
    return None


def _parse_value(token: str) -> str:
    """Одно значение из правила -> каноническая запись. PolicyError при любой странности."""
    if token in ("true", "false"):
        return token
    if _INT_RE.fullmatch(token):
        return token
    quoted = _QUOTED_RE.fullmatch(token)
    if quoted is not None:
        canonical = literal(quoted.group(1))
    elif _BARE_RE.fullmatch(token) and _NUMBERISH_RE.match(token) is None:
        canonical = literal(token)
    else:
        raise PolicyError("rule has invalid parameter value")
    if canonical is None:
        raise PolicyError("rule has invalid parameter value")
    return canonical


@dataclass(frozen=True)
class Rule:
    http_method: str
    api_name: str
    # ((имя, (допустимые значения в канонической записи)), ...); пусто = параметры не проверяются.
    params: tuple[tuple[str, tuple[str, ...]], ...] = ()

    def __str__(self) -> str:
        base = f"{self.http_method}:{self.api_name}"
        if not self.params:
            return base
        return base + "?" + "&".join(f"{k}={','.join(v)}" for k, v in self.params)


def _parse_params(query: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if not query:
        raise PolicyError("rule has an empty parameter list")
    out: list[tuple[str, tuple[str, ...]]] = []
    seen: set[str] = set()
    for part in query.split("&"):
        key, sep, raw = part.partition("=")
        if not sep or not _PARAM_KEY_RE.fullmatch(key):
            raise PolicyError("rule has an invalid parameter name")
        if key in seen:
            raise PolicyError("rule repeats a parameter")
        seen.add(key)
        tokens = raw.split(",")
        if len(tokens) > MAX_PARAM_VALUES:
            raise PolicyError("rule lists too many values")
        values = tuple(dict.fromkeys(_parse_value(t) for t in tokens))
        out.append((key, values))
    if len(out) > MAX_RULE_PARAMS:
        raise PolicyError("rule has too many parameters")
    return tuple(out)


def parse_rule(text: object) -> Rule:
    """Разбирает "POST:sendMessage" и "POST:sendMessage?chat_id=1,2". Строго; иначе PolicyError."""
    if not isinstance(text, str):
        raise PolicyError("rule must be a string")
    if len(text) > MAX_RULE_LEN:
        raise PolicyError("rule is too long")
    method, sep, rest = text.partition(":")
    if not sep or method not in ALLOWED_HTTP_METHODS:
        raise PolicyError("rule has unsupported method")
    name, has_query, query = rest.partition("?")
    if not _API_NAME_RE.fullmatch(name):
        raise PolicyError("rule has invalid api name")
    if not has_query:
        return Rule(method, name)
    if method != "POST":
        # У GET нет тела, а query в подписи и в target не допускается (см. Policy.check).
        raise PolicyError("parameter rules are allowed only for POST")
    return Rule(method, name, _parse_params(query))


def is_json_content_type(raw: object) -> bool:
    """`application/json` (регистр не важен), допустим только `charset=utf-8`."""
    if not isinstance(raw, str) or len(raw) > 200 or not raw.isascii() or not raw.isprintable():
        return False
    media, *params = (part.strip() for part in raw.split(";"))
    if media.lower() != "application/json":
        return False
    return all(p.lower() == "charset=utf-8" for p in params if p)


def match_params(rules: tuple[Rule, ...], obj: dict) -> str | None:
    """None = хотя бы одно правило выполнено; иначе причина отказа без значений параметров.

    Причина строится по первому правилу: `param_missing:a,b`, `param_ambiguous:a`,
    `param_mismatch:a`. Имена берутся из правила (их задал оператор), а не из запроса.
    """
    first: str | None = None
    for rule in rules:
        failures: list[tuple[str, str]] = []
        for key, allowed in rule.params:
            if key not in obj:
                failures.append(("param_missing", key))
            elif any(other != key and other.lower() == key.lower() for other in obj):
                # Парсер upstream может склеить ключи без учёта регистра: двусмысленность = отказ.
                failures.append(("param_ambiguous", key))
            elif literal(obj[key]) not in allowed:
                failures.append(("param_mismatch", key))
        if not failures:
            return None
        if first is None:
            kind = failures[0][0]
            first = kind + ":" + ",".join(k for t, k in failures if t == kind)
    return first or "param_mismatch"


@dataclass(frozen=True)
class PolicyDecision:
    rule: Rule
    # Единственное, что провайдер использует для сборки URL upstream.
    api_name: str
    # Правила с параметрами, из которых запрос обязан выполнить хотя бы одно; пусто = тело
    # не проверяется (есть правило без `?`).
    constraints: tuple[Rule, ...] = ()


class Policy:
    def __init__(self, rules: Iterable[Rule]):
        self._rules = frozenset(rules)
        # Индекс по (метод, имя). Имя сравнивается точно (с учётом регистра). Правил на один
        # METHOD:api может быть несколько (разные наборы параметров); без `?` оно перекрывает все.
        grouped: dict[tuple[str, str], list[Rule]] = {}
        for r in sorted(self._rules, key=str):
            grouped.setdefault((r.http_method, r.api_name), []).append(r)
        self._index = {k: tuple(v) for k, v in grouped.items()}

    @classmethod
    def from_strings(cls, rules: object) -> Policy:
        if not isinstance(rules, (list, tuple)):
            raise PolicyError("allow must be a list")
        return cls(parse_rule(r) for r in rules)

    @property
    def rules(self) -> frozenset[Rule]:
        return self._rules

    def check(self, http_method: object, target: object) -> PolicyDecision | None:
        """Возвращает решение, если запрос разрешён, иначе None.

        target: request-target как есть, ожидается "/<api_name>".
        Запрещено всё лишнее: query, фрагмент, процент-кодирование, точки,
        двойные слэши, вложенные пути, управляющие и не-ASCII символы.
        """
        if not isinstance(http_method, str) or not isinstance(target, str):
            return None
        if len(target) > _MAX_TARGET_LEN or not target.isascii():
            return None
        if not target.startswith("/"):
            return None
        name = target[1:]
        if not _API_NAME_RE.fullmatch(name):
            return None
        rules = self._index.get((http_method, name))
        if rules is None:
            return None
        open_rule = next((r for r in rules if not r.params), None)
        if open_rule is not None:
            return PolicyDecision(rule=open_rule, api_name=open_rule.api_name)
        return PolicyDecision(rule=rules[0], api_name=rules[0].api_name, constraints=rules)
