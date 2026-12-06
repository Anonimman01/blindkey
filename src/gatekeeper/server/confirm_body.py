"""Параметры запроса для подтверждения оператором (C-04).

Раньше оператор видел первые ~200 символов тела (источник — первые 2 КБ), а тело может быть
до `max_body_bytes` (1 МБ). Клиент мог дописать в хвост повторяющийся ключ JSON, и Telegram
применял последнее значение (в аудите воспроизведено на `user_id`).

Поэтому для методов из `[confirm]` тело разбирается как строгое JSON:
* дубли ключей (на любой глубине) — отказ;
* `NaN`, `Infinity`, не-UTF-8 и не-JSON — отказ;
* оператору показываются сами параметры, а не сырой префикс тела.

Так подтверждается ровно то, что уйдёт upstream. Минус: подтверждаемые методы должны
передавать тело в JSON, а не form/multipart.
"""
from __future__ import annotations

import json

from gatekeeper.core.errors import GatekeeperError
from gatekeeper.core.redact import MASK, is_sensitive_key, redact_text
from gatekeeper.server.providers.jsonscan import MAX_JSON_DEPTH
from gatekeeper.store.approvals import PARAM_PREVIEW_LEN, make_preview

# Оператор должен видеть КАЖДЫЙ параметр запроса. Раньше превью было одной строкой, обрезанной
# с конца: длинное значение раньше по алфавиту (`content`) вытесняло `name` и `zone_id`, и
# заявку одобряли, не видя, куда она направлена. Теперь обрезаются только значения, по
# отдельности и с пометкой, а тело, которое нельзя показать целиком по ключам, отклоняется.
PARAM_VALUE_LEN = 120       # символов одного значения в превью
MAX_PARAM_KEYS = 24         # параметров верхнего уровня
MAX_PARAM_KEY_LEN = 80      # длина JSON-записи имени параметра
NONOBJECT_LEN = 400         # тело-не-объект (массив, число) показывается целиком или отклоняется


class ConfirmBodyError(GatekeeperError):
    """Тело подтверждаемого метода нельзя безопасно показать оператору."""


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise ConfirmBodyError(f"duplicate JSON key: {key[:40]}")
        seen.add(key)
    return dict(pairs)


def _reject_constant(name: str) -> object:
    raise ConfirmBodyError(f"JSON constant is not allowed: {name}")


def _check_depth(root: object, limit: int = MAX_JSON_DEPTH) -> None:
    """Явная проверка глубины: json.loads разбирает массивы без рекурсии."""
    stack: list[tuple[object, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            raise ConfirmBodyError(f"confirm body is nested deeper than {limit}")
        if isinstance(node, dict):
            stack.extend((value, depth + 1) for value in node.values())
        elif isinstance(node, list):
            stack.extend((value, depth + 1) for value in node)


def parse_confirm_params(body: bytes) -> object | None:
    """Разобрать тело подтверждаемого метода. None = параметров нет."""
    if not body.strip():
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfirmBodyError("confirm body must be UTF-8 JSON") from None
    try:
        params = json.loads(text, object_pairs_hook=_no_duplicate_keys,
                            parse_constant=_reject_constant)
    except ConfirmBodyError:
        raise
    except RecursionError:
        raise ConfirmBodyError("confirm body is nested too deeply") from None
    except ValueError:
        raise ConfirmBodyError("confirm body must be valid JSON") from None
    _check_depth(params)
    return params


def _clip_value(text: str) -> str:
    """Значение для оператора: безопасные символы, обрезка с явным счётчиком скрытого."""
    shown = make_preview(text, PARAM_VALUE_LEN)
    if len(text) > PARAM_VALUE_LEN:
        shown += f"[+{len(text) - PARAM_VALUE_LEN} chars]"
    return shown


def _is_empty(value: object) -> bool:
    """Пустое значение секретом не считается: имя такого параметра остаётся читаемым."""
    return value is None or value == "" or value == [] or value == {}


def _masked(obj: object, secrets: tuple = ()) -> object:
    """Копия с замаскированными секретами, в которой число ключей не уменьшается.

    `redact_obj` (общий с журналом) переписывает имена ключей: два секретоподобных имени
    сливались в один `[REDACTED]`, и оператор видел меньше параметров, чем уйдёт upstream
    (NEW-03, доработка GHSA-9v7q). Здесь при коллизии к имени добавляется суффикс `#2`, `#3`;
    порядок суффиксов задают отсортированные исходные имена, поэтому превью детерминировано.
    Вложенные объекты обрабатываются так же: коллизия внутри значения ничего не скрывает.
    """
    if isinstance(obj, dict):
        used: set[str] = set()
        out: dict[str, object] = {}
        for key in sorted(obj, key=str):
            name = key if isinstance(key, str) else str(key)
            value = obj[key]
            sensitive = is_sensitive_key(name) and not _is_empty(value)
            base = redact_text(name, secrets)  # имя секретного параметра оператору видно
            label, n = base, 1
            while label in used:  # `[REDACTED]`, `[REDACTED]#2`, ...
                n += 1
                label = f"{base}#{n}"
            used.add(label)
            out[label] = MASK if sensitive else _masked(value, secrets)
        return out
    if isinstance(obj, list):
        return [_masked(item, secrets) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj, secrets)
    if isinstance(obj, (bytes, bytearray)):
        return redact_text(bytes(obj).decode("latin-1"), secrets)
    return obj


def describe_params(params: object | None, secrets: tuple = ()) -> str:
    """Одна строка с параметрами для оператора: секреты замаскированы, управляющие — '?'.

    Каждый параметр верхнего уровня присутствует в строке всегда; длинное значение
    обрезается отдельно и помечается `[+N chars]`. Если параметры нельзя показать
    так (слишком много или слишком длинные имена, большое тело не-объект), бросается
    ConfirmBodyError: запрос отклоняется, а не одобряется вслепую.
    Границы проверяются по исходным ключам, до маскирования: иначе переименование ключей
    обходило бы лимиты (NEW-03).
    """
    if params is None:
        return "(no parameters)"
    try:
        def dump(obj: object) -> str:
            return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                              separators=(",", ":"), allow_nan=False)

        if not isinstance(params, dict):
            text = dump(_masked(params, secrets))
            if len(text) > NONOBJECT_LEN:
                raise ConfirmBodyError("confirm body is too large to show the operator")
            return make_preview(text, NONOBJECT_LEN)
        if len(params) > MAX_PARAM_KEYS:
            raise ConfirmBodyError(f"confirm body has more than {MAX_PARAM_KEYS} parameters")
        for key in params:
            if len(dump(key)) > MAX_PARAM_KEY_LEN:
                raise ConfirmBodyError("confirm body has a parameter name that is too long")
        safe = _masked(params, secrets)
        assert isinstance(safe, dict)
        items = []
        for key in sorted(safe):
            items.append(f"{make_preview(dump(key), MAX_PARAM_KEY_LEN)}:"
                         f"{_clip_value(dump(safe[key]))}")
    except (TypeError, ValueError, RecursionError):
        return "(parameters are not representable as JSON)"
    text = "{" + ",".join(items) + "}"
    if len(text) > PARAM_PREVIEW_LEN:  # границы выше это исключают; страховка от правок
        raise ConfirmBodyError("confirm body is too large to show the operator")
    return text
