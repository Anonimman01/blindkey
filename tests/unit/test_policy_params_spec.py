"""B4: параметрические правила политики (docs/policy-params.md).

Раньше файл был пропущенной спецификацией; теперь это настоящие тесты: разбор правил,
семантика совпадения, строгость типов, порядок относительно подтверждения, причины отказа
и отсутствие значений в журнале.
"""
import json

import pytest
from test_pipeline import audit_text, call, make_env, make_req

from gatekeeper.cli.commands.add_client import _valid_rule
from gatekeeper.core.errors import PolicyError
from gatekeeper.server.policy import (
    Policy,
    is_json_content_type,
    literal,
    match_params,
    parse_rule,
)
from gatekeeper.store.approvals import Approvals
from gatekeeper.store.registry import Registry

BODY = b'{"chat_id":123,"text":"hi"}'


def set_allow(env, tmp_path, *rules):
    """Подменяет политику alice в реестре (IdentityStore перечитывает файл при изменении)."""
    reg = Registry(tmp_path / "clients.json")
    clients = reg.load()
    clients["alice"]["allow"] = list(rules)
    reg._save(clients)


def denied_reason(env):
    last = [line for line in audit_text(env).splitlines() if "deny_policy" in line][-1]
    return json.loads(last)["data"]["reason"]


# ---- разбор правил ----

def test_rule_without_parameters_keeps_the_old_semantics(tmp_path):
    """`POST:sendMessage` без `?` разрешает любой chat_id (совместимость)."""
    env = make_env(tmp_path)
    for chat in (1, 999, -100123):
        body = json.dumps({"chat_id": chat, "text": "hi"}).encode()
        assert call(env, make_req(env.fp, body=body))[0] == 200
    assert parse_rule("POST:sendMessage").params == ()
    assert Policy.from_strings(["POST:sendMessage"]).check("POST", "/sendMessage").constraints == ()


def test_rule_round_trips_through_str():
    text = 'POST:sendMessage?chat_id=123,-100456,@chan,"789"&parse_mode=HTML&silent=true'
    rule = parse_rule(text)
    assert str(rule) == text
    assert parse_rule(str(rule)) == rule


@pytest.mark.parametrize("bad", [
    "POST:sendMessage?",                       # пустой список параметров
    "POST:sendMessage?chat_id",                # нет значения
    "POST:sendMessage?chat_id=",               # пустое значение
    "POST:sendMessage?chat_id=1&chat_id=2",    # повтор ключа
    "POST:sendMessage?1bad=1",                 # имя параметра
    "POST:sendMessage?chat_id=1,,2",           # пустой элемент списка
    "POST:sendMessage?chat_id=1.5",            # дробь не выразима
    "POST:sendMessage?chat_id=null",           # null запрещён
    "POST:sendMessage?chat_id=[1]",            # массив запрещён
    "POST:sendMessage?chat_id={}",             # объект запрещён
    "POST:sendMessage?chat_id=%31",            # без процент-декодирования
    "POST:sendMessage?chat_id=007",            # ведущие нули
    "POST:sendMessage?chat_id=" + "9" * 19,    # больше 18 цифр
    "POST:sendMessage?text=a b",               # пробел вне кавычек
    "POST:send?Message?x=1",                   # второй ?
    "POST:sendMessage?" + "&".join(f"k{i}=1" for i in range(9)),  # больше 8 параметров
    "POST:sendMessage?chat_id=" + ",".join(str(i) for i in range(65)),  # больше 64 значений
])
def test_malformed_parameter_rules_are_rejected(bad):
    with pytest.raises(PolicyError):
        parse_rule(bad)
    assert not _valid_rule(bad)


def test_parameters_rule_on_get_is_a_configuration_error():
    """У GET нет тела: правило с параметрами на GET запрещено при выпуске пакета."""
    with pytest.raises(PolicyError):
        parse_rule("GET:getChat?chat_id=1")
    assert not _valid_rule("GET:getChat?chat_id=1")
    assert _valid_rule("POST:sendMessage?chat_id=1,2")


def test_broken_parameter_rule_makes_the_client_unavailable(tmp_path):
    """Битое правило в реестре = fail closed: клиент не опознаётся."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=")
    assert call(env, make_req(env.fp))[0] != 200 and not env.up.calls


# ---- совпадение ----

def test_rule_with_parameters_accepts_a_listed_value(tmp_path):
    """`POST:sendMessage?chat_id=123,456` разрешает 123 и 456."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123,456")
    for chat in (123, 456):
        body = json.dumps({"chat_id": chat, "text": "hi"}).encode()
        assert call(env, make_req(env.fp, body=body))[0] == 200
    assert len(env.up.calls) == 2


def test_rule_rejects_an_unlisted_value(tmp_path):
    """Значение вне списка — отказ deny_policy с reason=param_mismatch."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123,456")
    body = b'{"chat_id":789,"text":"hi"}'
    assert call(env, make_req(env.fp, body=body))[0] == 403
    assert not env.up.calls and denied_reason(env) == "param_mismatch:chat_id"


def test_rule_rejects_a_missing_parameter(tmp_path):
    """Параметра нет в теле — отказ с reason=param_missing."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    assert call(env, make_req(env.fp, body=b'{"text":"hi"}'))[0] == 403
    assert not env.up.calls and denied_reason(env) == "param_missing:chat_id"


def test_comparison_is_type_strict(tmp_path):
    """`chat_id=123` не совпадает с `"123"`: типы сравниваются строго."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    for body in (b'{"chat_id":"123"}', b'{"chat_id":123.0}', b'{"chat_id":true}',
                 b'{"chat_id":[123]}', b'{"chat_id":null}', b'{"chat_id":1e2}'):
        assert call(env, make_req(env.fp, body=body))[0] == 403
    assert not env.up.calls
    assert call(env, make_req(env.fp, body=b'{"chat_id":123}'))[0] == 200


def test_quoted_rule_value_matches_only_strings():
    rule = parse_rule('POST:x?id="123"&flag=true&mode=HTML')
    ok = {"id": "123", "flag": True, "mode": "HTML"}
    assert match_params((rule,), ok) is None
    assert match_params((rule,), {**ok, "id": 123}) == "param_mismatch:id"
    assert match_params((rule,), {**ok, "flag": 1}) == "param_mismatch:flag"
    assert match_params((rule,), {**ok, "flag": "true"}) == "param_mismatch:flag"
    assert match_params((rule,), {**ok, "mode": "html"}) == "param_mismatch:mode"


def test_bool_is_not_confused_with_one():
    rule = parse_rule("POST:x?n=1")
    assert match_params((rule,), {"n": 1}) is None
    assert match_params((rule,), {"n": True}) == "param_mismatch:n"
    flag = parse_rule("POST:x?n=true")
    assert match_params((flag,), {"n": 1}) == "param_mismatch:n"


def test_literal_is_none_for_values_a_rule_cannot_express():
    assert literal(1.5) is None and literal(None) is None and literal([1]) is None
    assert literal({"a": 1}) is None and literal(10**30) is None
    assert literal("a b") == '"a b"' and literal("123") == '"123"' and literal("1.5") == '"1.5"'
    assert literal("null") == '"null"' and literal("true") == '"true"'
    assert literal("a,b") is None and literal("a&b") is None  # разделители правила
    assert literal("a\nb") is None and literal('a"b') is None and literal("a\\b") is None


def test_several_rules_for_one_method_are_alternatives(tmp_path):
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=1", "POST:sendMessage?chat_id=2")
    assert call(env, make_req(env.fp, body=b'{"chat_id":1}'))[0] == 200
    assert call(env, make_req(env.fp, body=b'{"chat_id":2}'))[0] == 200
    assert call(env, make_req(env.fp, body=b'{"chat_id":3}'))[0] == 403
    assert len(env.up.calls) == 2


def test_an_open_rule_overrides_parameter_rules(tmp_path):
    """Правило без `?` на тот же METHOD:api снимает ограничение: это ослабление явное."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=1", "POST:sendMessage")
    assert call(env, make_req(env.fp, body=b'{"chat_id":999}'))[0] == 200


def test_all_parameters_of_a_rule_must_match():
    rule = parse_rule("POST:x?a=1&b=2")
    assert match_params((rule,), {"a": 1, "b": 2}) is None
    assert match_params((rule,), {"a": 1, "b": 3}) == "param_mismatch:b"
    assert match_params((rule,), {"a": 9, "b": 3}) == "param_mismatch:a,b"
    assert match_params((rule,), {"a": 1}) == "param_missing:b"


def test_extra_body_fields_are_not_restricted():
    """Правило ограничивает названные параметры; остальные поля (text, reply_markup) свободны."""
    rule = parse_rule("POST:x?a=1")
    assert match_params((rule,), {"a": 1, "text": "anything", "reply_markup": {"k": [1]}}) is None


def test_keys_differing_only_by_case_are_refused():
    """Upstream может склеивать ключи без учёта регистра: `Chat_ID` рядом с `chat_id` = отказ."""
    rule = parse_rule("POST:x?chat_id=1")
    assert match_params((rule,), {"chat_id": 1, "Chat_ID": 999}) == "param_ambiguous:chat_id"


# ---- тело и Content-Type ----

def test_non_json_body_is_rejected_when_the_rule_has_parameters(tmp_path):
    """Правило с параметрами и тело не JSON — отказ с reason=param_not_json, upstream не вызван."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    for body in (b"chat_id=123&text=hi", b"", b"not json", b"[123]", b'"x"', b"\xff\xfe",
                 b'{"chat_id":123,"chat_id":999}',      # дубль ключа
                 b'{"chat_id":NaN}'):
        assert call(env, make_req(env.fp, body=body))[0] == 403
        assert denied_reason(env) == "param_not_json"
    assert not env.up.calls


@pytest.mark.parametrize("content_type", [
    "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "text/plain", "",
    "application/json5", "application/json; charset=latin-1", "application/json; boundary=x",
])
def test_only_application_json_is_accepted_for_parameter_rules(tmp_path, content_type):
    """Content-Type не подписан: провайдер разобрал бы то же тело как форму и увидел бы другой
    chat_id. Поэтому правило с параметрами принимает только JSON."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    # JSON, который как форма даёт chat_id=999
    body = b'{"a":"x&chat_id=999&text=hi","chat_id":123}'
    req = make_req(env.fp, body=body)
    req.headers["content-type"] = content_type
    assert call(env, req)[0] == 403 and not env.up.calls
    assert denied_reason(env) == "param_not_json"


@pytest.mark.parametrize("raw,ok", [
    ("application/json", True), ("Application/JSON", True),
    ("application/json; charset=utf-8", True), ("application/json;charset=UTF-8", True),
    ("application/json; charset=latin-1", False), ("application/jsonx", False),
    ("application/x-www-form-urlencoded", False), ("", False), (None, False),
    ("application/json\x00", False), ("application/json; charset=utf-8; x=y", False),
    ("a" * 300, False),
])
def test_is_json_content_type(raw, ok):
    assert is_json_content_type(raw) is ok


def test_json_with_charset_passes(tmp_path):
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    req = make_req(env.fp, body=BODY)
    req.headers["content-type"] = "application/json; charset=utf-8"
    assert call(env, req)[0] == 200


def test_get_requests_without_a_body_are_unaffected(tmp_path):
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123", "GET:getMe")
    assert call(env, make_req(env.fp, method="GET", target="/getMe", body=b""))[0] == 200


# ---- порядок в конвейере и журнал ----

def test_param_denial_happens_before_approvals(tmp_path):
    """Отказ по параметрам не создаёт заявку и не расходует подтверждение оператора."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    st = Approvals(tmp_path / "approvals.json", 300)
    env.p.approvals, env.p.confirm_apis = st, frozenset({"sendMessage"})
    # Чужой chat_id: заявки быть не должно
    assert call(env, make_req(env.fp, body=b'{"chat_id":999,"text":"x"}'))[0] == 403
    assert st.list_items() == []
    assert "deny_confirm_required" not in audit_text(env)
    # Допустимый chat_id: заявка создаётся, одобряется, а чужой запрос её не тратит
    assert call(env, make_req(env.fp, body=BODY))[0] == 403
    (rid, _), = st.list_items()
    st.approve(rid)
    assert call(env, make_req(env.fp, body=b'{"chat_id":999,"text":"x"}'))[0] == 403
    assert call(env, make_req(env.fp, body=BODY))[0] == 200


def test_param_denial_does_not_spend_the_daily_budget(tmp_path):
    env = make_env(tmp_path, budget=1)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    assert call(env, make_req(env.fp, body=b'{"chat_id":999}'))[0] == 403
    assert call(env, make_req(env.fp, body=BODY))[0] == 200


def test_values_are_not_written_to_the_audit_log(tmp_path):
    """В журнал попадают только имена несовпавших параметров, не их значения."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    secret_value = "-100777888999"
    body = json.dumps({"chat_id": int(secret_value), "text": "top-secret-text"}).encode()
    assert call(env, make_req(env.fp, body=body))[0] == 403
    log = audit_text(env)
    assert secret_value not in log and "top-secret-text" not in log
    assert denied_reason(env) == "param_mismatch:chat_id"


def test_param_denials_count_toward_policy_events(tmp_path):
    """Это deny_policy: те же счётчики аномалий и автозаморозки, что у запрещённого метода."""
    env = make_env(tmp_path)
    set_allow(env, tmp_path, "POST:sendMessage?chat_id=123")
    call(env, make_req(env.fp, body=b'{"chat_id":1}'))
    assert '"type":"deny_policy"' in audit_text(env).replace(" ", "")
