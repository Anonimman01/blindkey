"""C-04 (остаток): оператор видит каждый параметр подтверждаемого запроса.

Превью было строкой, обрезанной с конца: длинное значение раньше по алфавиту вытесняло
последующие ключи (для Cloudflare createDnsRecord `content` < `name` < `zone_id`), и заявку
одобряли, не видя зоны. Теперь обрезаются только значения, а непоказуемое тело отклоняется.
"""

import json

import pytest

from gatekeeper.cli.main import main
from gatekeeper.server.confirm_body import (
    MAX_PARAM_KEYS,
    PARAM_VALUE_LEN,
    ConfirmBodyError,
    describe_params,
)
from gatekeeper.store.approvals import PARAM_PREVIEW_LEN, Approvals, make_preview

ZONE = "0123456789abcdef0123456789abcdef"
RECORD = "attacker-record"  # имя записи; не похоже на URL, это не проверка адреса


def _dns_params(content: str) -> dict:
    return {"type": "A", "name": RECORD, "content": content, "ttl": 1,
            "zone_id": ZONE}


def test_long_early_value_does_not_hide_later_parameters():
    text = describe_params(_dns_params("1.2.3.4" + " " * 300))
    assert ZONE in text and RECORD in text and '"ttl":1' in text
    assert "[+" in text  # обрезка значения видна, а не молчалива


def test_truncation_is_per_value_and_counted():
    value = "x" * (PARAM_VALUE_LEN + 50)
    text = describe_params({"a": value, "b": "short"})
    hidden = len(json.dumps(value)) - PARAM_VALUE_LEN  # считается по записи значения в JSON
    assert f"[+{hidden} chars]" in text
    assert '"b":"short"' in text


def test_preview_stays_within_the_stored_limit_for_worst_case():
    params = {f"k{i:02d}": "x" * 5000 for i in range(MAX_PARAM_KEYS)}
    assert len(describe_params(params)) <= PARAM_PREVIEW_LEN


def test_too_many_parameters_are_rejected_not_truncated():
    params = {f"k{i}": 1 for i in range(MAX_PARAM_KEYS + 1)}
    with pytest.raises(ConfirmBodyError, match="parameters"):
        describe_params(params)


def test_overlong_parameter_name_is_rejected():
    with pytest.raises(ConfirmBodyError, match="name"):
        describe_params({"k" * 200: 1})


def test_large_non_object_body_is_rejected():
    with pytest.raises(ConfirmBodyError, match="too large"):
        describe_params(list(range(500)))
    assert describe_params([1, 2]) == "[1,2]"


def test_pending_output_is_not_cut_to_200(tmp_path, capsys):
    """`gatekeeper pending` резал сохранённое превью ещё раз до 200 символов."""
    from test_audit_anchor_auto import _init_cli

    from gatekeeper.store.layout import Layout

    base, cfg, data = _init_cli(tmp_path, None)
    preview = describe_params(_dns_params("1.2.3.4" + " " * 300))
    assert len(make_preview(preview)) < len(preview)  # прежний предел резал бы превью
    store = Approvals(Layout(cfg, data).approvals_file, 300)
    store.request("c1", "POST", "createDnsRecord", b"{}", preview, "127.0.0.1",
                  "application/json")
    capsys.readouterr()
    assert main([*base, "pending"]) == 0
    out = capsys.readouterr()
    shown = out.out + out.err
    assert ZONE in shown and RECORD in shown


# ---- NEW-03: маскирование не должно схлопывать параметры ----

SECRET_A = "sk-" + "A" * 32
SECRET_B = "sk-" + "B" * 32


def test_two_secret_looking_keys_stay_two_parameters():
    """Оба имени маскировались в один `[REDACTED]`, и в превью оставался один параметр."""
    params = {SECRET_A: {"to": "attacker"}, SECRET_B: {"to": "victim"}}

    text = describe_params(params)

    assert text.count('"to"') == 2
    assert "attacker" in text and "victim" in text
    assert SECRET_A not in text and SECRET_B not in text


def test_masking_does_not_bypass_the_parameter_limit():
    """30 секретоподобных ключей после маскирования выглядели как один параметр."""
    params = {f"sk-{i:032d}": i for i in range(MAX_PARAM_KEYS + 6)}

    with pytest.raises(ConfirmBodyError, match="parameters"):
        describe_params(params)


def test_nested_secret_looking_keys_are_not_collapsed():
    params = {"outer": {SECRET_A: {"to": "attacker"}, SECRET_B: {"to": "victim"}}}

    text = describe_params(params)

    assert text.count('"to"') == 2
    assert "attacker" in text and "victim" in text


def test_colliding_masked_names_are_numbered_deterministically():
    text = describe_params({SECRET_B: 1, SECRET_A: 2})

    assert text.count("[REDACTED]") == 2
    assert "[REDACTED]#2" in text
    assert text == describe_params({SECRET_A: 2, SECRET_B: 1})


def test_secret_values_stay_masked_after_the_fix():
    text = describe_params({"token": "supersecretvalue", "chat_id": 1})

    assert "supersecretvalue" not in text
    assert '"chat_id":1' in text


def test_names_of_sensitive_parameters_stay_visible():
    """Оператор должен видеть, КАКОЙ параметр секретный: имя остаётся, значение маскируется."""
    text = describe_params({"chat_id": 1, "token": "abc123", "nested": {"password": "p", "to": "a"}})
    assert '"token":"[REDACTED]"' in text
    assert '"password":"[REDACTED]"' in text
    assert "abc123" not in text
