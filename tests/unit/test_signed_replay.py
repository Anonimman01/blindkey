"""PK-01: подписанное одобрение одноразово, даже если его импортируют ещё раз.

`consume()` и `reject()` убирали запись из approvals.json, но нигде не отмечали, что сам
подписанный документ уже использован. Пока жив `issued_at + ttl`, тот же файл принимался
повторно и снова разрешал то же действие.
"""
import contextlib
import json
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gatekeeper.store import approvals as approvals_mod
from gatekeeper.store.approvals import ApprovalError, Approvals, load_operator_key

BODY = b'{"chat_id":1,"text":"hi"}'
TTL = 300


class Clock:
    def __init__(self, t: int = 1_000_000) -> None:
        self.t = t

    def __call__(self) -> int:
        return self.t


def make_store(tmp_path, ttl: int = TTL):
    key = Ed25519PrivateKey.generate()
    pub = load_operator_key(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    clock = Clock()
    st = Approvals(tmp_path / "approvals.json", ttl, clock, require_signed=True,
                   operator_key=pub)
    return st, key, clock


def request(st):
    return st.request("alice", "POST", "sendMessage", BODY, "p", "1.2.3.4")


def consume(st) -> bool:
    return st.consume("alice", "POST", "sendMessage", BODY)


def test_import_consume_import_is_refused(tmp_path):
    st, key, _clock = make_store(tmp_path)
    doc = st.sign(request(st).id, key)

    st.import_signed(doc)
    assert consume(st) is True

    with pytest.raises(ApprovalError, match="already used"):
        st.import_signed(doc)


def test_import_reject_import_is_refused(tmp_path):
    st, key, _clock = make_store(tmp_path)
    rid = request(st).id
    doc = st.sign(rid, key)

    st.import_signed(doc)
    st.reject(rid)

    with pytest.raises(ApprovalError, match="already used"):
        st.import_signed(doc)


def test_the_whole_document_cannot_authorize_three_requests(tmp_path):
    """Прямой сценарий из отчёта: три импорта подряд не должны дать три выполнения."""
    st, key, _clock = make_store(tmp_path)
    doc = st.sign(request(st).id, key)

    allowed = 0
    for _ in range(3):
        with contextlib.suppress(ApprovalError):
            st.import_signed(doc)
        allowed += 1 if consume(st) else 0
    assert allowed == 1


def test_a_fresh_approval_for_the_same_request_is_accepted(tmp_path):
    """Переподписание с новым issued_at — другой документ, и он должен проходить."""
    st, key, clock = make_store(tmp_path)
    first = st.sign(request(st).id, key)
    st.import_signed(first)
    assert consume(st) is True

    clock.t += 5  # оператор подписывает заново
    second = st.sign(request(st).id, key)
    assert second["entry"]["signature"]["signature"] != first["entry"]["signature"]["signature"]
    st.import_signed(second)
    assert consume(st) is True

    with pytest.raises(ApprovalError, match="already used"):
        st.import_signed(first)


def test_expired_documents_leave_the_grave(tmp_path):
    """Могильник чистится вместе с истечением срока: старые отпечатки не копятся вечно."""
    st, key, clock = make_store(tmp_path)
    path = tmp_path / "approvals.json"
    doc = st.sign(request(st).id, key)
    st.import_signed(doc)
    assert consume(st) is True
    assert json.loads(path.read_text("utf-8")).get("used")

    clock.t += TTL + 1
    st.list_items()
    assert not json.loads(path.read_text("utf-8")).get("used")


def test_concurrent_import_and_consume_allow_exactly_one_execution(tmp_path):
    st, key, _clock = make_store(tmp_path)
    doc = st.sign(request(st).id, key)
    start = threading.Barrier(8)
    allowed: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        start.wait()
        with contextlib.suppress(ApprovalError):
            st.import_signed(doc)
        taken = consume(st)
        with lock:
            allowed.append(taken)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(allowed) == 1


def test_a_file_without_a_grave_is_read_as_before(tmp_path):
    """Старый approvals.json (без раздела использованных) читается без ошибок."""
    st, key, _clock = make_store(tmp_path)
    path = tmp_path / "approvals.json"
    rid = request(st).id
    doc = json.loads(path.read_text("utf-8"))
    doc.pop("used", None)  # файл старого формата
    path.write_text(json.dumps(doc), encoding="utf-8")

    assert [item[0] for item in st.list_items()] == [rid]
    st.approve_with_key(rid, key)
    assert consume(st) is True


def test_grave_overflow_refuses_instead_of_evicting(tmp_path):
    """Вытеснять живые отпечатки нельзя: это вернуло бы реплей. Отказ — да."""
    st, key, clock = make_store(tmp_path)
    path = tmp_path / "approvals.json"
    for _ in range(approvals_mod.MAX_PENDING * 2):
        doc = st.sign(request(st).id, key)
        st.import_signed(doc)
        assert consume(st) is True
        clock.t += 1
        st.list_items()  # чистка просроченных между итерациями

    used_before = json.loads(path.read_text("utf-8"))["used"]
    assert len(used_before) == approvals_mod.MAX_PENDING * 2

    doc = st.sign(request(st).id, key)
    with pytest.raises(ApprovalError, match="too many"):
        st.import_signed(doc)
    assert json.loads(path.read_text("utf-8"))["used"] == used_before
