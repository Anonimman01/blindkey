"""PK-07: общая очередь подтверждений делится честно между клиентами.

Раньше заполненная очередь просто отказывала всем новым заявкам, поэтому несколько
скомпрометированных клиентов могли навсегда заблокировать подтверждения остальным.
Теперь при полной очереди вытесняется самая старая pending-заявка клиента, который держит
больше своей доли; одобренные оператором заявки не вытесняются никогда.
"""
from collections import Counter

from test_pipeline import audit_text, call, make_env, make_req

from gatekeeper.core.events import EventType, Severity
from gatekeeper.store.approvals import MAX_PENDING, MAX_PER_CLIENT, Approvals, RequestResult


class Clock:
    def __init__(self) -> None:
        self.t = 1_000_000

    def __call__(self) -> int:
        return self.t


def _fill_shared_queue(st) -> None:
    """Пять клиентов занимают очередь целиком: 5 × MAX_PER_CLIENT = MAX_PENDING."""
    assert 5 * MAX_PER_CLIENT == MAX_PENDING
    for client in range(5):
        for i in range(MAX_PER_CLIENT):
            result = st.request(f"client{client}", "POST", "sendMessage",
                                f"{client}:{i}".encode(), "preview", "203.0.113.7")
            assert result.state == "new"


def test_full_queue_makes_room_for_a_new_client(tmp_path):
    st = Approvals(tmp_path / "approvals.json", 300, Clock())
    _fill_shared_queue(st)
    assert len(st.list_items()) == MAX_PENDING

    result = st.request("legit", "POST", "sendMessage", b"legit", "preview", "203.0.113.8")
    assert result.state == "new"
    assert result.evicted in {f"client{i}" for i in range(5)}

    items = st.list_items()
    assert len(items) == MAX_PENDING  # одна вытеснена, одна добавлена
    counts = Counter(entry["client"] for _rid, entry in items)
    assert counts["legit"] == 1
    assert counts[result.evicted] == MAX_PER_CLIENT - 1


def test_approved_requests_are_never_evicted(tmp_path):
    st = Approvals(tmp_path / "approvals.json", 300, Clock())
    _fill_shared_queue(st)
    approved: set[str] = set()
    for rid, entry in st.list_items():
        if entry["client"] in approved:
            continue
        st.approve(rid)
        approved.add(entry["client"])
        if len(approved) == 5:
            break
    assert len(approved) == 5
    result = st.request("legit", "POST", "sendMessage", b"legit", "preview", "203.0.113.8")
    assert result.state == "new"
    statuses = Counter(entry["status"] for _rid, entry in st.list_items())
    assert statuses["approved"] == 5


def test_queue_of_only_approvals_refuses_new_requests(tmp_path):
    st = Approvals(tmp_path / "approvals.json", 300, Clock())
    _fill_shared_queue(st)
    for rid, _entry in st.list_items():
        st.approve(rid)
    result = st.request("legit", "POST", "sendMessage", b"legit", "preview", "203.0.113.8")
    assert result.state == "full" and result.evicted is None
    assert len(st.list_items()) == MAX_PENDING


def test_per_client_limit_is_unchanged(tmp_path):
    st = Approvals(tmp_path / "approvals.json", 300, Clock())
    for i in range(MAX_PER_CLIENT):
        assert st.request("alice", "POST", "sendMessage", str(i).encode(),
                          "preview", "203.0.113.7").state == "new"
    result = st.request("alice", "POST", "sendMessage", b"one-more", "preview", "203.0.113.7")
    assert result.state == "full"
    # Другой клиент при неполной общей очереди по-прежнему проходит.
    assert st.request("bob", "POST", "sendMessage", b"bob", "preview", "203.0.113.8").state == "new"


def test_pipeline_records_eviction_in_the_journal(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    env.p.approvals = Approvals(tmp_path / "approvals.json", 300)
    env.p.confirm_apis = frozenset({"sendMessage"})
    rid = "a" * 12
    monkeypatch.setattr(
        env.p.approvals, "request",
        lambda *a, **kw: RequestResult("new", rid, evicted="victim"))
    assert call(env, make_req(env.fp))[0] == 403
    log = audit_text(env)
    assert EventType.CONFIRM_QUEUE_EVICTED.value in log
    assert "victim" in log


def test_alert_gate_carries_suppressed_count():
    """PK-04: подавленные ALERT не теряются — их число идёт в следующее событие."""
    from gatekeeper.server.pipeline import _AlertGate

    gate = _AlertGate()
    now = [1000.0]
    gate._per_key._clock = lambda: now[0]
    gate._global._clock = lambda: now[0]
    for _ in range(50):
        assert gate.take("deny:alice") == 0
    assert gate.take("deny:alice") is None
    assert gate.take("deny:alice") is None
    now[0] += 0.2  # 20/с → в бакете снова есть токены
    assert gate.take("deny:alice") == 2


def test_pipeline_alert_gate_counts_suppressed(tmp_path, monkeypatch):
    """PK-04: конвейер действительно применяет ограничитель к ALERT-событиям."""
    import asyncio

    import gatekeeper.server.pipeline as pipeline_mod

    monkeypatch.setattr(pipeline_mod, "_ALERT_PER_KEY_BURST", 3)
    monkeypatch.setattr(pipeline_mod, "_ALERT_GLOBAL_BURST", 10)
    env = make_env(tmp_path)
    gate = pipeline_mod._AlertGate()     gate._per_key._clock = lambda: 1000.0     gate._global._clock = lambda: 1000.0     env.p._alerts = gate
    for _ in range(6):
        asyncio.run(env.p._deny(EventType.DECOY_TRIGGERED, 403, "flood", "203.0.113.9",
                                client="alice", sev=Severity.ALERT))
    lines = [line for line in audit_text(env).splitlines() if "decoy_triggered" in line]
    assert len(lines) == 3  # запас исчерпан, дальше только счётчик


def test_approval_still_works_after_eviction(tmp_path):
    st = Approvals(tmp_path / "approvals.json", 300, Clock())
    _fill_shared_queue(st)
    result = st.request("legit", "POST", "sendMessage", b"legit", "preview", "203.0.113.8")
    assert result.state == "new"
    assert st.approve(result.id)["status"] == "approved"
    assert st.request("legit", "POST", "sendMessage", b"legit",
                      "preview", "203.0.113.8").state == "approved"
