import json

import pytest

from gatekeeper.cli.main import main
from gatekeeper.core.errors import AuditError
from gatekeeper.core.events import EventType
from gatekeeper.server.audit.anchor import (
    Anchor,
    append_anchor,
    load_anchors,
    parse_anchors,
    serialize_anchor,
)
from gatekeeper.server.audit.chain import AuditChain
from gatekeeper.server.audit.sink import FileSink
from gatekeeper.server.audit.verify import verify_file

H = "ab" * 32


@pytest.fixture
def paths(tmp_path):
    return tmp_path / "audit" / "audit.log", tmp_path / "audit" / "chain.head"


def make_chain(paths, n=5):
    log, head = paths
    chain = AuditChain(FileSink(log, head), clock=lambda: 1_700_000_000)
    for i in range(n):
        chain.append(EventType.REQUEST_OK, {"i": i})
    return chain


def anchor_at(paths, seq):
    lines = paths[0].read_bytes().split(b"\n")
    rec = json.loads(lines[seq])
    segment = json.loads(lines[0])["hash"]  # хеш записи seq=0: идентификатор сегмента
    return Anchor(seq, rec["hash"], 1_700_000_000, segment)


def rewrite_whole_log(paths, n):
    """Взломщик с правом записи: стирает журнал и chain.head и пишет свою цепочку."""
    paths[0].unlink()
    paths[1].unlink()
    chain = AuditChain(FileSink(*paths), clock=lambda: 1_700_000_001)
    for i in range(n):
        chain.append(EventType.REQUEST_OK, {"forged": i})


# --- формат ---

def test_serialize_parse_roundtrip():
    a = Anchor(7, H, 1_700_000_000, H)
    assert parse_anchors(serialize_anchor(a) + "\n") == [a]


def test_parse_skips_blank_lines_and_crlf():
    a, b = Anchor(1, H, 1, H), Anchor(2, H, 2, H)
    text = serialize_anchor(a) + "\r\n\r\n" + serialize_anchor(b) + "\r\n"
    assert parse_anchors(text) == [a, b]


@pytest.mark.parametrize("bad", [
    "",
    "\n\n",
    "not json",
    "[]",
    json.dumps({"seq": 1, "ts": 1}),
    json.dumps({"seq": 1, "ts": 1, "hash": H}),  # без segment — теперь обязателен
    json.dumps({"seq": 1, "ts": 1, "hash": H, "segment": H, "x": 1}),
    json.dumps({"seq": True, "ts": 1, "hash": H, "segment": H}),
    json.dumps({"seq": -1, "ts": 1, "hash": H, "segment": H}),
    json.dumps({"seq": 1, "ts": "1", "hash": H, "segment": H}),
    json.dumps({"seq": 1, "ts": 1, "hash": "AB" * 32, "segment": H}),
    json.dumps({"seq": 1, "ts": 1, "hash": "ab" * 31, "segment": H}),
    json.dumps({"seq": 1, "ts": 1, "hash": H, "segment": "AB" * 32}),
    json.dumps({"seq": 1, "ts": 1, "hash": H, "segment": "ab" * 31}),
])
def test_parse_rejects_bad_input(bad):
    with pytest.raises(AuditError):
        parse_anchors(bad)


def test_load_missing_file(tmp_path):
    with pytest.raises(AuditError):
        load_anchors(tmp_path / "nope.log")


def test_append_anchor_appends_lines(tmp_path):
    f = tmp_path / "anchors.log"
    append_anchor(f, Anchor(1, H, 1, H))
    append_anchor(f, Anchor(2, H, 2, H))
    assert [a.seq for a in load_anchors(f)] == [1, 2]


# --- сверка журнала ---

def test_matching_anchors_pass(paths):
    make_chain(paths, 5)
    res = verify_file(*paths, anchors=[anchor_at(paths, 2), anchor_at(paths, 4)])
    assert res.ok and res.anchors_checked == 2 and res.head_checked


def test_no_anchors_keeps_old_behaviour(paths):
    make_chain(paths, 3)
    res = verify_file(*paths)
    assert res.ok and res.anchors_checked == 0


def test_log_may_grow_after_anchor(paths):
    chain = make_chain(paths, 3)
    anchor = anchor_at(paths, 2)
    chain.append(EventType.REQUEST_OK, {"i": 3})
    assert verify_file(*paths, anchors=[anchor]).ok


def test_tail_removed_with_head_rewritten_is_caught(paths):
    make_chain(paths, 5)
    anchor = anchor_at(paths, 4)
    lines = paths[0].read_bytes().split(b"\n")[:-1]
    paths[0].write_bytes(b"\n".join(lines[:3]) + b"\n")
    rec = json.loads(lines[2])
    paths[1].write_text(f"2 {rec['hash']}\n", "ascii")
    # без якорей подмена не видна
    assert verify_file(*paths).ok
    res = verify_file(*paths, anchors=[anchor])
    assert not res.ok and "tail removed" in res.error


def test_full_rewrite_is_caught(paths):
    make_chain(paths, 5)
    anchor = anchor_at(paths, 4)
    rewrite_whole_log(paths, 6)
    assert verify_file(*paths).ok  # цепочка и head согласованы сами с собой
    # Полная перезапись — не ротация: архивов не появилось, якорю неоткуда найтись.
    res = verify_file(*paths, anchors=[anchor])
    assert not res.ok and "not found in any archive" in res.error


def test_anchor_for_empty_log_fails(paths):
    paths[0].parent.mkdir(parents=True)
    res = verify_file(*paths, anchors=[Anchor(0, H, 1, H)])
    assert not res.ok


# --- GHSA-xj8f-4vrj-j2qx: якорь, снятый до ротации ---

def test_anchor_from_before_rotation_is_found_in_the_archive(paths):
    """Основной PoC из отчёта: якорь действителен, сегмент после него поротирован —
    archive рядом есть, и `audit-verify --anchors` (БЕЗ --all-segments) больше не кричит
    ложную тревогу, а находит якорь в архиве."""
    log, head = paths
    chain = make_chain(paths, 3)
    anchor = anchor_at(paths, 2)  # якорь снят ДО ротации

    from gatekeeper.server.audit.rotate import rotate_audit_locked
    from gatekeeper.server.audit.sink import FileSink
    sink = FileSink(log, head)
    with sink.locked():
        rotate_audit_locked(sink, keep=10)
    chain = AuditChain(sink)  # переоткрыть: прежний chain держал старый inode/сегмент
    chain.append(EventType.REQUEST_OK, {"after": "rotation"})

    # Раньше: ложное «tail removed»/«rewritten», т.к. seq=2 в новом сегменте — другая запись.
    res = verify_file(log, head, anchors=[anchor])
    assert res.ok, res.error
    assert res.anchors_checked == 1


def test_anchor_from_before_rotation_fails_if_archive_pruned(paths):
    """Если архив с сегментом якоря удалён (ретеншен или сам взломщик) — якорь не находится,
    и это по-прежнему повод для тревоги, а не тихий пропуск."""
    log, head = paths
    make_chain(paths, 3)
    anchor = anchor_at(paths, 2)

    from gatekeeper.server.audit.rotate import rotate_audit_locked
    from gatekeeper.server.audit.sink import FileSink
    sink = FileSink(log, head)
    with sink.locked():
        rotate_audit_locked(sink, keep=10)
    # Архив физически убран (как при ретеншене keep=0, или рукой взломщика).
    for p in log.parent.iterdir():
        if p.name.startswith("audit.log.") and p not in (log, head):
            p.unlink()

    res = verify_file(log, head, anchors=[anchor])
    assert not res.ok and "not found in any archive" in res.error


# --- CLI ---

def run_cli(tmp_path, *argv):
    return main(["--config-dir", str(tmp_path / "etc"), "--data-dir", str(tmp_path), *argv])


def test_cli_anchor_then_verify(tmp_path, capsys):
    make_chain((tmp_path / "audit" / "audit.log", tmp_path / "audit" / "chain.head"), 4)
    out_file = tmp_path / "elsewhere" / "anchors.log"
    out_file.parent.mkdir()
    assert run_cli(tmp_path, "audit-anchor", "--out", str(out_file)) == 0
    printed = capsys.readouterr().out.strip()
    assert parse_anchors(printed)[0].seq == 3
    assert parse_anchors(out_file.read_text()) == parse_anchors(printed)
    assert run_cli(tmp_path, "audit-verify", "--anchors", str(out_file)) == 0
    assert "anchors checked: 1" in capsys.readouterr().out


def test_cli_verify_without_anchors_output_unchanged(tmp_path, capsys):
    make_chain((tmp_path / "audit" / "audit.log", tmp_path / "audit" / "chain.head"), 2)
    assert run_cli(tmp_path, "audit-verify") == 0
    assert capsys.readouterr().out.strip() == "OK: 2 records, head checked: True"


def test_cli_verify_detects_rewrite(tmp_path, capsys):
    p = (tmp_path / "audit" / "audit.log", tmp_path / "audit" / "chain.head")
    make_chain(p, 4)
    out_file = tmp_path / "anchors.log"
    assert run_cli(tmp_path, "audit-anchor", "--out", str(out_file)) == 0
    rewrite_whole_log(p, 4)
    capsys.readouterr()
    assert run_cli(tmp_path, "audit-verify", "--anchors", str(out_file)) == 2
    assert "not found in any archive" in capsys.readouterr().err


def test_cli_anchor_on_empty_log(tmp_path, capsys):
    assert run_cli(tmp_path, "audit-anchor") == 1
    assert "nothing to anchor" in capsys.readouterr().err


def test_cli_anchor_refuses_broken_chain(tmp_path, capsys):
    p = (tmp_path / "audit" / "audit.log", tmp_path / "audit" / "chain.head")
    make_chain(p, 3)
    lines = p[0].read_bytes().split(b"\n")[:-1]
    p[0].write_bytes(b"\n".join([lines[0], lines[2]]) + b"\n")
    out_file = tmp_path / "anchors.log"
    assert run_cli(tmp_path, "audit-anchor", "--out", str(out_file)) == 2
    assert not out_file.exists()


def test_cli_verify_bad_anchor_file(tmp_path, capsys):
    make_chain((tmp_path / "audit" / "audit.log", tmp_path / "audit" / "chain.head"), 2)
    bad = tmp_path / "anchors.log"
    bad.write_text("garbage\n")
    assert run_cli(tmp_path, "audit-verify", "--anchors", str(bad)) == 1
