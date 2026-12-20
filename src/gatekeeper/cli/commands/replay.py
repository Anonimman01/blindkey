"""gatekeeper replay: восстановить по журналу, что произошло с каждым запросом.

Ничего не отправляет и не выполняет повторно: это «воспроизведение» хронологии, а не
повтор трафика. Команда сначала проверяет цепочку хешей (журнал с нарушенной цепочкой
восстанавливать нельзя: записям нельзя верить), затем группирует записи по `rid` — тот же
идентификатор клиент видит в заголовке `X-Request-Id` — и для каждого запроса даёт итог:

  executed       действие на upstream выполнено (`request_ok`);
  executed-held  выполнено, но ответ клиенту не выдан (фильтр секретов или пломба ответа);
  aborted        намерение записано, но действие НЕ выполнено (`request_aborted`);
  upstream-error намерение записано, но обращение к провайдеру завершилось ошибкой
                 (`upstream_error`): итог записан, причина указана в скобках;
  intent-only    намерение есть, итога нет: исход неизвестен (сбой между записями) —
                 именно эти запросы оператор должен проверить на стороне провайдера;
  not-sent       пломба или пин не сошлись, пакет не ушёл провайдеру;
  denied         отказ до обращения к upstream.

Фильтры: --rid, --client, --type, --since/--until (unix-секунды или ISO 8601 UTC),
--all-segments (учитывать ротированные сегменты). С --json вывод одним документом.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from gatekeeper import __version__
from gatekeeper.cli import output
from gatekeeper.server.audit.rotate import _archives
from gatekeeper.server.audit.sink import FileSink
from gatekeeper.server.audit.verify import verify_all_segments, verify_file
from gatekeeper.store.layout import Layout

_HELD = frozenset({"response_secret_blocked", "response_seal_violation",
                   "response_budget_exceeded"})
_NOT_SENT = frozenset({"egress_seal_violation", "egress_pin_mismatch"})
_MAX_SHOWN = 200


def parse_time(text: str) -> int:
    """Секунды Unix или ISO 8601 (без зоны = UTC)."""
    if text.isascii() and text.isdigit():
        return int(text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"cannot parse time {text!r} (use unix seconds or ISO 8601)") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp())


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_records(paths: list[Path]) -> list[dict]:
    """Записи по порядку; строки уже проверены цепочкой, пропущенных нет."""
    out: list[dict] = []
    for path in paths:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        for line in raw.split(b"\n"):
            if line.strip():
                out.append(json.loads(line))
    return out


def _outcome(events: list[dict]) -> tuple[str, str]:
    types = {e["type"] for e in events}
    if "request_ok" in types or "request_unlogged" in types:
        return "executed", ""
    if types & _HELD:
        return "executed-held", sorted(types & _HELD)[0]
    if "request_aborted" in types:
        reason = next((e["data"].get("reason", "") for e in events
                       if e["type"] == "request_aborted"), "")
        return "aborted", str(reason)
    if types & _NOT_SENT:
        return "not-sent", sorted(types & _NOT_SENT)[0]
    if "upstream_error" in types:
        reason = next((e["data"].get("reason", "") for e in events
                       if e["type"] == "upstream_error"), "")
        return "upstream-error", str(reason)
    if "request_intent" in types:
        return "intent-only", "no result recorded: check the provider side"
    for e in events:
        if e["type"].startswith("deny_"):
            return "denied", f"{e['type']}: {e['data'].get('reason', '')}"
    return "other", sorted(types)[0] if types else ""


def build_timelines(records: list[dict]) -> tuple[list[dict], list[dict]]:
    """(запросы по rid в порядке первого события, события без rid)."""
    groups: dict[str, list[dict]] = {}
    loose: list[dict] = []
    for rec in records:
        rid = rec["data"].get("rid")
        if isinstance(rid, str) and rid:
            groups.setdefault(rid, []).append(rec)
        else:
            loose.append(rec)
    out: list[dict] = []
    for rid, events in groups.items():
        outcome, detail = _outcome(events)
        first = events[0]["data"]
        intent = next((e["data"] for e in events if e["type"] == "request_intent"), first)
        out.append({
            "rid": rid, "outcome": outcome, "detail": detail,
            "client": intent.get("client") or first.get("client"),
            "api": intent.get("api"), "provider": intent.get("provider"),
            "ip": intent.get("ip") or first.get("ip"),
            "start": events[0]["ts"], "end": events[-1]["ts"],
            "seal": intent.get("seal"),
            "resp_seal": next((e["data"].get("resp_seal") for e in events
                               if e["type"] == "request_ok"), None),
            "events": [{"seq": e["seq"], "ts": e["ts"], "type": e["type"], "sev": e["sev"],
                        "data": e["data"]} for e in events],
        })
    return out, loose


def _select(records: list[dict], args) -> list[dict]:
    since = parse_time(args.since) if args.since else None
    until = parse_time(args.until) if args.until else None
    out = []
    for rec in records:
        if since is not None and rec["ts"] < since:
            continue
        if until is not None and rec["ts"] > until:
            continue
        if args.type and rec["type"] != args.type:
            continue
        if args.client and rec["data"].get("client") != args.client:
            continue
        if args.rid and rec["data"].get("rid") != args.rid:
            continue
        out.append(rec)
    return out


def _verify(layout: Layout, all_segments: bool) -> tuple[bool, str, list[Path]]:
    sink = FileSink(layout.audit_log)
    if all_segments:
        segments = verify_all_segments(layout.audit_log)
        for seg in segments:
            if not seg.result.ok:
                return False, f"{seg.segment}: {seg.result.error}", []
        paths = [p for _ts, p in _archives(sink)] + [sink.path]
        return True, "", paths
    res = verify_file(sink.path, sink.head_path)
    if not res.ok:
        return False, f"{res.error} (line {res.line_no})", []
    return True, "", [sink.path]


def run(args, layout: Layout) -> int:
    ok, error, paths = _verify(layout, bool(args.all_segments))
    if not ok:
        output.error(f"audit chain BROKEN: {error}; refusing to replay a journal that "
                     "cannot be trusted (see `gatekeeper audit-verify`, `audit-repair`)")
        return 2
    try:
        records = _select(read_records(paths), args)
    except ValueError as exc:
        output.error(str(exc))
        return 1
    timelines, loose = build_timelines(records)
    if args.json:
        output.print_json({"command": "replay", "version": __version__, "verified": True,
                           "records": len(records), "requests": timelines,
                           "unattributed_events": [
                               {"seq": e["seq"], "ts": e["ts"], "type": e["type"],
                                "sev": e["sev"], "data": e["data"]} for e in loose]})
        return 0
    output.info(f"journal verified: {len(records)} record(s) selected, "
                f"{len(timelines)} request(s), {len(loose)} event(s) without rid")
    shown = timelines if args.rid else timelines[-_MAX_SHOWN:]
    if len(shown) < len(timelines):
        output.info(f"showing the last {_MAX_SHOWN} of {len(timelines)} requests "
                    "(narrow with --since/--client/--rid)")
    for t in shown:
        who = f"{t['client'] or '-'} {t['api'] or '-'}@{t['provider'] or '-'}"
        extra = f" ({t['detail']})" if t["detail"] else ""
        output.info(f"{_iso(t['start'])}  {t['rid']}  {t['outcome']:<13} {who}{extra}")
        if args.rid:
            for e in t["events"]:
                output.info(f"    seq {e['seq']:<6} {e['type']:<26} {e['sev']:<7} "
                            f"{json.dumps(e['data'], sort_keys=True, ensure_ascii=True)}")
    risky = [t for t in timelines if t["outcome"] == "intent-only"]
    if risky:
        output.warn(f"{len(risky)} request(s) have an intent but no recorded result "
                    "(executed state unknown): " + ", ".join(t["rid"] for t in risky[:10]))
    upstream_errors = [t for t in timelines if t["outcome"] == "upstream-error"]
    if upstream_errors:
        output.info(f"{len(upstream_errors)} request(s) ended with upstream_error "
                    "(result recorded): "
                    + ", ".join(t["rid"] for t in upstream_errors[:10]))
    if loose and not args.rid:
        output.info(f"{len(loose)} event(s) without rid (startup, client management, alerts): "
                    "use --json to list them")
    return 0
