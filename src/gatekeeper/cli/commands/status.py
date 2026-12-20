"""gatekeeper status: сводка для оператора (клиенты, журнал, сертификат, состояние)."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from gatekeeper import __version__
from gatekeeper.cli import output
from gatekeeper.core.errors import GatekeeperError
from gatekeeper.pki import ca
from gatekeeper.server.audit.anchor import load_anchors
from gatekeeper.server.audit.rotate import _archives
from gatekeeper.server.audit.sink import FileSink
from gatekeeper.server.audit.verify import VerifyResult, _peek_first_hash, verify_file, verify_lines
from gatekeeper.server.config import load_config
from gatekeeper.server.identity import _parse_entry
from gatekeeper.server.state import load_frozen_clients
from gatekeeper.store.layout import Layout
from gatekeeper.store.registry import Registry, RegistryLockedError

_CERT_WARN_DAYS = 30


def _report_certificate(layout: Layout, facts: dict | None = None) -> None:
    """Серверный сертификат живёт 365 дней: предупредить заранее (C-03)."""
    try:
        cert = ca.load_cert_pem(layout.server_cert.read_bytes())
    except (OSError, GatekeeperError):
        output.error("server certificate: missing or unreadable (run `gatekeeper renew-server`)")
        return
    days = ca.cert_expires_in_days(cert)
    if facts is not None:
        facts["server_certificate_days_left"] = days
    if days < 0:
        output.error(f"server certificate EXPIRED {-days} day(s) ago: clients cannot connect "
                     "(`gatekeeper renew-server`, then restart)")
    elif days <= _CERT_WARN_DAYS:
        output.error(f"warning: server certificate expires in {days} day(s) "
                     "(`gatekeeper renew-server`, then restart)")
    else:
        output.info(f"server certificate: {days} days left")


def _report_ca_key(path: str | None) -> None:
    """Незашифрованный ca.key — предупреждение (B3). Формат ключа не меняется."""
    if not path:
        return
    try:
        pem = Path(path).read_bytes()
    except OSError:
        output.error(f"ca.key: cannot read {path}")
        return
    try:
        encrypted = ca.key_is_encrypted(pem)
    except GatekeeperError as exc:
        output.error(f"ca.key: {exc}")
        return
    if encrypted:
        output.info("ca.key: encrypted with a passphrase")
    else:
        output.error("warning: ca.key is NOT encrypted: anyone who reads the file can issue "
                     "client certificates; protect it with --ca-key-pass-file "
                     "(or GATEKEEPER_CA_KEY_PASSPHRASE) and keep it offline")


def _report_anchors(layout: Layout, res: VerifyResult, facts: dict | None = None) -> bool:
    """Сколько записей прошло после последнего внешнего якоря (A8).

    Записи после последнего якоря не прикрыты: их удаление вместе с chain.head не будет
    обнаружено. Автоякорь выключается, если `[audit] anchor_file` не задан.

    Сверять можно только якоря ТЕКУЩЕГО сегмента: seq в каждом сегменте начинается заново,
    поэтому якорь, снятый до штатной ротации, выглядит как «seq впереди журнала» — это та же
    ошибка, что GHSA-xj8f-4vrj-j2qx, но в отчёте `status`. Якоря других сегментов ищутся
    среди архивов рядом с журналом; найденный сегмент считается штатным, а якорь, которому
    сегмента нет нигде, по-прежнему тревога.

    Отсутствующий файл якорей — предупреждение, как в `doctor` (первый якорь создаётся по
    расписанию или `audit-anchor`).

    Возвращает False при ошибке сверки якорей (якорь впереди журнала, несовпадение хеша
    записи, якорь сегмента, которого нет ни в журнале, ни в архивах, нечитаемый файл
    якорей): `status` тогда возвращает код 2, как при сломанной цепочке. Предупреждения
    (файла якорей ещё нет, записи после якоря не покрыты) возвращают True (код 0).
    """
    try:
        cfg = load_config(layout.config_file)
    except GatekeeperError:
        return True
    if not cfg.audit_anchor_file:
        return True
    if not Path(cfg.audit_anchor_file).is_file():
        msg = (f"audit anchors: {cfg.audit_anchor_file} does not exist yet "
               "(created on the first anchor)")
        output.warn(msg)
        if facts is not None:
            facts["audit_anchors"] = {"configured": True, "ok": True, "warning": msg}
        return True
    try:
        anchors = load_anchors(cfg.audit_anchor_file)
    except GatekeeperError as exc:
        msg = f"anchors: {exc}"
        output.error(msg)
        if facts is not None:
            facts["audit_anchors"] = {"configured": True, "ok": False, "error": msg}
        return False
    current = [a for a in anchors if a.segment == res.first_hash]
    archived = {_peek_first_hash(path)
                for _ts, path in _archives(FileSink(layout.audit_log))}
    unresolved = [a for a in anchors
                  if a.segment != res.first_hash and a.segment not in archived]
    errors: list[str] = []
    if unresolved and current:
        # Якоря текущего сегмента не должны заглушать якоря, сегмента которых нет нигде.
        msg = (f"anchors: {len(unresolved)} anchor(s) belong to a segment found "
               "neither in the log nor among its archives: the log or an archive "
               "may have been removed")
        output.error(msg)
        errors.append(msg)
    if not current:
        if not unresolved:
            output.info(f"anchors: {len(anchors)}, all for earlier segments; "
                        f"{res.count} record(s) in the current segment are not covered "
                        "(gatekeeper audit-anchor --out <file>)")
            if facts is not None:
                facts["audit_anchors"] = {"configured": True, "ok": True,
                                          "anchors": len(anchors)}
            return True
        current = unresolved  # сегмента нет рядом: поведение как раньше, тревога
    last = max(current, key=lambda a: a.seq)
    after = res.count - 1 - last.seq
    if after < 0:
        msg = (f"anchors: the last anchor (seq {last.seq}) is ahead of the log "
               f"({res.count} record(s)): the tail may have been removed")
        output.error(msg)
        errors.append(msg)
    else:
        mismatch = None
        if res.ok:
            data = FileSink(layout.audit_log).read_bytes()
            lines = data.split(b"\n")[:-1] if data else []
            _, hashes = verify_lines(lines)
            for a in current:
                if a.seq < len(hashes) and hashes[a.seq] != a.hash:
                    mismatch = a
                    break
        if mismatch is not None:
            msg = (f"anchors: the anchor at seq {mismatch.seq} does not match the log "
                   "(record hash mismatch): the log may have been rewritten")
            output.error(msg)
            errors.append(msg)
        elif after == 0:
            output.info(f"anchors: {len(anchors)}, last at seq {last.seq}; nothing after it")
        else:
            output.info(f"anchors: {len(anchors)}, last at seq {last.seq}; {after} record(s) after "
                        "it are not covered (gatekeeper audit-anchor --out <file>)")
    ok = not errors
    if facts is not None:
        facts["audit_anchors"] = {"configured": True, "ok": ok, "anchors": len(anchors),
                                  **({"error": "; ".join(errors)} if errors else {})}
    return ok


def run(args, layout: Layout) -> int:
    """Текст по умолчанию; с --json те же строки плюс структурные поля одним документом."""
    if not getattr(args, "json", False):
        return _run(args, layout, None)
    facts: dict = {}
    with output.captured() as lines:
        code = _run(args, layout, facts)
    output.print_json({"command": "status", "version": __version__, "ok": code == 0,
                       "exit_code": code, **facts, "lines": lines})
    return code


def _run(args, layout: Layout, facts: dict | None) -> int:
    registry = Registry(layout.clients_file)
    try:
        registry.check_permissions()
    except GatekeeperError as exc:
        output.error(str(exc))
        return 1
    locked = False
    try:
        clients = registry.load()
    except RegistryLockedError:
        # Реестр зашифрован, а ключа в окружении нет: показываем метаданные без проверки
        # записей (для неё нужен master_secret). Статусы и отпечатки доступны и так.
        clients, locked = registry.load(decrypt=False), True
    except GatekeeperError as exc:
        output.error(str(exc))
        return 1
    if locked:
        output.error("clients: metadata only (clients.json is encrypted and "
                     "GATEKEEPER_REGISTRY_KEY_FILE is not set): entries were not validated")
    by_status = Counter(str(c.get("status", "?") if isinstance(c, dict) else "?")
                        for c in clients.values())
    summary = ", ".join(f"{n} {st}" for st, n in sorted(by_status.items())) or "none"
    if facts is not None:
        facts["clients"] = {"total": len(clients), "by_status": dict(sorted(by_status.items())),
                            "metadata_only": locked}
    output.info(f"clients: {len(clients)} ({summary})")
    # Запись, которую шлюз не сможет разобрать, делает клиента «неизвестным» (403): показываем её.
    # Без ключа проверить запись нельзя (нет master_secret) — тогда пропускаем проверку.
    invalid = [] if locked else sorted(
        cid for cid, entry in clients.items() if _parse_entry(cid, entry) is None)
    if invalid:
        output.error(f"invalid client entries (the gateway will reject these clients): {', '.join(invalid)}")
    # Автозаморозка не меняет реестр, поэтому её не видно в сводке по статусам выше.
    autofrozen = sorted(load_frozen_clients(layout.state_db))
    if facts is not None:
        facts["autofrozen"] = autofrozen
        facts["invalid_client_entries"] = invalid
    if autofrozen:
        output.info(f"autofrozen (state db, registry untouched): {', '.join(autofrozen)}"
                    " — `gatekeeper unfreeze --id <id>`")

    _report_certificate(layout, facts)
    _report_ca_key(getattr(args, "ca_key", None))

    sink = FileSink(layout.audit_log)
    res = verify_file(sink.path, sink.head_path)
    state = "ok" if res.ok else f"FAILED: {res.error} (line {res.line_no})"
    extra = ""
    if not res.ok and res.code == "incomplete_tail":
        extra = "; run `gatekeeper audit-repair` (the gateway repairs it on start as well)"
    if facts is not None:
        facts["audit"] = {"ok": res.ok, "error": None if res.ok else res.error,
                          "records": res.count, "size_bytes": sink.size(),
                          "head_seq": res.last_seq, "head_hash": res.last_hash}
    output.info(f"audit: {state}; records {res.count}; size {sink.size()} bytes; "
                f"head {res.last_seq} {res.last_hash[:16]}{extra}")
    anchors_ok = _report_anchors(layout, res, facts)
    if facts is not None:
        facts["state_db_present"] = layout.state_db.exists()
    output.info(f"state db: {'present' if layout.state_db.exists() else 'absent'}")
    return 0 if res.ok and anchors_ok else 2
