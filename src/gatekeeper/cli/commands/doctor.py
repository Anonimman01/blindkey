"""gatekeeper doctor: одна команда проверяет всё, что ломает запуск и защиту.

Проверки только читают файлы и ничего не меняют (кроме перезаписи approvals.json без
повреждённых записей — так же, как `gatekeeper pending`). Секреты провайдеров читаются
только для проверки доступности и никогда не печатаются.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from urllib.parse import urlsplit

from gatekeeper import __version__
from gatekeeper.cli import output
from gatekeeper.core.errors import GatekeeperError
from gatekeeper.pki import ca
from gatekeeper.server.app import resolve_webhook
from gatekeeper.server.audit.sink import FileSink
from gatekeeper.server.audit.verify import verify_file
from gatekeeper.server.config import Config, load_config
from gatekeeper.server.identity import _parse_entry
from gatekeeper.server.state import load_frozen_clients
from gatekeeper.store.approvals import PENDING, Approvals
from gatekeeper.store.layout import Layout
from gatekeeper.store.registry import Registry, RegistryLockedError
from gatekeeper.store.secrets import SecretError, load_secret

_CERT_WARN_DAYS = 30


class _Report:
    """Счётчики, вывод и список проверок; код возврата зависит только от числа fail."""

    def __init__(self, *, quiet: bool = False) -> None:
        self.failures = 0
        self.warnings = 0
        self.quiet = quiet  # --json: печатать нечего, итог выводится одним документом
        self.checks: list[dict[str, str]] = []

    def ok(self, msg: str) -> None:
        self.checks.append({"status": "ok", "message": msg})
        if not self.quiet:
            output.info(f"ok: {msg}")

    def warn(self, msg: str) -> None:
        self.warnings += 1
        self.checks.append({"status": "warn", "message": msg})
        if not self.quiet:
            output.warn(msg)

    def fail(self, msg: str) -> None:
        self.failures += 1
        self.checks.append({"status": "fail", "message": msg})
        if not self.quiet:
            output.error(msg)


def _check_config(layout: Layout, rep: _Report) -> Config | None:
    try:
        cfg = load_config(layout.config_file)
    except GatekeeperError as exc:
        rep.fail(f"config: {exc}")
        return None
    names = ", ".join(pc.name for pc in cfg.effective_providers())
    rep.ok(f"config: {layout.config_file} (providers: {names}; "
           f"listen {cfg.listen_host}:{cfg.listen_port})")
    return cfg


def _check_dirs(layout: Layout, rep: _Report) -> None:
    for label, path in (("config dir", layout.config_dir), ("data dir", layout.data_dir)):
        if not path.is_dir():
            rep.fail(f"{label} {path} is missing")
            continue
        if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            rep.warn(f"{label} {path} is accessible to group/others (chmod 700)")
        else:
            rep.ok(f"{label}: {path}")


def _check_pki(layout: Layout, rep: _Report) -> None:
    for label, path in (("CA certificate", layout.ca_cert),
                        ("server certificate", layout.server_cert),
                        ("server key", layout.server_key)):
        if not path.is_file():
            rep.fail(f"{label} {path} is missing (run `gatekeeper init`)")
    try:
        cert = ca.load_cert_pem(layout.server_cert.read_bytes())
    except (OSError, GatekeeperError):
        return
    days = ca.cert_expires_in_days(cert)
    if days < 0:
        rep.fail(f"server certificate EXPIRED {-days} day(s) ago "
                 "(`gatekeeper renew-server`, then restart)")
    elif days <= _CERT_WARN_DAYS:
        rep.warn(f"server certificate expires in {days} day(s) "
                 "(`gatekeeper renew-server`, then restart)")
    else:
        rep.ok(f"server certificate: {days} days left")
    if os.name != "nt" and layout.server_key.is_file():
        mode = stat.S_IMODE(layout.server_key.stat().st_mode)
        if mode & 0o077:
            rep.fail("server.key is accessible to group/others (chmod 600)")
        else:
            rep.ok("server.key is private (0600)")


def _check_registry(layout: Layout, rep: _Report) -> None:
    registry = Registry(layout.clients_file)
    try:
        registry.check_permissions()
    except GatekeeperError as exc:
        rep.fail(f"clients.json: {exc}")
        return
    if not layout.clients_file.is_file():
        rep.warn("clients.json: missing (no clients yet)")
        return
    try:
        clients = registry.load()
        locked = False
    except RegistryLockedError:
        clients, locked = registry.load(decrypt=False), True
    except GatekeeperError as exc:
        rep.fail(f"clients.json: {exc}")
        return
    if locked:
        rep.ok(f"clients.json: {len(clients)} record(s), metadata only "
               "(GATEKEEPER_REGISTRY_KEY_FILE is not set, so secrets were not validated)")
        return
    invalid = sorted(cid for cid, entry in clients.items()
                     if _parse_entry(cid, entry) is None)
    if invalid:
        rep.fail("clients.json: invalid entries (the gateway rejects these clients): "
                 + ", ".join(invalid))
    else:
        rep.ok(f"clients.json: {len(clients)} client(s), all entries valid")


def _check_audit(layout: Layout, cfg: Config | None, rep: _Report) -> None:
    sink = FileSink(layout.audit_log)
    result = verify_file(sink.path, sink.head_path)
    if result.ok and result.count and not result.head_checked:
        rep.warn(f"audit log: {result.count} record(s), chain intact, but chain.head is missing: "
                 "removing the tail cannot be detected (use external anchors)")
    elif result.ok:
        rep.ok(f"audit log: {result.count} record(s), chain intact")
    elif result.code == "incomplete_tail":
        rep.warn("audit log ends with an incomplete line; the gateway repairs it at start "
                 "(or run `gatekeeper audit-repair`)")
    else:
        rep.fail(f"audit log: {result.error} (line {result.line_no})")
    if cfg is not None and cfg.audit_anchor_file:
        if os.path.isfile(cfg.audit_anchor_file):
            rep.ok(f"audit anchors: {cfg.audit_anchor_file}")
        else:
            rep.warn(f"audit anchors: {cfg.audit_anchor_file} does not exist yet "
                     "(created on the first anchor)")


def _check_deps(rep: _Report) -> None:
    """Без verify_directly_issued_by каждый запрос закончился бы 500 без объяснения (O2)."""
    from cryptography import __version__ as crypto_version
    from cryptography import x509
    if hasattr(x509.Certificate, "verify_directly_issued_by"):
        rep.ok(f"cryptography {crypto_version}: certificate chain checks available")
    else:
        rep.fail(f"cryptography {crypto_version} lacks Certificate.verify_directly_issued_by: "
                 "every client request would fail; install cryptography>=42.0.4")


def _check_approvals(layout: Layout, rep: _Report) -> None:
    if not layout.approvals_file.exists():
        rep.ok("approvals: no pending requests")
        return
    try:
        store = Approvals(layout.approvals_file)
        items = store.list_items()
    except (OSError, GatekeeperError) as exc:
        rep.fail(f"approvals.json: {exc}")
        return
    if store.last_dropped:
        rep.warn(f"approvals.json: {store.last_dropped} damaged record(s) were dropped")
    pending = sum(1 for _rid, entry in items if entry.get("status") == PENDING)
    rep.ok(f"approvals: {pending} pending, {len(items) - pending} approved")


def _check_state(layout: Layout, cfg: Config | None, rep: _Report) -> None:
    if cfg is not None and not cfg.persist_state:
        rep.ok("state: persistence is disabled (in-memory state)")
        return
    if not layout.state_db.exists():
        rep.warn("state.db: missing (created on the first start)")
        return
    try:
        frozen = sorted(load_frozen_clients(layout.state_db))
    except Exception as exc:  # диагностика: любая причина — отчёт, а не трейсбек
        rep.fail(f"state.db: cannot read frozen clients ({type(exc).__name__})")
        return
    if frozen:
        rep.warn(f"state.db: {len(frozen)} autofrozen client(s): {', '.join(frozen)} "
                 "(`gatekeeper unfreeze --id <id>`)")
    else:
        rep.ok("state.db: readable, no autofrozen clients")


def _check_secrets(cfg: Config, rep: _Report) -> None:
    for pc in cfg.effective_providers():
        try:
            load_secret(pc.secret_env, pc.secret_file)
        except SecretError as exc:
            # Не fail: doctor часто запускают в оболочке без окружения службы.
            rep.warn(f"provider {pc.name}: {exc}")
        else:
            rep.ok(f"provider {pc.name}: secret is available")


def _check_egress(cfg: Config, rep: _Report) -> None:
    """Слои защиты исходящего трафика: пломба, пин сертификата, выравнивание размера."""
    for pc in cfg.effective_providers():
        rep.ok(f"provider {pc.name}: egress seal is on (HMAC-SHA256 over method, path, "
               "headers and body)")
        if pc.upstream_pins:
            rep.ok(f"provider {pc.name}: upstream certificate is pinned "
                   f"({len(pc.upstream_pins)} pin(s))")
        elif pc.upstream_tls:
            rep.ok(f"provider {pc.name}: upstream TLS is not pinned (optional; "
                   "`gatekeeper tls-pin <host>`)")
        else:
            rep.ok(f"provider {pc.name}: upstream TLS is off (loopback only)")
        if pc.pad_body_bucket:
            rep.ok(f"provider {pc.name}: JSON body is padded to {pc.pad_body_bucket}-byte "
                   "buckets")


def _check_ca_key(args, rep: _Report) -> None:
    path = getattr(args, "ca_key", None)
    if not path:
        return
    try:
        pem = Path(path).read_bytes()
    except OSError:
        rep.fail(f"ca.key: cannot read {path}")
        return
    try:
        encrypted = ca.key_is_encrypted(pem)
    except GatekeeperError as exc:
        rep.fail(f"ca.key: {exc}")
        return
    if encrypted:
        rep.ok("ca.key is encrypted")
    else:
        rep.warn("ca.key is NOT encrypted: anyone who reads it can issue client certificates")


def _check_extras(cfg: Config, layout: Layout, rep: _Report) -> None:
    """Пломба ответа, DLP, уведомления, служебный порт и расположение якорей."""
    rep.ok("response seal is on (HMAC-SHA256 over status, content type and body, "
           "checked on the final bytes)")
    rep.ok(f"audit DLP mode: {cfg.audit_dlp}")
    if cfg.metrics_listen:
        rep.ok(f"metrics: GET /metrics and /healthz on loopback {cfg.metrics_listen}")
    if cfg.metrics_socket:
        rep.ok(f"metrics: Unix socket {cfg.metrics_socket}")
    if cfg.alert_webhook_url or cfg.alert_webhook_url_env:
        try:
            target = resolve_webhook(cfg)
        except GatekeeperError as exc:
            rep.warn(f"alerts: {exc}")
        else:
            host = urlsplit(target[0]).hostname if target else "?"
            signed = "signed" if cfg.alert_secret_env else "NOT signed (set secret_env)"
            level = rep.ok if cfg.alert_secret_env or cfg.alert_format == "slack" else rep.warn
            level(f"alerts: {cfg.alert_format} webhook to {host}, {signed}, "
                  f"min interval {cfg.alert_min_interval:g}s")
    else:
        rep.warn("alerts: no webhook configured: ALERT events are only written to the journal")
    if cfg.audit_anchor_file:
        try:
            inside = Path(cfg.audit_anchor_file).resolve().is_relative_to(layout.data_dir.resolve())
        except OSError:
            inside = False
        if inside:
            rep.warn("audit anchors: anchor_file is inside the data dir, so an attacker who can "
                     "rewrite the journal can rewrite the anchors too (use another host or "
                     "[alerts] push_anchors)")
        elif cfg.alert_push_anchors:
            rep.ok("audit anchors: copies are pushed to the alert webhook")
    else:
        rep.warn("audit anchors: [audit] anchor_file is not set (automatic anchors are off)")


def run(args, layout: Layout) -> int:
    as_json = bool(getattr(args, "json", False))
    rep = _Report(quiet=as_json)
    if not as_json:
        output.info(f"blindkey {__version__}")
    cfg = _check_config(layout, rep)
    _check_deps(rep)
    _check_dirs(layout, rep)
    _check_pki(layout, rep)
    _check_registry(layout, rep)
    _check_audit(layout, cfg, rep)
    _check_approvals(layout, rep)
    _check_state(layout, cfg, rep)
    if cfg is not None:
        _check_secrets(cfg, rep)
        _check_egress(cfg, rep)
        _check_extras(cfg, layout, rep)
    _check_ca_key(args, rep)
    code = 1 if rep.failures else 0
    if as_json:
        output.print_json({"command": "doctor", "version": __version__, "ok": code == 0,
                           "exit_code": code, "failures": rep.failures,
                           "warnings": rep.warnings, "checks": rep.checks})
        return code
    if rep.failures:
        output.error(f"doctor: {rep.failures} failure(s), {rep.warnings} warning(s)")
        return 1
    output.info(f"doctor: no failures, {rep.warnings} warning(s)")
    return 0
