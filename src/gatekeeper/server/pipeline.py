"""Конвейер обработки запроса: дешёвое раньше дорогого, любая ошибка = отказ.

Порядок: решение по приманке -> идентификация -> заголовки -> время -> подпись ->
nonce -> политика -> лимиты -> квота -> подтверждение -> запись намерения -> upstream ->
фильтр ответа -> запись результата. В журнал пишется всё, включая отказы; клиенту уходит
нейтральный ответ без причины.

Подписывается request-target как есть (например "/sendMessage") и HTTP-метод.

Запись намерения (`request_intent`) идёт ДО обращения к провайдеру (C-07): если журнал
недоступен, действие не выполняется и клиент получает ошибку, которую безопасно повторить.
SQLite-состояние (nonce, квота, баны, аномалии) пишется через `asyncio.to_thread` (B-04):
fsync-шторм не останавливает event loop.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import replace
from functools import partial

from gatekeeper.core import constants
from gatekeeper.core.errors import SigningError
from gatekeeper.core.events import EventType, Severity
from gatekeeper.core.kdf import derive_signing_key
from gatekeeper.core.signing import build_canonical_string, verify
from gatekeeper.core.timeutil import is_fresh, unix_now
from gatekeeper.server.anomaly import AnomalyMonitor
from gatekeeper.server.audit.chain import AuditChain
from gatekeeper.server.confirm_body import ConfirmBodyError, describe_params, parse_confirm_params
from gatekeeper.server.egress import EgressSealer, ResponseSealer
from gatekeeper.server.http_io import ParsedRequest
from gatekeeper.server.http_response import build_response, neutral_response
from gatekeeper.server.identity import IdentityStore
from gatekeeper.server.limits import DailyBudget, IpBanList, RateLimiter
from gatekeeper.server.nonce_cache import NonceCache, NonceResult
from gatekeeper.server.observe import Metrics, new_request_id, request_id, stamp
from gatekeeper.server.policy import is_json_content_type, match_params
from gatekeeper.server.providers.base import Provider, ProviderError
from gatekeeper.server.upstream import Upstream, UpstreamError
from gatekeeper.store.approvals import Approvals

_H = {k: getattr(constants, f"HEADER_{k.upper()}").lower() for k in ("client", "epoch", "time", "nonce", "sig")}
_PASSTHROUGH = frozenset({400, 401, 403, 404, 409, 429, 500, 502, 503})
# Заголовок ответа клиенту: действие на upstream выполнено, но запись в журнал не удалась,
# поэтому оператор должен увидеть запрос в журнале отдельно. Клиент по нему НЕ повторяет
# запрос: тело и код — от upstream, то есть запрос уже выполнен.
AUDIT_FAILED_HEADER = "X-Gatekeeper-Audit"
_LOG_ATTEMPTS = 3
_LOG_RETRY_DELAY = 0.05  # секунд; растёт линейно между попытками
# Порог заполненности nonce-кэша (глобально или на клиента), при котором пишется событие:
# до исчерпания ёмкости новые запросы отвергаются, и оператор должен узнать заранее.
_NONCE_HIGH_WATER = 0.8
# Пределы записи ALERT-событий (PK-04). Порог высокий: обычные тревоги (новая заявка,
# полная очередь, приманка) проходят, а длительный флуд не заливает журнал. Подавленные
# события не теряются: их число прикладывается к следующему разрешённому событию того же
# ключа и видно в метрике gk_events_suppressed_total.
_ALERT_PER_KEY_RATE, _ALERT_PER_KEY_BURST = 20.0, 50
_ALERT_GLOBAL_RATE, _ALERT_GLOBAL_BURST = 200.0, 500
_MAX_ALERT_KEYS = 10_000


class _AlertGate:
    """Ограничитель записи ALERT-событий с учётом подавленных (PK-04)."""

    def __init__(self) -> None:
        self._per_key = RateLimiter(_ALERT_PER_KEY_RATE, _ALERT_PER_KEY_BURST)
        self._global = RateLimiter(_ALERT_GLOBAL_RATE, _ALERT_GLOBAL_BURST, max_keys=1)
        self._suppressed: OrderedDict[str, int] = OrderedDict()
        self._lock = threading.Lock()

    def take(self, key: str) -> int | None:
        """None = событие подавлено (счётчик увеличен). Иначе — сколько подавлено с прошлого."""
        allowed = self._per_key.allow(key) and self._global.allow("*")
        with self._lock:
            if not allowed:
                self._suppressed[key] = self._suppressed.get(key, 0) + 1
                self._suppressed.move_to_end(key)
                while len(self._suppressed) > _MAX_ALERT_KEYS:
                    self._suppressed.popitem(last=False)
                return None
            return self._suppressed.pop(key, 0)


def _num(value: object) -> int | None:
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 12:
        return int(value)
    return None


def _param_refusal(rules, body: bytes, content_type: str | None) -> str | None:
    """Причина отказа по параметрам правила или None. Значения параметров в причину не попадают.

    Content-Type не подписан, а upstream разбирает тело по нему. Если проверять JSON, а отдать
    провайдеру как форму, тело `{"a":"x&chat_id=999","chat_id":1}` даст chat_id=1 здесь и 999
    там. Поэтому правило с параметрами принимает только application/json.
    """
    if not is_json_content_type(content_type):
        return "param_not_json"
    try:
        params = parse_confirm_params(body)
    except ConfirmBodyError:
        return "param_not_json"
    if not isinstance(params, dict):
        return "param_not_json"
    return match_params(rules, params)


class Pipeline:
    def __init__(self, *, identity: IdentityStore, provider: Provider | None = None,
                 upstream: Upstream | None = None,
                 providers: Mapping[str, Provider] | None = None,
                 upstreams: Mapping[str, Upstream] | None = None,
                 sealers: Mapping[str, EgressSealer] | None = None,
                 response_sealer: ResponseSealer | None = None,
                 default_provider: str | None = None,
                 provider_confirm: Mapping[str, frozenset[str]] | None = None,
                 max_inflight: Mapping[str, int] | None = None,
                 audit: AuditChain, nonces: NonceCache, client_limiter: RateLimiter,
                 budget: DailyBudget, bans: IpBanList,
                 decoy_check: Callable[[str], bool] | None = None,
                 decoy_ban_seconds: int = 3600,
                 anomalies: AnomalyMonitor | None = None,
                 freeze_client: Callable[[str], None] | None = None,
                 approvals: Approvals | None = None,
                 confirm_apis: frozenset[str] = frozenset(),
                 clock: Callable[[], int] = unix_now,
                 metrics: Metrics | None = None) -> None:
        self.metrics = metrics
        # Один провайдер (provider/upstream) или несколько (providers/upstreams): клиент привязан
        # к своему провайдеру полем provider в реестре; без поля берётся default_provider.
        if providers is None:
            if provider is None or upstream is None:
                raise ValueError("provider and upstream (or providers and upstreams) are required")
            providers, upstreams = {provider.name: provider}, {provider.name: upstream}
        if not providers or upstreams is None or set(upstreams) != set(providers):
            raise ValueError("providers and upstreams must have the same non-empty set of names")
        self.providers, self.upstreams = dict(providers), dict(upstreams)
        self.default_provider = default_provider or next(iter(self.providers))
        if self.default_provider not in self.providers:
            raise ValueError("default_provider is not among providers")
        self.provider = self.providers[self.default_provider]  # по умолчанию (совместимость)
        self.upstream = self.upstreams[self.default_provider]
        # Пломба исходящего пакета (PK-08): тот же экземпляр на провайдера, что и в Upstream.
        # Нет записи = пломба выключена (совместимость с тестами, собранными вручную).
        self.sealers = {k: v for k, v in (sealers or {}).items() if k in self.providers}
        # Пломба ответа клиенту: ставится после фильтра, проверяется на готовых байтах ответа.
        self.response_sealer = response_sealer
        # confirm_apis провайдера добавляются к общим; лимит одновременных запросов на провайдера
        self._provider_confirm = {k: frozenset(v) for k, v in (provider_confirm or {}).items()}
        self._inflight = {name: asyncio.Semaphore(max((max_inflight or {}).get(name, 32), 1))
                          for name in self.providers}
        self._all_secrets = tuple(s for pv in self.providers.values() for s in pv.known_secrets())
        self.identity, self.audit = identity, audit
        self.nonces, self.client_limiter, self.budget, self.bans = nonces, client_limiter, budget, bans
        self.decoy_check, self.decoy_ban_seconds, self.clock = decoy_check, decoy_ban_seconds, clock
        self.anomalies, self.freeze_client = anomalies, freeze_client
        self.approvals, self.confirm_apis = approvals, frozenset(confirm_apis)
        # Защита журнала от флуда отказов (аудит GK-03/M4): записи WARNING-отказов ограничены
        # на ключ (клиент или IP) и глобально; ALERT-события пишутся всегда. Счётчики аномалий и
        # автозаморозка от этого не зависят: считается каждый отказ, пропускается только запись.
        self._deny_log_key = RateLimiter(rate_per_sec=2.0, burst=20)
        self._deny_log_all = RateLimiter(rate_per_sec=50.0, burst=200, max_keys=1)
        # Заполненность кэша меняется медленно: не чаще одного события в минуту на ключ.
        self._nonce_hw_log = RateLimiter(rate_per_sec=1 / 60, burst=2)
        # ALERT-события тоже ограничены по темпу (PK-04), но с высоким порогом.
        self._alerts = _AlertGate()

    async def _log(self, etype, data: dict, sev: Severity = Severity.INFO) -> None:
        rid = request_id.get()
        if rid is not None:
            data = {**data, "rid": rid}  # связь ответа клиента с записью журнала
        if self.metrics is not None:
            self.metrics.inc("gk_events_total", type=getattr(etype, "value", etype))
        await asyncio.to_thread(self.audit.append, etype, data, sev)

    async def _log_with_retry(self, etype, data: dict, sev: Severity = Severity.INFO,
                              *, attempts: int = _LOG_ATTEMPTS) -> bool:
        """Запись в журнал с ограниченным повтором. True = записано.

        Повтор нужен только для итога уже выполненного действия (`request_ok`): отказ журнала
        не должен превращать выполненный запрос в ошибку для клиента. Текст ошибки не
        логируется и не возвращается — журнал недоступен, а в тексте бывает путь.
        """
        for attempt in range(attempts):
            try:
                await self._log(etype, data, sev)
                return True
            except Exception:  # любая причина отказа журнала: решается выше, не здесь
                if attempt + 1 >= attempts:
                    return False
                await asyncio.sleep(_LOG_RETRY_DELAY * (attempt + 1))
        return False

    async def _deny(self, etype: EventType, status: int, reason: str, ip: str,
                    client: str | None = None, sev: Severity = Severity.WARNING,
                    retry_after: int | None = None) -> bytes:
        suppressed = 0
        if sev is Severity.ALERT:
            counted = self._alerts.take(f"{getattr(etype, 'value', etype)}:{client or ip}")
            allowed, suppressed = counted is not None, counted or 0
        else:
            allowed = (self._deny_log_key.allow(client or ip)
                       and self._deny_log_all.allow("*"))
        if allowed:
            data: dict[str, object] = {"reason": reason, "ip": ip, "client": client}
            if suppressed:
                data["suppressed"] = suppressed
            await self._log(etype, data, sev)
        elif self.metrics is not None:
            self.metrics.inc("gk_events_suppressed_total", type=getattr(etype, "value", etype))
        anomalies = self.anomalies
        if client is not None and anomalies is not None:
            await self._maybe_autofreeze(client, etype, ip, anomalies)
        extra = {"Retry-After": str(retry_after)} if retry_after else None
        return neutral_response(status, extra)

    async def _nonce_high_water(self, cid: str) -> None:
        """Событие при заполненности nonce-кэша ≥80% (глобально или на клиента).

        Считается O(1) на запрос (только свой клиент): обход всех клиентов на горячем пути
        не нужен. Отказ журнала не должен ломать уже принятый запрос: проверка лишь
        предупреждает, а не защищает.
        """
        try:
            global_ratio = self.nonces.fill()
            client_ratio = self.nonces.client_fill(cid)
        except Exception:  # счётчик заполненности не должен влиять на обработку
            return
        if global_ratio >= _NONCE_HIGH_WATER:
            scope, ratio = "global", global_ratio
        elif client_ratio >= _NONCE_HIGH_WATER:
            scope, ratio = "client", client_ratio
        else:
            return
        if not self._nonce_hw_log.allow(f"{scope}:{cid}"):
            return
        with contextlib.suppress(Exception):
            await self._log(EventType.NONCE_CACHE_HIGH_WATER,
                            {"scope": scope, "client": cid, "fill": round(ratio, 4),
                             "entries": len(self.nonces),
                             "max_entries": self.nonces.capacity,
                             "client_max_entries": self.nonces.client_capacity},
                            Severity.WARNING)

    async def _maybe_autofreeze(self, client: str, etype, ip: str,
                                anomalies: AnomalyMonitor) -> None:
        """Порог аномалий достигнут: замораживаем клиента (как `gatekeeper freeze`)."""
        # StateStore пишет в SQLite: не в потоке event loop.
        count = await asyncio.to_thread(anomalies.record, client, etype)
        if count is None or self.freeze_client is None:
            return
        try:
            await asyncio.to_thread(self.freeze_client, client)
        except Exception as exc:  # уже frozen/revoked или сбой реестра: не ломаем ответ
            await self._log("autofreeze_failed", {"client": client, "error": type(exc).__name__},
                            Severity.ALERT)
            return
        await self._log(EventType.CLIENT_FROZEN,
                        {"client": client, "auto": True, "trigger": getattr(etype, "value", str(etype)),
                         "count": count, "window": anomalies.window, "ip": ip}, Severity.ALERT)

    async def _egress_violation(self, reason: str, cid: str, api: str, pname: str,
                                ip: str) -> None:
        """Тревога о непройденной пломбе/пине (PK-08, PK-12).

        Запись ALERT идёт через тот же ограничитель, что и остальные тревоги (PK-04):
        скомпрометированный процесс не должен залить журнал повторами, а факт нарушения
        виден и в метрике `gk_egress_violations_total`.
        """
        etype = (EventType.EGRESS_SEAL_VIOLATION if reason == "seal_mismatch"
                 else EventType.EGRESS_PIN_MISMATCH)
        if self.metrics is not None:
            self.metrics.inc("gk_egress_violations_total", reason=reason, provider=pname)
        suppressed = self._alerts.take(f"{etype.value}:{pname}")
        if suppressed is None:
            if self.metrics is not None:
                self.metrics.inc("gk_events_suppressed_total", type=etype.value)
            return
        data: dict[str, object] = {"reason": reason, "client": cid, "api": api,
                                   "provider": pname, "ip": ip, "executed": False}
        if suppressed:
            data["suppressed"] = suppressed
        await self._log(etype, data, Severity.ALERT)

    async def _response_violation(self, cid: str, api: str, pname: str, ip: str) -> None:
        """Тревога: пломба ответа не сошлась (то же ограничение темпа, что у остальных ALERT)."""
        if self.metrics is not None:
            self.metrics.inc("gk_response_violations_total", provider=pname)
        suppressed = self._alerts.take(f"{EventType.RESPONSE_SEAL_VIOLATION.value}:{pname}")
        if suppressed is None:
            if self.metrics is not None:
                self.metrics.inc("gk_events_suppressed_total",
                                 type=EventType.RESPONSE_SEAL_VIOLATION.value)
            return
        data: dict[str, object] = {"reason": "response_seal_mismatch", "client": cid,
                                   "api": api, "provider": pname, "ip": ip, "executed": True}
        if suppressed:
            data["suppressed"] = suppressed
        with contextlib.suppress(Exception):
            await self._log(EventType.RESPONSE_SEAL_VIOLATION, data, Severity.ALERT)

    def _upstream_metric(self, provider: str, status: str, started: float) -> None:
        if self.metrics is not None:
            self.metrics.inc("gk_upstream_requests_total", provider=provider, status=status)
            self.metrics.observe("gk_upstream_seconds", time.monotonic() - started,
                                 provider=provider)

    def _needs_confirm(self, api_name: str, pname: str | None = None) -> bool:
        """Сравнение без учёта регистра: Telegram принимает имена методов в любом регистре,
        поэтому правило `POST:sendmessage` не должно обходить `[confirm] apis = ["sendMessage"]`."""
        name = api_name.casefold()
        pool = self.confirm_apis | self._provider_confirm.get(pname or self.default_provider, frozenset())
        return any(name == a.casefold() for a in pool)

    async def _confirm(self, cid: str, decision, req: ParsedRequest,
                       ip: str) -> tuple[str | None, bytes | None, ParsedRequest]:
        """Опасный метод: (id, None, запрос) если подтверждён, иначе (None, отказ, запрос).

        Запрос возвращается всегда: для подтверждённого метода тело пересобрано из JSON.

        Тело разбирается как строгое JSON (дубли ключей и NaN запрещены), оператору
        показываются параметры, а не первые байты тела (C-04). Здесь подтверждение
        только проверяется; расходуется оно в `_handle` непосредственно перед обращением к
        upstream, после всех остальных проверок (issue #11).
        Непустое тело — только application/json (X-03): form/multipart оператор и upstream
        разобрали бы по-разному, а подтверждать надо ровно то, что уйдёт провайдеру. Пустое
        тело пересобирать не из чего, поэтому оно проходит как раньше, без Content-Type.
        """
        approvals = self.approvals
        if approvals is None:  # вызывается только при включённых подтверждениях
            raise RuntimeError("approvals are not configured")
        api = decision.api_name
        ct = (req.headers.get("content-type") or "").split(";")[0].strip().lower()
        if req.body and ct != "application/json":
            return None, await self._deny(EventType.DENY_MALFORMED, 400,
                                          "confirm_requires_json", ip, cid), req
        try:
            params = await asyncio.to_thread(parse_confirm_params, req.body)
            preview = await asyncio.to_thread(describe_params, params, self._all_secrets)
        except ConfirmBodyError as exc:
            return None, await self._deny(EventType.DENY_MALFORMED, 400, str(exc), ip, cid), req
        # Тело пересобирается из разобранных параметров: upstream получит ровно то, что
        # видел оператор, а не исходные байты с возможными разночтениями парсеров.
        try:
            body = req.body if params is None else json.dumps(
                params, sort_keys=True, ensure_ascii=True, allow_nan=False,
                separators=(",", ":")).encode("ascii")
        except (ValueError, RecursionError):
            return None, await self._deny(EventType.DENY_MALFORMED, 400,
                                          "confirm_body", ip, cid), req
        req = replace(req, body=body, headers={**req.headers, "content-type": "application/json"})
        res = await asyncio.to_thread(
            partial(approvals.request, cid, decision.rule.http_method, api, req.body, preview, ip,
                    "application/json", consume=False))
        if res.evicted:
            # Видно оператору: чужая pending-заявка ушла из очереди, чтобы новая поместилась.
            await self._log(EventType.CONFIRM_QUEUE_EVICTED,
                            {"client": cid, "evicted_client": res.evicted, "api": api, "ip": ip},
                            Severity.WARNING)
        if res.state == "approved":
            return res.id, None, req
        reason = {"new": f"confirm_new:{res.id}", "pending": f"confirm_pending:{res.id}",
                  "full": "confirm_queue_full"}[res.state]
        sev = Severity.ALERT if res.state in ("new", "full") else Severity.WARNING
        return None, await self._deny(
            EventType.DENY_CONFIRM_REQUIRED, 403, reason, ip, cid, sev), req

    async def handle(self, req: ParsedRequest, ip: str, peer_der: bytes | None) -> bytes:
        rid = new_request_id()
        token = request_id.set(rid)
        started = time.monotonic()
        try:
            try:
                resp = await self._handle(req, ip, peer_der)
            except Exception as exc:  # fail closed; только тип ошибки, без текста
                with contextlib.suppress(Exception):
                    await self._log("internal_error", {"error": type(exc).__name__, "ip": ip},
                                    Severity.ALERT)
                resp = neutral_response(500)
            if self.metrics is not None:
                self.metrics.inc("gk_requests_total", status=resp[9:12].decode("ascii", "replace"))
                self.metrics.observe("gk_request_seconds", time.monotonic() - started)
            return stamp(resp, rid)
        finally:
            request_id.reset(token)

    async def _handle(self, req: ParsedRequest, ip: str, peer_der: bytes | None) -> bytes:
        # identify читает реестр и слой заморозки в SQLite: не в потоке event loop (B-04).
        ident = await asyncio.to_thread(self.identity.identify, peer_der)
        if ident.fingerprint and self.decoy_check and self.decoy_check(ident.fingerprint):
            await asyncio.to_thread(self.bans.ban, ip, self.decoy_ban_seconds)
            # Бан выполняется всегда; ограничен только темп записи тревоги (PK-04).
            suppressed = self._alerts.take(f"{EventType.DECOY_TRIGGERED.value}:{ip}")
            if suppressed is not None:
                data: dict[str, object] = {"ip": ip, "fingerprint": ident.fingerprint}
                if suppressed:
                    data["suppressed"] = suppressed
                await self._log(EventType.DECOY_TRIGGERED, data, Severity.ALERT)
            elif self.metrics is not None:
                self.metrics.inc("gk_events_suppressed_total",
                                 type=EventType.DECOY_TRIGGERED.value)
            return neutral_response(403)
        rec = ident.record
        if rec is None:
            return await self._deny(EventType.DENY_UNKNOWN_CLIENT, 403, ident.reason, ip, ident.client_id)
        cid, h = rec.client_id, req.headers

        epoch, ts = _num(h.get(_H["epoch"])), _num(h.get(_H["time"]))
        nonce, sig = h.get(_H["nonce"]), h.get(_H["sig"])
        if h.get(_H["client"]) != cid or epoch is None or ts is None or nonce is None or sig is None:
            return await self._deny(EventType.DENY_BAD_SIGNATURE, 403, "bad_auth_headers", ip, cid)
        if epoch != 0:  # MVP: только эпоха 0, ротация в v2
            return await self._deny(EventType.DENY_BAD_SIGNATURE, 403, "bad_epoch", ip, cid)
        if not is_fresh(ts, self.clock()):
            return await self._deny(EventType.DENY_STALE_TIME, 403, "stale_time", ip, cid)
        try:
            canonical = build_canonical_string(
                client_id=cid, cert_fingerprint=rec.fingerprint, epoch=epoch, timestamp=ts,
                nonce=nonce, method=req.method, path=req.target, body=req.body)
            good = verify(derive_signing_key(rec.master_secret, epoch), canonical, sig)
        except SigningError:
            good = False
        if not good:
            return await self._deny(EventType.DENY_BAD_SIGNATURE, 403, "bad_signature", ip, cid)
        # Темп проверяется до nonce (PK-03): запрос, отклонённый лимитером, не должен занимать
        # слот кэша, иначе отказ по темпу сам исчерпывает ёмкость защиты от повтора.
        if not self.client_limiter.allow(cid):
            return await self._deny(EventType.DENY_RATE_LIMIT, 429, "rate", ip, cid,
                                    retry_after=self.client_limiter.retry_after(cid))
        # StateStore пишет в SQLite: выносим из event loop (B-04).
        nonce_state = await asyncio.to_thread(self.nonces.add, cid, nonce)
        if nonce_state is NonceResult.REPLAY:
            return await self._deny(EventType.DENY_REPLAY, 403, "replay", ip, cid)
        if nonce_state is NonceResult.FULL:
            # Кэш исчерпан (свой или общий): клиент получает нейтральный 403, но это не его
            # аномалия, поэтому NONCE_CACHE_FULL не входит в COUNTED_EVENTS (NEW-01).
            return await self._deny(EventType.NONCE_CACHE_FULL, 403, "nonce_cache_full", ip, cid)
        await self._nonce_high_water(cid)

        decision = rec.policy.check(req.method, req.target)
        if decision is None:
            return await self._deny(EventType.DENY_POLICY, 403, "not_allowed", ip, cid)
        if decision.constraints:
            # Параметрические правила: до подтверждения и до бюджета, чтобы отказ не создавал
            # заявку оператору и не расходовал ни одобрение, ни суточную квоту.
            param_reason = await asyncio.to_thread(
                _param_refusal, decision.constraints, req.body, req.headers.get("content-type"))
            if param_reason is not None:
                return await self._deny(EventType.DENY_POLICY, 403, param_reason, ip, cid)
        pname = rec.provider or self.default_provider
        provider, upstream = self.providers.get(pname), self.upstreams.get(pname)
        if provider is None or upstream is None:  # провайдер клиента не настроен на этом шлюзе
            return await self._deny(EventType.DENY_POLICY, 403, "provider_unavailable", ip, cid)
        # Квоту проверяем ДО подтверждения, а тратим после: отказ по бюджету не должен
        # «съедать» одобрение оператора (и подтверждение не должно тратиться впустую).
        if not self.budget.can_spend(cid):
            return await self._deny(EventType.DENY_BUDGET, 429, "daily_budget", ip, cid,
                                    retry_after=self.budget.seconds_until_reset())
        confirmed = None
        if self.approvals is not None and self._needs_confirm(decision.api_name, pname):
            confirmed, refusal, req = await self._confirm(cid, decision, req, ip)
            if refusal is not None:
                return refusal

        api = decision.api_name
        try:
            # Разбор тела (JSON до сотен КБ) не должен останавливать событийный цикл.
            up_req = await asyncio.to_thread(
                provider.build_request, api, decision.rule.http_method, req.body,
                req.headers.get("content-type"))
            sealer = self.sealers.get(pname)
            if sealer is not None:
                # Пломба ставится после всех проверок и ровно на те поля, которые уйдут в сокет.
                up_req = sealer.seal(up_req)
        except ProviderError as exc:
            return await self._deny(EventType.DENY_MALFORMED, 400, str(exc), ip, cid)
        sem = self._inflight[pname]
        if sem.locked():  # изоляция: медленный провайдер не занимает все слоты шлюза
            return await self._deny(EventType.DENY_RATE_LIMIT, 503, "provider_busy", ip, cid,
                                    retry_after=1)
        # Квоту списываем последней: ни отказ по подтверждению, ни битое/неподдерживаемое
        # тело, ни занятый провайдер не должны «съедать» суточный лимит клиента.
        if not await asyncio.to_thread(self.budget.try_spend, cid):
            return await self._deny(EventType.DENY_BUDGET, 429, "daily_budget", ip, cid,
                                    retry_after=self.budget.seconds_until_reset())
        # Намерение в журнал ДО upstream (C-07): при сбое записи действие не выполняется,
        # поэтому клиент может безопасно повторить запрос.
        intent: dict = {"client": cid, "api": api, "provider": pname, "ip": ip,
                        "method": req.method, "bytes": len(req.body),
                        "body_sha256": hashlib.sha256(req.body).hexdigest()}
        if up_req.seal:
            # Короткий отпечаток пломбы: по журналу видно, что именно ушло провайдеру (PK-08).
            intent["seal"] = up_req.seal[:16]
        if confirmed:
            intent["confirmed"] = confirmed
        await self._log(EventType.REQUEST_INTENT, intent)
        if confirmed and self.approvals is not None:
            # Подтверждение расходуется последним, после бюджета, разбора тела, слота провайдера
            # и записи намерения: отказ на любом из этих шагов его не сжигает (issue #11).
            # Параллельный запрос с тем же подтверждением мог успеть раньше: тогда отказ.
            taken = await asyncio.to_thread(
                self.approvals.consume, cid, decision.rule.http_method, api, req.body,
                "application/json")
            if not taken:
                # Намерение уже в журнале, а действие не состоится. Явный итог, чтобы
                # запись `request_intent` без `request_ok` не читалась как «возможно
                # выполнено» (она означает ровно противоположное).
                await self._log(
                    EventType.REQUEST_ABORTED,
                    {"client": cid, "api": api, "provider": pname, "ip": ip,
                     "reason": "confirm_consumed", "approval": confirmed, "executed": False},
                    Severity.WARNING)
                return await self._deny(EventType.DENY_CONFIRM_REQUIRED, 403,
                                        f"confirm_consumed:{confirmed}", ip, cid, Severity.WARNING)
        t0 = time.monotonic()
        try:
            async with sem:
                timeout = provider.upstream_timeout(api, req.body)
                if timeout is None:
                    up_resp = await upstream.fetch(up_req, hold=True)
                else:
                    up_resp = await upstream.fetch(up_req, timeout=timeout, hold=True)
        except UpstreamError as exc:
            self._upstream_metric(pname, "error", t0)
            reason = str(exc)
            if reason in ("seal_mismatch", "tls_pin_mismatch"):
                # Пакет не ушёл провайдеру: пломба не сошлась или чужой сертификат.
                await self._egress_violation(reason, cid, api, pname, ip)
            else:
                await self._log("upstream_error", {"reason": reason, "client": cid, "api": api,
                                                   "provider": pname, "ip": ip}, Severity.WARNING)
            return neutral_response(502)
        # try открыт сразу после fetch: любая ошибка ниже (метрика, фильтр) не должна
        # оставить резерв памяти занятым до конца процесса (X-07).
        try:
            self._upstream_metric(pname, str(up_resp.status), t0)
            # Разбор JSON стоит примерно 8x тела: резерв держим и на время фильтрации.
            if not upstream.begin_filter(up_resp):
                # Действие на upstream уже выполнено, неидемпотентный запрос вслепую не
                # повторять: оператор должен увидеть это в журнале как ALERT.
                await self._log("response_budget_exceeded",
                                {"client": cid, "api": api, "provider": pname, "ip": ip,
                                 "executed": True}, Severity.ALERT)
                return neutral_response(502)
            # фильтр разбирает тело до нескольких МБ: не в потоке event loop
            safe = await asyncio.to_thread(provider.filter_response, up_resp)
            if safe is None:
                await self._log(EventType.RESPONSE_SECRET_BLOCKED,
                                {"client": cid, "api": api, "ip": ip}, Severity.ALERT)
                return neutral_response(502)
            status = safe.status if (200 <= safe.status < 300 or safe.status in _PASSTHROUGH) else 502
            rsealer = self.response_sealer
            resp_seal = (rsealer.seal(status, safe.content_type, safe.body)
                         if rsealer is not None else "")
            logged = await self._log_with_retry(
                EventType.REQUEST_OK,
                {"client": cid, "api": api, "provider": pname, "ip": ip,
                 "status": status, "bytes": len(safe.body), "executed": True,
                 **({"resp_seal": resp_seal[:16]} if resp_seal else {}),
                 **({"confirmed": confirmed} if confirmed else {})})
            if not logged:
                # Действие уже выполнено, поэтому клиент получает ответ upstream как есть,
                # а не 500: 500 подтолкнул бы к повтору неидемпотентного запроса
                # (sendMessage, createDnsRecord). Заголовок говорит «выполнено, журнал не
                # обновлён», событие ALERT оставляет след для оператора.
                await self._log_with_retry(
                    EventType.REQUEST_UNLOGGED,
                    {"client": cid, "api": api, "provider": pname, "ip": ip,
                     "status": status, "bytes": len(safe.body), "executed": True},
                    Severity.ALERT, attempts=1)
                audit_header = {AUDIT_FAILED_HEADER: "failed"}
            else:
                audit_header = None
            try:
                wire = build_response(status, safe.body, safe.content_type, audit_header)
            except ValueError:
                return neutral_response(502, audit_header)
            if rsealer is not None and not rsealer.verify_wire(wire, resp_seal):
                # Ответ, собранный к отправке, не совпал с тем, что пропустил фильтр.
                # Действие на upstream уже выполнено: клиент получает нейтральный 502, а
                # оператор — ALERT (повторять неидемпотентный запрос вслепую нельзя).
                await self._response_violation(cid, api, pname, ip)
                return neutral_response(502, audit_header)
            return wire
        finally:
            # Резерв снимается только после фильтра и сборки ответа (или отказа), иначе
            # под конкуренцией реальная память превысит max_total_response_bytes (C-14).
            upstream.release_response(up_resp)
