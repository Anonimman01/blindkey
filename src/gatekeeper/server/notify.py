"""Уведомления об ALERT-событиях: вебхук или Slack.

Журнал отвечает на вопрос «что было», но никто не читает его в момент атаки. Этот модуль
отправляет короткое сообщение при каждой записанной тревоге (и, если включено, копию
каждого автоякоря — якорь на другом хосте и есть смысл якорей).

Правила, чтобы уведомление не стало новой дырой:
  * отправка идёт в отдельном потоке из ограниченной очереди: медленный или недоступный
    приёмник не задерживает ни запись журнала, ни ответы клиентам; при переполнении
    сообщения отбрасываются и считаются (`gk_alert_notify_total{result="dropped"}`);
  * темп ограничен на тип события: повторные тревоги одного типа в окне `min_interval`
    сворачиваются в поле `suppressed` следующего сообщения;
  * наружу уходят только тип, время, номер записи, хеш и короткий набор полей (клиент,
    причина, API, провайдер, IP) — уже прошедших маскирование журнала; тело запросов и
    ответов, заголовки и секреты не передаются никогда;
  * только HTTPS (HTTP — для loopback); редиректы не выполняются; тело подписывается
    HMAC-SHA256 (`X-Gatekeeper-Signature`), если задан секрет;
  * ошибка отправки не пробрасывается: записывается только счётчик и тип ошибки.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from gatekeeper import __version__
from gatekeeper.server.observe import Metrics

FORMATS = ("json", "slack")
_QUEUE_MAX = 100
_SAFE_FIELDS = ("client", "reason", "api", "provider", "ip", "suppressed", "trigger", "dlp")
_MAX_FIELD_LEN = 200
Sender = Callable[[str, bytes, dict[str, str], float], None]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any):
        return None  # редирект мог бы увести подписанное тело на чужой адрес


def _post(url: str, body: bytes, headers: dict[str, str], timeout: float) -> None:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(req, timeout=timeout) as resp:
        resp.read(1024)


def _clip(value: object) -> str:
    return str(value)[:_MAX_FIELD_LEN]


def safe_fields(data: dict) -> dict[str, str | int]:
    out: dict[str, str | int] = {}
    for key in _SAFE_FIELDS:
        if key in data and data[key] is not None:
            val = data[key]
            out[key] = val if isinstance(val, int) and not isinstance(val, bool) else _clip(val)
    return out


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_slack(msg: dict[str, Any]) -> bytes:
    f = msg["data"]
    parts = [f"{k}={_slack_escape(str(v))}" for k, v in f.items()]
    head = ("*blindkey ALERT*" if msg["severity"] == "alert" else "*blindkey*")
    text = f"{head} `{_slack_escape(msg['type'])}` seq {msg['seq']}"
    if parts:
        text += "\n" + " ".join(parts)
    return json.dumps({"text": text}, ensure_ascii=True).encode("ascii")


class AlertNotifier:
    def __init__(self, url: str, *, fmt: str = "json", secret: str | None = None,
                 timeout: float = 5.0, min_interval: float = 30.0,
                 metrics: Metrics | None = None, sender: Sender = _post,
                 clock: Callable[[], float] = time.monotonic, start: bool = True) -> None:
        if fmt not in FORMATS:
            raise ValueError(f"format must be one of {list(FORMATS)}")
        self._url, self._fmt, self._secret = url, fmt, secret
        self._timeout, self._min_interval = timeout, min_interval
        self._metrics, self._sender, self._clock = metrics, sender, clock
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=_QUEUE_MAX)
        self._last: dict[str, float] = {}
        self._suppressed: dict[str, int] = {}
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._run, name="gk-alert-notify", daemon=True)
        if start:
            self._thread.start()

    # --- вызывается из потока записи журнала: ничего блокирующего ---
    def on_alert(self, etype: str, data: dict, result: dict) -> None:
        with self._lock:
            now = self._clock()
            last = self._last.get(etype)
            if last is not None and now - last < self._min_interval:
                self._suppressed[etype] = self._suppressed.get(etype, 0) + 1
                self._count("throttled")
                return
            self._last[etype] = now
            skipped = self._suppressed.pop(etype, 0)
        fields = safe_fields(data)
        if skipped:
            fields["suppressed"] = int(fields.get("suppressed", 0)) + skipped
        self._enqueue({"type": etype, "severity": "alert", "seq": result.get("seq"),
                       "hash": result.get("hash"), "data": fields})

    def send_anchor(self, seq: int, digest: str, segment: str, ts: int) -> None:
        """Копия автоякоря на внешний приёмник (без троттлинга: раз в anchor_interval)."""
        self._enqueue({"type": "audit_anchor", "severity": "info", "seq": seq,
                       "hash": digest, "data": {}, "segment": segment, "anchor_ts": ts})

    def _enqueue(self, msg: dict[str, Any]) -> None:
        try:
            self._queue.put_nowait(msg)
        except queue.Full:
            self._count("dropped")

    def _count(self, result: str) -> None:
        if self._metrics is not None:
            self._metrics.inc("gk_alert_notify_total", result=result)

    # --- рабочий поток ---
    def render(self, msg: dict[str, Any]) -> bytes:
        if self._fmt == "slack":
            return render_slack(msg)
        body = {"source": "blindkey", "version": __version__, "ts": int(time.time()), **msg}
        return json.dumps(body, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("ascii")

    def _headers(self, body: bytes) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "User-Agent": f"blindkey/{__version__}"}
        if self._secret:
            stamp = str(int(time.time()))
            mac = hmac.new(self._secret.encode("utf-8"), stamp.encode("ascii") + b"." + body,
                           hashlib.sha256).hexdigest()
            headers["X-Gatekeeper-Timestamp"] = stamp
            headers["X-Gatekeeper-Signature"] = f"sha256={mac}"
        return headers

    def deliver(self, msg: dict[str, Any]) -> bool:
        body = self.render(msg)
        try:
            self._sender(self._url, body, self._headers(body), self._timeout)
        except (urllib.error.URLError, OSError, ValueError):
            self._count("failed")
            return False
        self._count("sent")
        return True

    def _run(self) -> None:
        while True:
            msg = self._queue.get()
            if msg is None:
                return
            try:
                self.deliver(msg)
            except Exception:  # поток уведомлений не должен умирать от одного сообщения
                self._count("failed")

    def close(self) -> None:
        with_thread = self._thread.is_alive()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            return
        if with_thread:
            self._thread.join(timeout=self._timeout + 1)

    def host(self) -> str:
        """Хост приёмника для сообщений оператору (путь и токен в URL не показываются)."""
        return urllib.parse.urlsplit(self._url).hostname or "?"
