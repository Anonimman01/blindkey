"""Пломба исходящего пакета (PK-08) и выравнивание размера тела (PK-13).

Что именно защищается. TLS 1.3 шифрует канал до провайдера, но не отвечает на вопрос
«тот ли это пакет, который мы проверили и записали в журнал». Между записью намерения
(`request_intent`) и отправкой байтов в сокет пакет проходит через адаптер провайдера,
подмену заголовков, сериализацию h11 — и любая ошибка или чужой код в этом промежутке
(плагин, monkeypatch, повреждение памяти, баг адаптера) отправит провайдеру не то, что
одобрил оператор. Пломба делает такой разрыв обнаружимым: HMAC-SHA256 считается по
точному набору полей запроса (метод, путь, заголовки в порядке отправки, тело), и
`Upstream.fetch` отказывается открывать соединение, если пломба не сходится.

Пломба — это целостность и обнаружение, а не конфиденциальность: ключ живёт в памяти
процесса, поэтому код, выполняющийся в том же процессе, может подделать и пломбу. От
такой модели защищает mTLS, отдельный процесс и права файлов, а не этот слой.

Выравнивание размера (по умолчанию выключено, `pad_body_bucket`) дописывает пробелы в
конец JSON-тела до ближайшей границы бакета. JSON допускает пробелы после значения,
поэтому смысл тела не меняется, но провайдер и наблюдатель канала перестают видеть
точную длину запроса — по ней иначе легко угадывается объём контекста и размер промпта.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import replace

from gatekeeper.server.providers.base import UpstreamRequest

_KEY_LEN = 32
SEAL_HEX_LEN = 64
MIN_PAD_BUCKET = 256
MAX_PAD_BUCKET = 65_536
MAX_SEALED_BYTES = 16 * 1024 * 1024
_FRAME_VERSION = b"gk-egress-v1\n"


def _field(data: bytes) -> bytes:
    """Поле с длиной: склейка без разделителей не даёт двух разных запросов с одной пломбой."""
    return str(len(data)).encode("ascii") + b":" + data + b"\n"


def _frame(req: UpstreamRequest) -> bytes:
    """Канонический вид запроса: метод, путь, заголовки по порядку, тело (с длинами)."""
    parts = [_FRAME_VERSION, _field(req.method.encode("ascii", "backslashreplace")),
             _field(req.path.encode("ascii", "backslashreplace")),
             str(len(req.headers)).encode("ascii") + b"\n"]
    for name, value in req.headers:
        parts.append(_field(name.encode("ascii", "backslashreplace")))
        parts.append(_field(value.encode("utf-8", "backslashreplace")))
    parts.append(_field(req.body))
    return b"".join(parts)


def _is_json(body: bytes) -> bool:
    """Тело — разбираемый JSON. По первому байту нельзя: `[x]=1&text=hi` — форма, а не JSON,
    и пробелы в конце изменили бы значение последнего параметра."""
    if not body or body[:1] not in (b"{", b"["):
        return False
    try:
        json.loads(body)
    except (ValueError, RecursionError):
        return False
    return True


class EgressSealer:
    """Пломба запроса к upstream и (опционально) выравнивание длины JSON-тела.

    Один экземпляр на провайдера передаётся и в конвейер (он ставит пломбу), и в
    `Upstream` (он её проверяет): ключ не покидает процесс и не пишется на диск.
    """

    def __init__(self, key: bytes | None = None, *, pad_bucket: int = 0) -> None:
        if key is None:
            key = secrets.token_bytes(_KEY_LEN)
        if not isinstance(key, (bytes, bytearray)) or len(key) != _KEY_LEN:
            raise ValueError(f"seal key must be {_KEY_LEN} bytes")
        if pad_bucket and not MIN_PAD_BUCKET <= pad_bucket <= MAX_PAD_BUCKET:
            raise ValueError(f"pad_bucket must be 0 or in [{MIN_PAD_BUCKET}, {MAX_PAD_BUCKET}]")
        self._key = bytes(key)
        self.pad_bucket = pad_bucket

    def _mac(self, req: UpstreamRequest) -> str:
        return hmac.new(self._key, _frame(req), hashlib.sha256).hexdigest()

    def pad(self, body: bytes) -> bytes:
        """Дополнить JSON-тело пробелами до границы бакета (`pad_bucket = 0` = выключено)."""
        if not self.pad_bucket or not _is_json(body):
            return body
        pad = self.pad_bucket - (len(body) % self.pad_bucket)
        if len(body) + pad > MAX_SEALED_BYTES:
            return body  # защитно: не раздуваем тело больше общего потолка
        return body + b" " * pad

    def seal(self, req: UpstreamRequest) -> UpstreamRequest:
        """Вернуть запрос с пломбой (и выровненным телом). Исходный объект не меняется."""
        body = self.pad(req.body)
        headers = req.headers
        if body != req.body:
            # Content-Length считается по фактическому телу: иначе h11 отправит лишние байты.
            headers = tuple((name, str(len(body)) if name.lower() == "content-length" else value)
                            for name, value in headers)
        sealed = replace(req, headers=headers, body=body)
        return replace(sealed, seal=self._mac(sealed))

    def verify(self, req: UpstreamRequest) -> bool:
        """Сходится ли пломба с полями запроса (сравнение за постоянное время)."""
        got = req.seal
        if not isinstance(got, str) or len(got) != SEAL_HEX_LEN:
            return False
        return hmac.compare_digest(got, self._mac(req))


_RESP_FRAME_VERSION = b"gk-response-v1\n"


class ResponseSealer:
    """Пломба ответа клиенту: то, что фильтр пропустил, должно быть то, что уйдёт в сокет.

    Парная к `EgressSealer`, но для обратного пути. Пломба ставится сразу после фильтра
    ответа (до записи в журнал, повторов и сборки HTTP-ответа) по статусу, типу содержимого
    и телу. Перед отправкой готовые байты ответа разбираются заново и сверяются с пломбой:
    ошибка сборки, подмена тела или статуса в этом промежутке даёт нейтральный 502 и ALERT
    `response_seal_violation`, а не молчаливую отправку непроверенных данных клиенту.

    Первые 16 hex пломбы пишутся в `request_ok` (`resp_seal`): по журналу видно, какой
    именно ответ был выдан. Это целостность и обнаружение внутри процесса, а не защита
    канала: ключ живёт только в памяти, а код в том же процессе может подделать пломбу.
    """

    def __init__(self, key: bytes | None = None) -> None:
        if key is None:
            key = secrets.token_bytes(_KEY_LEN)
        if not isinstance(key, (bytes, bytearray)) or len(key) != _KEY_LEN:
            raise ValueError(f"seal key must be {_KEY_LEN} bytes")
        self._key = bytes(key)

    def _mac(self, status: int, content_type: str | None, body: bytes) -> str:
        ct = (content_type or "").encode("utf-8", "backslashreplace")
        frame = b"".join((_RESP_FRAME_VERSION, _field(str(status).encode("ascii")),
                          _field(ct), _field(body)))
        return hmac.new(self._key, frame, hashlib.sha256).hexdigest()

    def seal(self, status: int, content_type: str | None, body: bytes) -> str:
        return self._mac(status, content_type, body)

    def verify_wire(self, wire: bytes, seal: str) -> bool:
        """Сверить готовый HTTP-ответ (статус, Content-Type, тело) с пломбой."""
        head, sep, body = wire.partition(b"\r\n\r\n")
        if not sep or not isinstance(seal, str) or len(seal) != SEAL_HEX_LEN:
            return False
        lines = head.decode("latin-1").split("\r\n")
        try:
            status = int(lines[0].split(" ", 2)[1])
        except (IndexError, ValueError):
            return False
        ctype: str | None = None
        length: int | None = None
        for line in lines[1:]:
            name, _, value = line.partition(":")
            low = name.strip().lower()
            if low == "content-type":
                ctype = value.strip()
            elif low == "content-length":
                try:
                    length = int(value.strip())
                except ValueError:
                    return False
        if length is None or length != len(body):
            return False
        return hmac.compare_digest(seal, self._mac(status, ctype, body))
