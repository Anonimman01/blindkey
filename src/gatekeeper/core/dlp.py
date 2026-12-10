"""DLP-режим журнала: маскирование персональных данных и чужих токенов в записях.

`redact` (core/redact.py) прячет секреты ШЛЮЗА. DLP закрывает другой риск: в журнал через
`reason`, `error` и прочие текстовые поля может попасть то, что клиент прислал сам
(почта, телефон, номер карты, JWT, токен облака). Журнал хранится годами, копируется
в архивы и якоря, поэтому лишнее лучше не записывать вовсе.

Режимы (`[audit] dlp`):
  off     — как раньше, только маскирование секретов шлюза;
  mask    — плюс почта, телефон (с «+»), номер карты (проверка Luhn), IBAN, JWT и токены
            распространённых сервисов;
  strict  — mask, плюс адреса IP сокращаются до сети (/24 для IPv4, /48 для IPv6).

Поля, от которых зависит расследование, не трогаются: идентификатор запроса, отпечатки,
хеши, имя клиента и тип. Маскирование идёт ДО хеширования записи, поэтому цепочка
остаётся проверяемой. Каждая запись, где что-то замаскировано, получает счётчик `dlp`.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

MASK = "[DLP]"
MODES = ("off", "mask", "strict")
# Значения под этими ключами не маскируются: это идентификаторы и хеши, а не данные клиента
# (случайный rid из одних цифр иначе мог бы сойти за номер карты).
PROTECTED_KEYS = frozenset({"rid", "client", "fingerprint", "seal", "body_sha256",
                            "removed_sha256", "segment", "evicted_client", "approval",
                            "confirmed", "type", "provider", "api"})
_MAX_DEPTH = 32

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b")
_PHONE = re.compile(r"(?<![\w+])\+\d[\d\s().-]{7,17}\d\b")
_CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_TOKENS = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"                      # AWS access key id
    r"|\bgh[pousr]_[A-Za-z0-9]{30,}\b"                    # GitHub
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}\b"                  # Slack
    r"|\bAIza[A-Za-z0-9_-]{30,}\b"                        # Google API key
    r"|\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b")            # Stripe
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Кандидат в IPv6 (в том числе со сжатием «::»); настоящий ли адрес решает ipaddress в _net.
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:.])")


def _luhn_ok(digits: str) -> bool:
    total, flip = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if flip:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        flip = not flip
    return total % 10 == 0


def _card_sub(m: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    return MASK if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)


def _iban_sub(m: re.Match[str]) -> str:
    """IBAN: проверка mod 97, чтобы обычный текст «AB12 CDEF ...» не маскировался."""
    raw = m.group(0).replace(" ", "")
    if not 15 <= len(raw) <= 34:
        return m.group(0)
    rearranged = raw[4:] + raw[:4]
    num = "".join(str(int(c, 36)) for c in rearranged)
    return MASK if int(num) % 97 == 1 else m.group(0)


def _net(ip_text: str) -> str | None:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return None
    if ip.is_loopback:
        return ip_text
    prefix = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def _ip_sub(m: re.Match[str]) -> str:
    return _net(m.group(0)) or m.group(0)


def dlp_text(text: str, mode: str) -> tuple[str, int]:
    """Вернуть (текст, сколько фрагментов замаскировано/сокращено)."""
    if mode == "off" or not text:
        return text, 0
    hits = 0

    def sub(pattern: re.Pattern[str], repl, s: str) -> str:
        def one(m: re.Match[str]) -> str:
            nonlocal hits
            new = repl(m) if callable(repl) else repl
            if new != m.group(0):
                hits += 1  # считаются только реально изменённые фрагменты
            return new
        return pattern.sub(one, s)

    text = sub(_JWT, MASK, text)
    text = sub(_TOKENS, MASK, text)
    text = sub(_EMAIL, MASK, text)
    text = sub(_IBAN, _iban_sub, text)
    text = sub(_PHONE, MASK, text)
    text = sub(_CARD, _card_sub, text)
    if mode == "strict":
        text = sub(_IPV4, _ip_sub, text)
        text = sub(_IPV6, _ip_sub, text)
    return text, hits


def apply_dlp(obj: Any, mode: str) -> tuple[Any, int]:
    """Копия obj с применённым DLP и общее число срабатываний."""
    if mode == "off":
        return obj, 0
    return _walk(obj, mode, 0)


def _walk(obj: Any, mode: str, depth: int) -> tuple[Any, int]:
    if depth > _MAX_DEPTH:
        # Глубже предела не разбираем, но и не отдаём как есть: данные для журнала не должны
        # проходить немаскированными (fail closed).
        return "[truncated: nesting too deep]", 1
    if isinstance(obj, str):
        return dlp_text(obj, mode)
    if isinstance(obj, dict):
        out, total = {}, 0
        for k, v in obj.items():
            if isinstance(k, str) and k in PROTECTED_KEYS:
                out[k] = v
            elif k == "ip" and mode != "strict":
                out[k] = v  # IP нужен для разбора инцидентов; сокращается только в strict
            else:
                out[k], n = _walk(v, mode, depth + 1)
                total += n
        return out, total
    if isinstance(obj, (list, tuple)):
        items, total = [], 0
        for v in obj:
            new, n = _walk(v, mode, depth + 1)
            items.append(new)
            total += n
        return items, total
    return obj, 0
