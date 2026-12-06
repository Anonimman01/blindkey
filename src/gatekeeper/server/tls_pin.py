"""Пины TLS-сертификата upstream (PK-12): sha256/hex от SubjectPublicKeyInfo.

Проверка цепочки до системных корней защищает от подделки сертификата, но не от
скомпрометированного или недобросовестного УЦ, корпоративного MITM-прокси и подмены
`upstream_host`. Пин привязывает шлюз к конкретному открытому ключу провайдера: даже
валидный сертификат от доверенного УЦ с другим ключом не получит ни байта тела.

Пин считается по SPKI, а не по всему сертификату: продление сертификата с тем же ключом
(обычная практика провайдеров) пин не ломает.
"""
from __future__ import annotations

import hashlib

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PIN_PREFIX = "sha256/"


def spki_pin_from_der(cert_der: bytes) -> str:
    """Пин вида `sha256/<64 hex>` для сертификата в DER. Ошибка разбора -> ValueError."""
    cert = x509.load_der_x509_certificate(cert_der)
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return PIN_PREFIX + hashlib.sha256(spki).hexdigest()


def pin_matches(cert_der: bytes | None, pins: tuple[str, ...]) -> bool:
    """True, если пин сертификата входит в разрешённый набор. Пустой/битый DER -> False."""
    if not cert_der or not pins:
        return False
    try:
        return spki_pin_from_der(cert_der) in pins
    except ValueError:
        return False
