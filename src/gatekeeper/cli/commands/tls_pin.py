"""gatekeeper tls-pin: SPKI-пин сертификата upstream для `upstream_pins` (PK-12).

Команда только читает: открывает TLS-соединение с указанным хостом, печатает пин и
срок сертификата. Секретов не требует и ничего не меняет в конфигурации.
"""
from __future__ import annotations

import asyncio
import contextlib
import ssl

from cryptography import x509

from gatekeeper.cli import output
from gatekeeper.server.tls_pin import spki_pin_from_der

_TIMEOUT = 10.0


async def _peer_cert(host: str, port: int, sni: str | None) -> bytes | None:
    ctx = ssl.create_default_context()
    _reader, writer = await asyncio.open_connection(
        host, port, ssl=ctx, server_hostname=sni or host)
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        return ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


def run(args, layout) -> int:  # сигнатура общая для команд CLI, layout здесь не нужен
    host, port = args.host, args.port
    where = f"{host}:{port}"
    try:
        der = asyncio.run(asyncio.wait_for(_peer_cert(host, port, args.sni), _TIMEOUT))
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        # Только тип ошибки: текст исключения может содержать адрес, но не секреты.
        output.error(f"{where}: cannot read the certificate ({type(exc).__name__})")
        return 1
    if not der:
        output.error(f"{where}: the server presented no certificate")
        return 1
    try:
        pin = spki_pin_from_der(der)
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        output.error(f"{where}: the certificate cannot be parsed")
        return 1
    output.info(f"{where}: {cert.subject.rfc4514_string()}")
    output.info(f"pin: {pin}")
    output.info(f"expires: {cert.not_valid_after_utc.date().isoformat()}")
    output.info(f'add to config: upstream_pins = ["{pin}"]')
    output.info("note: the pin survives certificate renewal only if the key stays the same")
    return 0
