"""PK-12 на живом TLS: пин upstream совпадает с сертификатом сервера или нет.

Сертификаты (CA, серверный ключ и «чужой» ключ того же CA) генерируются в тесте,
сервер слушает эфемерный порт на 127.0.0.1. Внешняя сеть не нужна: клиент доверяет
только тестовому CA. Сокет и поток сервера закрываются в teardown.

Сценарии:
  * пин равен SPKI серверного сертификата — соединение проходит, ответ получен;
  * пин указывает на другой ключ — `tls_pin_mismatch`, и до сервера не уходит даже
    заголовок запроса (в нём был бы токен).
"""
from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from gatekeeper.server.providers.base import UpstreamRequest
from gatekeeper.server.tls_pin import pin_matches, spki_pin_from_der
from gatekeeper.server.upstream import Upstream, UpstreamError

REQ = UpstreamRequest("GET", "/getMe", (("Host", "127.0.0.1"),))
BODY = b'{"ok":true}'
RESPONSE = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: " + str(len(BODY)).encode() + b"\r\n\r\n" + BODY)


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _write(path, data: bytes):
    path.write_bytes(data)
    return path


def _issue(ca_cert: x509.Certificate, ca_key, common_name: str):
    """Серверный сертификат с SAN 127.0.0.1, подписанный тестовым CA."""
    now = dt.datetime.now(dt.UTC)
    key = _key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return cert, key


def _make_certs(tmp_path):
    """Временный CA и два серверных ключа: настоящий и «чужой» (для несовпадающего пина)."""
    now = dt.datetime.now(dt.UTC)
    ca_key = _key()
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("gatekeeper test CA"))
        .issuer_name(_name("gatekeeper test CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server_cert, server_key = _issue(ca_cert, ca_key, "gatekeeper test server")
    other_cert, _other_key = _issue(ca_cert, ca_key, "another key, same CA")

    key_pem = server_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ca_file = _write(tmp_path / "ca.pem", ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_file = _write(tmp_path / "server.pem", server_cert.public_bytes(serialization.Encoding.PEM))
    key_file = _write(tmp_path / "server.key", key_pem)
    server_der = server_cert.public_bytes(serialization.Encoding.DER)
    other_der = other_cert.public_bytes(serialization.Encoding.DER)
    return ca_file, cert_file, key_file, server_der, other_der


class TlsServer:
    """Однопоточный TLS-сервер на 127.0.0.1:0; отвечает фиксированным HTTP-ответом."""

    def __init__(self, cert_file, key_file) -> None:
        self.received = bytearray()
        self._stop = threading.Event()
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.load_cert_chain(str(cert_file), str(key_file))
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> TlsServer:
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:  # таймаут accept или закрытый сокет
                continue
            try:
                with self._ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(1.0)
                    data = tls.recv(65536)
                    if data:
                        self.received.extend(data)
                        tls.sendall(RESPONSE)
            except OSError:
                pass
            finally:
                conn.close()

    def stop(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(5)


def _client_ctx(ca_file) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(ca_file))
    return ctx


def _fetch(port: int, ctx: ssl.SSLContext, pins: tuple[str, ...]):
    upstream = Upstream("127.0.0.1", port, ssl_context=ctx, pins=pins, timeout=2.0)
    return asyncio.run(upstream.fetch(REQ))


def test_pin_match_allows_the_request(tmp_path):
    ca_file, cert_file, key_file, server_der, _ = _make_certs(tmp_path)
    server = TlsServer(cert_file, key_file).start()
    try:
        resp = _fetch(server.port, _client_ctx(ca_file), (spki_pin_from_der(server_der),))
        assert resp.status == 200 and resp.body == BODY
        assert server.received.startswith(b"GET /getMe ")
    finally:
        server.stop()


def test_pin_mismatch_aborts_before_the_request(tmp_path):
    ca_file, cert_file, key_file, server_der, other_der = _make_certs(tmp_path)
    other_pin = spki_pin_from_der(other_der)
    assert not pin_matches(server_der, (other_pin,))  # сертификат валиден, но ключ другой

    server = TlsServer(cert_file, key_file).start()
    try:
        with pytest.raises(UpstreamError, match="tls_pin_mismatch"):
            _fetch(server.port, _client_ctx(ca_file), (other_pin,))
        assert server.received == b""  # заголовок с токеном не ушёл
    finally:
        server.stop()
