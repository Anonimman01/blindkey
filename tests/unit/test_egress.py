"""PK-08 (пломба пакета к провайдеру), PK-12 (пин сертификата), PK-13 (выравнивание)."""
import asyncio
import json

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from gatekeeper.pki import ca
from gatekeeper.server.config import ConfigError, load_config
from gatekeeper.server.egress import SEAL_HEX_LEN, EgressSealer
from gatekeeper.server.providers.base import UpstreamRequest
from gatekeeper.server.tls_pin import pin_matches, spki_pin_from_der
from gatekeeper.server.upstream import Upstream, UpstreamError

BODY = b'{"model":"gpt-4o","messages":[]}'


def _req(**over) -> UpstreamRequest:
    base = {"method": "POST", "path": "/v1/chat/completions",
            "headers": (("Host", "api.openai.com"), ("Content-Type", "application/json"),
                        ("Content-Length", str(len(BODY)))),
            "body": BODY}
    base.update(over)
    return UpstreamRequest(**base)  # type: ignore[arg-type]


# --- пломба -----------------------------------------------------------------------------


def test_seal_roundtrip():
    sealer = EgressSealer()
    sealed = sealer.seal(_req())
    assert len(sealed.seal) == SEAL_HEX_LEN and sealer.verify(sealed)
    assert sealed.body == BODY  # без padding тело не меняется


@pytest.mark.parametrize("change", [
    {"body": b'{"model":"gpt-4o","messages":[1]}'},
    {"path": "/v1/responses"},
    {"method": "GET"},
    {"headers": (("Host", "evil.example"), ("Content-Type", "application/json"),
                 ("Content-Length", str(len(BODY))))},
    {"headers": (("Host", "api.openai.com"), ("Content-Type", "application/json"),
                 ("Content-Length", str(len(BODY))), ("X-Extra", "1"))},
])
def test_seal_detects_any_change(change):
    sealer = EgressSealer()
    sealed = sealer.seal(_req())
    tampered = UpstreamRequest(**{**sealed.__dict__, **change})  # type: ignore[arg-type]
    assert not sealer.verify(tampered)


def test_unsealed_or_foreign_key_is_refused():
    assert not EgressSealer().verify(_req())  # пломбы нет
    sealed = EgressSealer().seal(_req())
    assert not EgressSealer().verify(sealed)  # чужой ключ


def test_bad_key_and_bucket_are_rejected():
    with pytest.raises(ValueError):
        EgressSealer(b"short")
    with pytest.raises(ValueError):
        EgressSealer(pad_bucket=10)


# --- выравнивание размера тела ----------------------------------------------------------


def test_padding_keeps_json_and_updates_content_length():
    sealer = EgressSealer(pad_bucket=256)
    sealed = sealer.seal(_req())
    assert len(sealed.body) % 256 == 0 and len(sealed.body) >= len(BODY)
    assert json.loads(sealed.body) == json.loads(BODY)
    ctype = {name.lower(): value for name, value in sealed.headers}["content-length"]
    assert int(ctype) == len(sealed.body)
    assert sealer.verify(sealed)


def test_padding_skips_empty_and_non_json_bodies():
    sealer = EgressSealer(pad_bucket=256)
    assert sealer.pad(b"") == b""
    assert sealer.pad(b"chat_id=1&text=hi") == b"chat_id=1&text=hi"


def test_upstream_refuses_unsealed_packet_before_connecting():
    """Пломба проверяется до сокета: порт 1 закрыт, но ошибка именно про пломбу."""
    up = Upstream("127.0.0.1", 1, use_tls=False, sealer=EgressSealer())
    with pytest.raises(UpstreamError, match="seal_mismatch"):
        asyncio.run(up.fetch(_req()))


def test_upstream_rejects_tampered_sealed_packet():
    sealer = EgressSealer()
    up = Upstream("127.0.0.1", 1, use_tls=False, sealer=sealer)
    sealed = sealer.seal(_req())
    tampered = UpstreamRequest(sealed.method, sealed.path, sealed.headers,
                               sealed.body.replace(b"gpt-4o", b"gpt-4x"), sealed.seal)
    with pytest.raises(UpstreamError, match="seal_mismatch"):
        asyncio.run(up.fetch(tampered))


# --- пин сертификата --------------------------------------------------------------------


def test_pin_format_and_matching():
    cert, _key = ca.create_ca()
    der = cert.public_bytes(Encoding.DER)
    pin = spki_pin_from_der(der)
    assert pin.startswith("sha256/") and len(pin) == len("sha256/") + 64
    assert pin_matches(der, (pin,))
    assert not pin_matches(der, ("sha256/" + "0" * 64,))
    assert not pin_matches(None, (pin,))
    other, _ = ca.create_ca()
    assert spki_pin_from_der(other.public_bytes(Encoding.DER)) != pin


def test_pins_require_tls():
    with pytest.raises(ValueError):
        Upstream("127.0.0.1", 8443, use_tls=False, pins=("sha256/" + "0" * 64,))


# --- конфигурация -----------------------------------------------------------------------


def _pin() -> str:
    cert, _key = ca.create_ca()
    return spki_pin_from_der(cert.public_bytes(Encoding.DER))


def _config(tmp_path, body: str):
    path = tmp_path / "config.toml"
    path.write_text(body, "utf-8")
    return load_config(path)


def test_config_accepts_pins_and_padding(tmp_path):
    pin = _pin()
    cfg = _config(tmp_path, f"""
[server]
listen_port = 8443

[provider]
upstream_pins = ["{pin.upper().replace('SHA256/', 'sha256/')}"]
pad_body_bucket = 512
""")
    pc = cfg.effective_providers()[0]
    assert pc.upstream_pins == (pin,)  # регистр hex нормализован, пин не потерян
    assert pc.pad_body_bucket == 512


def test_config_rejects_bad_pin(tmp_path):
    with pytest.raises(ConfigError, match="upstream_pins"):
        _config(tmp_path, '[provider]\nupstream_pins = ["sha256/abc"]\n')


def test_config_rejects_padding_out_of_range(tmp_path):
    with pytest.raises(ConfigError, match="pad_body_bucket"):
        _config(tmp_path, "[provider]\npad_body_bucket = 128\n")


def test_config_rejects_pins_without_tls(tmp_path):
    pin = _pin()
    with pytest.raises(ConfigError, match="require upstream_tls"):
        _config(tmp_path, f"""
[provider]
upstream_host = "127.0.0.1"
upstream_tls = false
upstream_pins = ["{pin}"]
""")
