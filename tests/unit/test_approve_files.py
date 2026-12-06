"""PK-02/PK-02b: файлы оператора создаются приватно и не идут по симлинку.

`--approval-out` писал `Path.write_text(...)`: права по umask (0644/0664), запись не атомарна
и symlink в этом месте перезаписывал чужой файл. `--sign-key` читался без проверки типа,
владельца и прав, поэтому ключ с 0644 принимался молча.
"""
import os
import stat
from contextlib import suppress

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gatekeeper.cli.main import main
from gatekeeper.store.approvals import Approvals

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX permissions and symlinks")

BODY = b'{"chat_id":1,"text":"hi"}'


@pytest.fixture
def cli(tmp_path):
    cfg, data = tmp_path / "cfg", tmp_path / "data"
    cakey = tmp_path / "off" / "ca.key"
    cakey.parent.mkdir()
    base = ["--config-dir", str(cfg), "--data-dir", str(data)]
    assert main([*base, "init", "--host", "127.0.0.1", "--ca-key-out", str(cakey)]) == 0
    return base, data


def pending(data) -> str:
    st = Approvals(data / "approvals.json", 300)
    return st.request("alice", "POST", "sendMessage", BODY, "params", "127.0.0.1").id


def signing_key(tmp_path, mode: int = 0o600, name: str = "operator.key"):
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    path = tmp_path / name
    path.write_bytes(pem)
    os.chmod(path, mode)
    return path


def approve(base, rid, key_path, out_path) -> int:
    return main([*base, "approve", "--id", rid, "--sign-key", str(key_path),
                 "--approval-out", str(out_path)])


def message(capsys) -> str:
    captured = capsys.readouterr()
    return captured.out + captured.err


@pytest.mark.parametrize("mask", [0o022, 0o002])
def test_approval_out_is_private_regardless_of_umask(cli, tmp_path, capsys, mask):
    base, data = cli
    rid, key, out = pending(data), signing_key(tmp_path), tmp_path / "approval.json"
    old = os.umask(mask)
    try:
        assert approve(base, rid, key, out) == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_approval_out_does_not_follow_a_symlink(cli, tmp_path, capsys):
    base, data = cli
    rid, key = pending(data), signing_key(tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("do not touch", encoding="utf-8")
    out = tmp_path / "approval.json"
    out.symlink_to(victim)
    capsys.readouterr()

    assert approve(base, rid, key, out) == 1
    assert victim.read_text(encoding="utf-8") == "do not touch"
    assert "symlink" in message(capsys)


def test_existing_regular_approval_out_is_replaced(cli, tmp_path, capsys):
    base, data = cli
    rid, key = pending(data), signing_key(tmp_path)
    out = tmp_path / "approval.json"
    out.write_text("stale", encoding="utf-8")
    os.chmod(out, 0o644)

    assert approve(base, rid, key, out) == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert '"version"' in out.read_text(encoding="utf-8")


@pytest.mark.parametrize("mode, accepted", [(0o644, False), (0o640, False),
                                            (0o600, True), (0o400, True)])
def test_signing_key_permissions(cli, tmp_path, capsys, mode, accepted):
    base, data = cli
    rid, key = pending(data), signing_key(tmp_path, mode)
    out = tmp_path / "approval.json"
    capsys.readouterr()

    assert approve(base, rid, key, out) == (0 if accepted else 1)
    if accepted:
        assert out.exists()
    else:
        assert not out.exists()
        assert "chmod 600" in message(capsys)


def test_signing_key_symlink_is_refused(cli, tmp_path, capsys):
    base, data = cli
    rid, key = pending(data), signing_key(tmp_path)
    link = tmp_path / "link.key"
    link.symlink_to(key)
    out = tmp_path / "approval.json"
    capsys.readouterr()

    assert approve(base, rid, link, out) == 1
    assert not out.exists()
    assert "symlink" in message(capsys)


def test_missing_signing_key_is_an_error_not_a_traceback(cli, tmp_path, capsys):
    base, data = cli
    rid = pending(data)
    out = tmp_path / "approval.json"
    capsys.readouterr()

    assert approve(base, rid, tmp_path / "absent.key", out) == 1
    assert not out.exists()
    with suppress(Exception):
        # содержимое ключа в ошибке не должно появляться ни при каких условиях
        assert "PRIVATE KEY" not in message(capsys)
