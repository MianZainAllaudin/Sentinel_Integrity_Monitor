import base64
import json
import os

import pytest
from fastapi.testclient import TestClient

from sentinel import cli
from sentinel.api.main import app
from sentinel.config.settings import load_settings
from sentinel.security import keystore


@pytest.fixture(autouse=True)
def fake_dpapi(monkeypatch, tmp_path):
    """Stand-in for Windows DPAPI: reversible, and not the plain key on disk."""
    monkeypatch.setattr(keystore, "_protect", lambda d: bytes(b ^ 0x5A for b in d)[::-1])
    monkeypatch.setattr(keystore, "_unprotect", lambda d: bytes(b ^ 0x5A for b in d[::-1]))
    monkeypatch.setattr(keystore, "dpapi_available", lambda: True)
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("SENTINEL_HMAC_KEY", raising=False)
    return tmp_path / "state"


def test_create_save_and_load_roundtrip_without_plaintext_on_disk(fake_dpapi):
    info = keystore.create_key(fake_dpapi)
    assert info["source"] == "file" and info["file_exists"] and info["file_readable"]
    key, source = keystore.resolve_key(fake_dpapi)
    assert source == "file" and len(key) == 32
    raw = (fake_dpapi / "key.dpapi").read_bytes()
    assert key not in raw and base64.b64encode(key) not in raw
    assert json.loads(raw)["scheme"] == "dpapi-user"
    dumped = json.dumps(info)
    assert base64.b64encode(key).decode() not in dumped and key.hex() not in dumped  # status never carries the key


def test_existing_key_is_not_replaced_without_overwrite(fake_dpapi):
    keystore.create_key(fake_dpapi)
    first = keystore.resolve_key(fake_dpapi)[0]
    with pytest.raises(keystore.KeyStoreError) as err:
        keystore.create_key(fake_dpapi)
    assert err.value.code == "KEY_EXISTS" and keystore.resolve_key(fake_dpapi)[0] == first
    keystore.create_key(fake_dpapi, overwrite=True)
    assert keystore.resolve_key(fake_dpapi)[0] != first


def test_from_env_protects_the_same_key_and_env_still_wins(fake_dpapi, monkeypatch):
    env = base64.b64encode(os.urandom(32)).decode()
    monkeypatch.setenv("SENTINEL_HMAC_KEY", env)
    info = keystore.create_key(fake_dpapi, from_env=True)
    assert info["env_set"] and info["file_exists"] and info["source"] == "env"
    monkeypatch.delenv("SENTINEL_HMAC_KEY")
    assert keystore.resolve_key(fake_dpapi) == (base64.b64decode(env), "file")   # baselines stay valid


def test_from_env_without_env_fails(fake_dpapi):
    with pytest.raises(keystore.KeyStoreError) as err:
        keystore.create_key(fake_dpapi, from_env=True)
    assert err.value.code == "KEY_FROM_ENV_FAILED" and not (fake_dpapi / "key.dpapi").exists()


def test_missing_key_raises_a_specific_error(fake_dpapi):
    with pytest.raises(keystore.HmacKeyMissing):
        keystore.resolve_key(fake_dpapi)
    with pytest.raises(keystore.HmacKeyMissing):
        load_settings()


def test_load_settings_and_cli_use_the_protected_file(fake_dpapi):
    keystore.create_key(fake_dpapi)
    expected = keystore.resolve_key(fake_dpapi)[0]
    assert load_settings().hmac_key == expected
    assert cli._decode_hmac_key_from_env() == expected


def test_damaged_or_foreign_file_is_reported_not_crashing(fake_dpapi, monkeypatch):
    keystore.create_key(fake_dpapi)
    (fake_dpapi / "key.dpapi").write_text("not json", encoding="utf-8")
    assert keystore.status(fake_dpapi)["file_readable"] is False and keystore.status(fake_dpapi)["source"] == "none"
    with pytest.raises(RuntimeError, match="KEY_FILE_INVALID"):
        keystore.resolve_key(fake_dpapi)

    keystore.create_key(fake_dpapi, overwrite=True)
    def deny(_):
        raise keystore.KeyStoreError("KEY_UNREADABLE", "other user")
    monkeypatch.setattr(keystore, "_unprotect", deny)
    assert keystore.status(fake_dpapi)["file_readable"] is False


def test_short_key_rejected(fake_dpapi):
    with pytest.raises(keystore.KeyStoreError):
        keystore.save_key(fake_dpapi, b"short")


def test_cli_keygen_status_and_force(fake_dpapi, capsys):
    assert cli.main(["keygen"]) == 0
    assert (fake_dpapi / "key.dpapi").is_file()
    assert cli.main(["keygen"]) == 2                        # refuses to replace
    assert cli.main(["keygen", "--status", "--json"]) == 0
    out = capsys.readouterr().out
    assert '"source": "file"' in out
    assert cli.main(["keygen", "--force"]) == 0


def test_cli_init_and_verify_work_with_only_the_protected_key(fake_dpapi, tmp_path, capsys):
    folder = tmp_path / "proj"
    folder.mkdir()
    (folder / "a.txt").write_text("x", encoding="utf-8")
    assert cli.main(["keygen"]) == 0
    assert cli.main(["init", str(folder)]) == 0
    assert cli.main(["verify", str(folder)]) == 0
    (folder / "a.txt").write_text("y", encoding="utf-8")
    assert cli.main(["verify", str(folder)]) == 1


def test_api_key_endpoints_work_without_a_key_and_never_return_it(fake_dpapi):
    client = TestClient(app)
    st = client.get("/api/v1/key").json()["data"]
    assert st["source"] == "none" and not st["file_exists"]
    assert client.get("/api/v1/folders").status_code == 503              # clean error, not a crash
    assert client.get("/api/v1/folders").json()["error"]["code"] == "HMAC_KEY_MISSING"
    r = client.post("/api/v1/key", json={})
    assert r.status_code == 200 and r.json()["data"]["source"] == "file"
    assert "blob" not in r.text
    assert client.get("/api/v1/folders").status_code == 200              # backend now works, no restart
    r = client.post("/api/v1/key", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "KEY_EXISTS"
    assert client.post("/api/v1/key", json={"overwrite": True}).status_code == 200


def test_api_from_env_conversion(fake_dpapi, monkeypatch):
    monkeypatch.setenv("SENTINEL_HMAC_KEY", base64.b64encode(os.urandom(32)).decode())
    client = TestClient(app)
    r = client.post("/api/v1/key", json={"from_env": True})
    assert r.status_code == 200 and r.json()["data"]["env_set"] and r.json()["data"]["file_exists"]


def test_unsupported_platform_message(monkeypatch, fake_dpapi):
    monkeypatch.setattr(keystore, "_protect", lambda d: keystore._dpapi(d, True))
    monkeypatch.setattr(keystore, "dpapi_available", lambda: False)
    with pytest.raises(keystore.KeyStoreError) as err:
        keystore.create_key(fake_dpapi)
    assert err.value.code == "KEYSTORE_UNSUPPORTED"
