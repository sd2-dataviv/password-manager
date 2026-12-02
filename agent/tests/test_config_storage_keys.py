import base64
import hashlib
import os
import stat

import pytest

from pm_agent import keys
from pm_agent.config import Config, ConfigError, load_config
from pm_agent.storage import Identity, Store

# --- Config (FR-20) ------------------------------------------------------------------------


def write_conf(tmp_path, text, mode=0o644):
    path = tmp_path / "agent.conf"
    path.write_text(text)
    os.chmod(path, mode)
    return str(path)


def test_missing_config_uses_defaults(tmp_path):
    config = load_config(str(tmp_path / "missing.conf"))
    assert config == Config()
    assert config.allowed_groups == ("sudo", "docker", "adm", "users")  # decision Q3
    assert config.allow_insecure_http is False


def test_shipped_config_file_matches_defaults(tmp_path):
    shipped = os.path.join(os.path.dirname(__file__), "..", "packaging", "agent.conf")
    with open(shipped) as f:
        path = write_conf(tmp_path, f.read())
    assert load_config(path) == Config()


def test_config_is_parsed(tmp_path):
    path = write_conf(
        tmp_path,
        "[agent]\npoll_seconds = 60\nallow_insecure_http = yes\n"
        "[safety]\nallowed_groups = sudo, devs\nnever_touch = ubuntu,\n  ops\n",
    )
    config = load_config(path)
    assert config.poll_seconds == 60
    assert config.allow_insecure_http is True
    assert config.allowed_groups == ("sudo", "devs")
    assert config.never_touch == ("ubuntu", "ops")


@pytest.mark.parametrize(
    "text",
    [
        "[agent]\npoll_seconds = 1\n",
        "[agent]\npoll_seconds = soon\n",
        "[safety]\nallowed_groups = sudo; rm -rf /\n",
        "[safety]\nallowed_shells = bash\n",
        "not an ini file",
    ],
)
def test_invalid_config_is_rejected(tmp_path, text):
    with pytest.raises(ConfigError):
        load_config(write_conf(tmp_path, text))


def test_config_writable_by_others_is_rejected(tmp_path):
    path = write_conf(tmp_path, "[agent]\n", mode=0o666)
    with pytest.raises(ConfigError, match="owned by root"):
        load_config(path)


def test_config_not_owned_by_root_is_rejected(tmp_path):
    path = write_conf(tmp_path, "[agent]\n")
    os.chown(path, 1000, 1000)
    with pytest.raises(ConfigError, match="owned by root"):
        load_config(path)


def test_windows_defaults(tmp_path):
    config = load_config(str(tmp_path / "missing.conf"), windows=True)
    assert config.allowed_groups == ("Remote Desktop Users",)  # decision W-Q3
    assert config.allowed_shells == ()


def test_shipped_windows_config_file_matches_defaults(tmp_path):
    shipped = os.path.join(os.path.dirname(__file__), "..", "packaging", "windows", "agent.conf")
    with open(shipped) as f:
        path = write_conf(tmp_path, f.read(), mode=0o666)  # Windows: the folder's ACL protects it instead
    assert load_config(path, windows=True) == load_config(str(tmp_path / "missing.conf"), windows=True)


def test_windows_config_is_parsed(tmp_path):
    path = write_conf(
        tmp_path,
        "[safety]\nallowed_groups = Remote Desktop Users, Hyper-V Administrators, Lab PCs\n"
        "allowed_shells = /bin/bash\nnever_touch = Backup Admin, svc.sql\n",
    )
    config = load_config(path, windows=True)
    assert config.allowed_groups == ("Remote Desktop Users", "Hyper-V Administrators", "Lab PCs")
    assert config.never_touch == ("Backup Admin", "svc.sql")
    assert config.allowed_shells == ()  # no login shells on Windows


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[safety]\nallowed_groups = Administrators\n", "administrator switch"),
        ("[safety]\nallowed_groups = administrators\n", "administrator switch"),
        ("[safety]\nallowed_groups = bad|name\n", "invalid group"),
        ("[safety]\nnever_touch = a-name-longer-than-twenty\n", "invalid account"),
        ("[safety]\nnever_touch = ...\n", "invalid account"),
    ],
)
def test_invalid_windows_config_is_rejected(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        load_config(write_conf(tmp_path, text), windows=True)


# --- Storage -------------------------------------------------------------------------------


def identity():
    return Identity(
        server_url="https://vault.example.com",
        host_id="h1",
        name="web-01",
        agent_token="pma_x",
        admin_public_key="AAAA",
        admin_key_fingerprint="SHA256:x",
        enrolled_at="2026-11-28T00:00:00+00:00",
        poll_seconds=30,
    )


def test_enrollment_is_saved_privately(tmp_path):
    store = Store(str(tmp_path / "state"))
    key = keys.generate_agent_key()
    store.save_enrollment(identity(), key)

    assert stat.S_IMODE(os.stat(store.directory).st_mode) == 0o700
    for path in (store.key_path, store.identity_path, store.state_path):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert store.load_identity() == identity()
    assert keys.public_key_b64(store.load_key()) == keys.public_key_b64(key)
    assert store.load_state() == {}
    assert not [n for n in os.listdir(store.directory) if n.startswith(".tmp-")]


def test_state_round_trip_and_forget(tmp_path):
    store = Store(str(tmp_path / "state"))
    assert store.load_identity() is None
    store.save_enrollment(identity(), keys.generate_agent_key())
    store.save_state({"applied_generation": 3})
    assert store.load_state() == {"applied_generation": 3}
    store.forget()
    assert store.load_identity() is None and os.listdir(store.directory) == []


# --- Keys ----------------------------------------------------------------------------------


def test_fingerprint_matches_server_and_browser_format():
    spki = keys.public_key_b64(keys.generate_agent_key())
    expected = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(spki)).digest()).decode().rstrip("=")
    assert keys.fingerprint(spki) == expected
    assert keys.FINGERPRINT_RE.match(expected)


def test_only_p256_keys_are_accepted():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    p384 = ec.generate_private_key(ec.SECP384R1()).public_key()
    der = p384.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(keys.InvalidKey):
        keys.load_p256_public_key(base64.b64encode(der).decode())
    with pytest.raises(keys.InvalidKey):
        keys.load_p256_public_key("not base64!")
