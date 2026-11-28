"""SSH public key validation (FR-10), against keys made by the real ssh-keygen."""

import base64
import subprocess

import pytest

from pm_agent import sshkeys


def keygen(tmp_path, key_type: str, bits: int | None = None) -> tuple[str, str]:
    """A fresh public key line and the fingerprint ssh-keygen gives it."""
    path = tmp_path / f"{key_type}-{bits}"
    subprocess.run(
        [
            "ssh-keygen",
            "-q",
            "-t",
            key_type,
            *(["-b", str(bits)] if bits else []),
            "-N",
            "",
            "-C",
            "me@laptop",
            "-f",
            path,
        ],
        check=True,
    )
    line = (tmp_path / f"{path.name}.pub").read_text().strip()
    fp = subprocess.run(["ssh-keygen", "-l", "-f", f"{path}.pub"], capture_output=True, text=True, check=True)
    return line, fp.stdout.split()[1]


@pytest.mark.parametrize(
    ("key_type", "bits"), [("ed25519", None), ("ecdsa", 256), ("ecdsa", 384), ("ecdsa", 521), ("rsa", 3072)]
)
def test_accepts_modern_keys_with_ssh_keygen_fingerprints(tmp_path, key_type, bits):
    line, fingerprint = keygen(tmp_path, key_type, bits)
    assert sshkeys.check_key(line) == fingerprint
    assert sshkeys.check_key(line.rsplit(" ", 1)[0]) == fingerprint  # without a comment


def test_rejects_short_rsa_keys(tmp_path):
    line, _ = keygen(tmp_path, "rsa", 2048)
    with pytest.raises(sshkeys.SshKeyError, match="at least 3072 bits"):
        sshkeys.check_key(line)


def test_rejects_malformed_and_dangerous_lines(tmp_path):
    good, _ = keygen(tmp_path, "ed25519")
    key_type, blob, _comment = good.split(" ", 2)
    bad = [
        f'command="/bin/sh" {good}',  # options grant or restrict access: never via the app
        f"no-pty {good}",
        f"{key_type}  {blob}",
        f"{key_type} {blob} comment\nssh-ed25519 {blob}",  # a second line smuggled in
        f"{key_type} {blob[:-8]}",
        f"ssh-rsa {blob}",  # type doesn't match the data
        f"{key_type} {blob}AAAA",
        f"{key_type} not-base64!",
        "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
        f"{key_type} {base64.b64encode(base64.b64decode(blob) + b'x').decode()}",  # trailing bytes
        "",
    ]
    for line in bad:
        with pytest.raises(sshkeys.SshKeyError):
            sshkeys.check_key(line)


def test_lists_are_limited_and_unique(tmp_path):
    line, _ = keygen(tmp_path, "ed25519")
    sshkeys.check_keys((line,))
    with pytest.raises(sshkeys.SshKeyError, match="twice"):
        sshkeys.check_keys((line, line.rsplit(" ", 1)[0] + " other-comment"))
    with pytest.raises(sshkeys.SshKeyError, match="at most"):
        sshkeys.check_keys((line,) * (sshkeys.MAX_KEYS + 1))
