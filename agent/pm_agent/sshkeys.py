"""SSH public keys (FR-10): validation, and writing them to a user's authorized_keys.

Keys are written as the target user (privileges dropped with setpriv), into ~/.ssh through a
temporary file that is renamed into place. A home directory belongs to its user, who could
plant symlinks there; acting as that user means such tricks can only ever touch the user's own
files, never /etc/shadow or another user's. The keys the app manages sit between two marker
lines; anything the user added outside them is kept.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct

BEGIN = "# BEGIN pm-agent: keys managed in the password manager"
END = "# END pm-agent"
MAX_KEYS = 100
MAX_KEY_LENGTH = 16_384
MIN_RSA_BITS = 3072

# Accepted key types and what their encoded blob must start with. No options prefix (such as
# command= or from=) is accepted: a line is exactly "<type> <base64> [comment]".
_TYPES = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}
_LINE_RE = re.compile(r"^(?P<type>[a-z0-9@.-]+) (?P<blob>[A-Za-z0-9+/]+={0,2})(?: (?P<comment>[^\x00-\x1f\x7f]*))?$")


class SshKeyError(ValueError):
    """An SSH key that is malformed or not allowed."""


def _read_string(blob: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(blob):
        raise SshKeyError("key data is truncated")
    (length,) = struct.unpack(">I", blob[offset : offset + 4])
    end = offset + 4 + length
    if end > len(blob):
        raise SshKeyError("key data is truncated")
    return blob[offset + 4 : end], end


def check_key(line: str) -> str:
    """Validate one authorized_keys line; returns its SHA256 fingerprint (as ssh-keygen -l)."""
    if len(line) > MAX_KEY_LENGTH:
        raise SshKeyError("key is too long")
    match = _LINE_RE.match(line)
    if not match:
        raise SshKeyError('expected "<type> <key> [comment]" on one line, without options')
    key_type = match["type"]
    if key_type not in _TYPES:
        raise SshKeyError(f"key type {key_type} is not allowed")
    try:
        blob = base64.b64decode(match["blob"], validate=True)
    except (binascii.Error, ValueError):
        raise SshKeyError("key data is not valid base64") from None
    inner_type, offset = _read_string(blob, 0)
    if inner_type.decode("ascii", errors="replace") != key_type:
        raise SshKeyError("key data does not match its type")
    if key_type == "ssh-rsa":
        _exponent, offset = _read_string(blob, offset)
        modulus, offset = _read_string(blob, offset)
        bits = int.from_bytes(modulus, "big").bit_length()
        if bits < MIN_RSA_BITS:
            raise SshKeyError(f"RSA keys need at least {MIN_RSA_BITS} bits (this one has {bits})")
    elif key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        point, offset = _read_string(blob, offset)
        if len(point) != 32:
            raise SshKeyError("ed25519 key has the wrong length")
        if key_type.startswith("sk-"):
            _application, offset = _read_string(blob, offset)
    else:
        curve, offset = _read_string(blob, offset)
        if curve.decode("ascii", errors="replace") != key_type.split("-")[-1].split("@")[0]:
            raise SshKeyError("key curve does not match its type")
        _point, offset = _read_string(blob, offset)
        if key_type.startswith("sk-"):
            _application, offset = _read_string(blob, offset)
    if offset != len(blob):
        raise SshKeyError("key data has trailing bytes")
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def parse_authorized_keys(text: str) -> tuple[list[str] | None, list[str]]:
    """(lines inside the managed block, lines outside it). The block is None if its markers are
    damaged. Blank lines and comments outside the block are left out."""
    block: list[str] = []
    outside: list[str] = []
    inside = damaged = False
    for raw in text.splitlines():
        line = raw.strip()
        if raw == BEGIN:
            damaged |= inside
            inside = True
        elif raw == END:
            damaged |= not inside
            inside = False
        elif inside:
            block.append(line)
        elif line and not line.startswith("#"):
            outside.append(line)
    return (None if damaged or inside else block), outside


def valid_keys(lines: list[str], limit: int = MAX_KEYS) -> list[str]:
    """The lines that are keys the app accepts (no options), each key once."""
    keys, seen = [], set()
    for line in lines:
        try:
            fp = check_key(line)
        except SshKeyError:
            continue
        if fp not in seen and len(keys) < limit:
            seen.add(fp)
            keys.append(line)
    return keys


def check_keys(keys: tuple[str, ...]) -> None:
    if len(keys) > MAX_KEYS:
        raise SshKeyError(f"at most {MAX_KEYS} keys per user")
    seen = set()
    for i, line in enumerate(keys, 1):
        try:
            fp = check_key(line)
        except SshKeyError as exc:
            raise SshKeyError(f"SSH key {i}: {exc}") from None
        if fp in seen:
            raise SshKeyError(f"SSH key {i} is listed twice")
        seen.add(fp)


# Runs as the target user: `python3 -I -c WRITER <home>`, managed keys on stdin (one per line).
# A line outside the block that holds the same key as a managed one is dropped, so removing a
# key in the app really revokes it (and adopting a user moves their keys into the block).
WRITER = r"""
import os, stat, sys
BEGIN, END = sys.argv[2], sys.argv[3]
keys = [k for k in sys.stdin.read().split("\n") if k]
blobs = {k.split(" ")[1] for k in keys}
def fail(message):
    sys.stderr.write(message + "\n")
    sys.exit(1)
try:
    os.chdir(sys.argv[1])
except OSError as exc:
    fail("cannot open the home directory: %s" % exc.strerror)
if not keys and not os.path.lexists(".ssh"):
    sys.exit(0)  # nothing to remove, and no reason to create ~/.ssh
try:
    os.mkdir(".ssh", 0o700)
except FileExistsError:
    pass
except OSError as exc:
    fail("cannot create ~/.ssh: %s" % exc.strerror)
st = os.lstat(".ssh")
if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
    fail("~/.ssh is not a directory owned by the user (or is a symlink)")
d = os.open(".ssh", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
os.fchmod(d, st.st_mode & 0o755)  # sshd refuses group/world-writable directories
try:
    f = os.open("authorized_keys", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
except FileNotFoundError:
    old = ""
except OSError:
    fail("~/.ssh/authorized_keys is not a regular file (or is a symlink)")
else:
    if not stat.S_ISREG(os.fstat(f).st_mode):
        fail("~/.ssh/authorized_keys is not a regular file")
    data = os.read(f, 1000001)
    os.close(f)
    if len(data) > 1000000:
        fail("~/.ssh/authorized_keys is too large")
    old = data.decode("utf-8", "surrogateescape")
lines = old.split("\n")
if lines and lines[-1] == "":
    lines.pop()
kept, inside = [], False
for line in lines:
    if line == BEGIN:
        if inside:
            fail("~/.ssh/authorized_keys has damaged pm-agent markers; fix them by hand")
        inside = True
    elif line == END:
        if not inside:
            fail("~/.ssh/authorized_keys has damaged pm-agent markers; fix them by hand")
        inside = False
    elif not inside and not blobs.intersection(line.split()):
        kept.append(line)
if inside:
    fail("~/.ssh/authorized_keys has damaged pm-agent markers; fix them by hand")
if keys:
    kept += [BEGIN] + keys + [END]
text = "\n".join(kept) + ("\n" if kept else "")
if text == old:
    sys.exit(0)
tmp = "authorized_keys.pm-agent-%d" % os.getpid()
f = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=d)
try:
    os.write(f, text.encode("utf-8", "surrogateescape"))
    os.fsync(f)
finally:
    os.close(f)
os.rename(tmp, "authorized_keys", src_dir_fd=d, dst_dir_fd=d)
os.fsync(d)
"""
