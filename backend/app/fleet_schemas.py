"""Request/response models for Linux machine management."""

import uuid
from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

# base64 DER SubjectPublicKeyInfo of a P-256 key is 91 bytes (124 base64 chars); allow some slack.
PublicKey = Annotated[str, StringConstraints(min_length=40, max_length=200, pattern=r"^[A-Za-z0-9+/]+={0,2}$")]
# Raw r||s ECDSA P-256 signature: 64 bytes = 88 base64 chars.
Signature = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9+/]{86}==$")]
_ENVELOPE = r"^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$"
ProtectedPrivateKey = Annotated[str, StringConstraints(max_length=2_000, pattern=_ENVELOPE)]
# Display name chosen by the admin, e.g. "web-01" or "Build server".
MachineName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64, pattern=r"^[^\x00-\x1f\x7f]+$")
]
ShortText = Annotated[str, StringConstraints(max_length=64, pattern=r"^[^\x00-\x1f\x7f]*$")]
Hostname = Annotated[str, StringConstraints(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9._-]+$")]
LinuxName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}\$?$")]
PathText = Annotated[str, StringConstraints(max_length=4096, pattern=r"^[^\x00-\x1f\x7f]*$")]


# --- Admin signing key ---------------------------------------------------------------------


class SigningKeyCreate(BaseModel):
    public_key: PublicKey
    protected_private_key: ProtectedPrivateKey


class SigningKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    public_key: str
    fingerprint: str
    protected_private_key: str
    created_at: datetime


# --- Enrollment ----------------------------------------------------------------------------


class EnrollmentTokenCreate(BaseModel):
    name: MachineName


class EnrollmentTokenOut(BaseModel):
    id: uuid.UUID
    name: str
    expires_at: datetime
    used_at: datetime | None
    host_id: uuid.UUID | None


class EnrollmentTokenCreated(EnrollmentTokenOut):
    # Returned once; only its hash is stored.
    token: str


class TrustRequest(BaseModel):
    signature: Signature


# --- Hosts ---------------------------------------------------------------------------------


class InventoryUser(BaseModel):
    name: LinuxName
    uid: Annotated[int, Field(ge=0, le=4_294_967_295)]
    gecos: Annotated[str, StringConstraints(max_length=256, pattern=r"^[^\x00-\x1f\x7f]*$")] = ""
    home: PathText = ""
    shell: PathText = ""
    groups: Annotated[list[LinuxName], Field(max_length=256)] = []
    locked: bool = False
    password_set: bool = False
    account_expires: date | None = None
    password_max_days: Annotated[int, Field(ge=0, le=99_999)] | None = None
    # None when ~/.ssh/authorized_keys is missing or unsafe to read.
    ssh_key_count: Annotated[int, Field(ge=0, le=10_000)] | None = None
    # True for users this agent created (and so may change).
    managed: bool = False


class Inventory(BaseModel):
    # Local human users (UID 1000-59999). Never includes password hashes.
    users: Annotated[list[InventoryUser], Field(max_length=5_000)]


class HostOut(BaseModel):
    id: uuid.UUID
    name: str
    hostname: str
    os_name: str
    os_version: str
    agent_version: str
    agent_public_key: str
    agent_key_fingerprint: str
    trust_signature: str | None
    trusted_at: datetime | None
    applied_generation: int
    enrolled_at: datetime
    last_seen_at: datetime
    last_seen_ip: str | None
    desired_generation: int
    online: bool
    user_count: int | None


class UserResult(BaseModel):
    name: LinuxName
    status: Literal["applied", "failed"]
    error: Annotated[str, StringConstraints(max_length=500)] | None = None


class ApplyResults(BaseModel):
    """How applying one desired-state generation went, per user."""

    generation: Annotated[int, Field(ge=1)]
    # A whole-document problem (bad signature, wrong machine...); then `users` is empty.
    error: Annotated[str, StringConstraints(max_length=500)] | None = None
    users: Annotated[list[UserResult], Field(max_length=2_000)] = []


class HostReportOut(BaseModel):
    received_at: datetime
    applied_generation: int
    inventory: Inventory
    results: ApplyResults | None = None


class HostDetail(HostOut):
    report: HostReportOut | None


# --- Audit ---------------------------------------------------------------------------------


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    occurred_at: datetime
    actor: str
    action: str
    host_id: uuid.UUID | None
    host_name: str | None
    target: str | None
    outcome: str
    details: dict
    request_id: str | None
    ip: str | None


# --- Agent API -----------------------------------------------------------------------------


class AgentEnrollRequest(BaseModel):
    token: Annotated[str, StringConstraints(min_length=10, max_length=100)]
    public_key: PublicKey
    # The admin key fingerprint from the enrollment command. Checked before the token is used up.
    admin_key_fingerprint: Annotated[str, StringConstraints(pattern=r"^SHA256:[A-Za-z0-9+/]{43}$")]
    hostname: Hostname
    os_name: ShortText
    os_version: ShortText
    agent_version: ShortText


class AgentEnrollResponse(BaseModel):
    host_id: uuid.UUID
    name: str
    agent_token: str
    admin_public_key: str
    poll_seconds: int


class AgentReport(BaseModel):
    agent_version: ShortText
    os_name: ShortText
    os_version: ShortText
    applied_generation: Annotated[int, Field(ge=0)]
    inventory: Inventory
    results: ApplyResults | None = None


# --- Desired-state documents (signed in the browser) ---------------------------------------

# Ubuntu's useradd default NAME_REGEX, without the trailing "$" Samba machine accounts use.
Username = Annotated[str, StringConstraints(pattern=r"^[a-z_][a-z0-9_-]{0,31}$")]
# Full name only: no ":" (field separator), "," (GECOS sub-fields) or control characters.
Gecos = Annotated[str, StringConstraints(max_length=128, pattern=r"^[^:,\x00-\x1f\x7f]*$")]
Shell = Annotated[str, StringConstraints(pattern=r"^/[A-Za-z0-9._/-]{1,254}$")]
# v1.<ephemeral ECDH public key>.<iv>.<AES-GCM ciphertext>, all base64.
SealedHash = Annotated[
    str,
    StringConstraints(
        max_length=1_000, pattern=r"^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$"
    ),
]

RESERVED_USERNAMES = frozenset(
    "root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc gnats nobody "
    "systemd-network systemd-resolve systemd-timesync messagebus syslog sshd _apt polkitd".split()
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DocPassword(_Strict):
    # Changes only when a new password is set, so agents re-apply a password only when needed.
    id: uuid.UUID
    sealed_hash: SealedHash
    force_change: bool


class DocUser(_Strict):
    name: Username
    gecos: Gecos
    shell: Shell
    create_home: bool
    locked: bool
    password: DocPassword | None


class DocDeleted(_Strict):
    """A deleted user, kept until the machine has applied the deletion."""

    name: Username
    remove_home: bool
    kill_sessions: bool
    # Generation in which the user was deleted.
    since: Annotated[int, Field(ge=1)]


class DesiredState(_Strict):
    v: Literal[1]
    host_id: uuid.UUID
    generation: Annotated[int, Field(ge=1)]
    issued_at: datetime
    users: Annotated[list[DocUser], Field(max_length=1_000)]
    deleted: Annotated[list[DocDeleted], Field(max_length=1_000)]

    @model_validator(mode="after")
    def _check_names(self) -> "DesiredState":
        names = [u.name for u in self.users] + [d.name for d in self.deleted]
        if len(names) != len(set(names)):
            raise ValueError("each username may appear only once")
        reserved = sorted(set(names) & RESERVED_USERNAMES)
        if reserved:
            raise ValueError(f"reserved usernames: {', '.join(reserved)}")
        return self


class StateUpload(BaseModel):
    generation: Annotated[int, Field(ge=1)]
    # The exact JSON text that was signed.
    document: Annotated[str, StringConstraints(max_length=500_000)]
    signature: Signature


class StateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    generation: int
    document: str
    signature: str
    created_at: datetime
