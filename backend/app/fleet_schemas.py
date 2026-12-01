"""Request/response models for Linux machine management."""

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints, model_validator

from .schemas import Iterations, Salt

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
# A public key line as found on a machine (agents report only keys they would accept).
ReportedKey = Annotated[str, StringConstraints(max_length=16_384, pattern=r"^[^\x00-\x1f\x7f]+$")]


# --- Admin signing key ---------------------------------------------------------------------


class SigningKeyCreate(BaseModel):
    public_key: PublicKey
    protected_private_key: ProtectedPrivateKey
    # Platform mode (required there, refused in password mode): the private key is encrypted with
    # a key derived from the admins' signing passphrase, PBKDF2-SHA256 with these parameters.
    kdf_salt: Salt | None = None
    kdf_iterations: Iterations | None = None

    @model_validator(mode="after")
    def _kdf_together(self) -> "SigningKeyCreate":
        if (self.kdf_salt is None) != (self.kdf_iterations is None):
            raise ValueError("kdf_salt and kdf_iterations go together")
        return self


class SigningKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    public_key: str
    fingerprint: str
    protected_private_key: str
    kdf_salt: str | None
    kdf_iterations: int | None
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
    password_warn_days: Annotated[int, Field(ge=0, le=99_999)] | None = None
    # None when ~/.ssh/authorized_keys is missing or unsafe to read.
    ssh_key_count: Annotated[int, Field(ge=0, le=10_000)] | None = None
    # Agent 0.4+: the keys themselves (public), so a user can be adopted with them. None when
    # unreadable or over the report's size budget.
    ssh_keys: Annotated[list[ReportedKey], Field(max_length=100)] | None = None
    # True for users this agent created (and so may change).
    managed: bool = False


class InventoryGroup(BaseModel):
    name: LinuxName
    gid: Annotated[int, Field(ge=0, le=4_294_967_295)]
    members: Annotated[list[LinuxName], Field(max_length=2_000)] = []
    # True for groups this agent created.
    managed: bool = False


class AgentLimits(BaseModel):
    """What the machine's /etc/pm-agent/agent.conf allows (FR-20), so the app offers only that."""

    groups: Annotated[list[LinuxName], Field(max_length=200)] = []
    # Allowed shells that are also installed.
    shells: Annotated[list[PathText], Field(max_length=50)] = []
    # never_touch: users the app may not adopt or change (agent 0.4+).
    protected: Annotated[list[LinuxName], Field(max_length=500)] = []


DriftField = Literal[
    "exists", "uid", "gid", "gecos", "shell", "locked", "expires", "max_days", "warn_days", "sudo", "groups", "ssh_keys"
]


class DriftItem(BaseModel):
    """One setting that no longer matches what the agent applied (FR-15)."""

    field: DriftField
    expected: Any = None
    actual: Any = None


class InventoryDrift(BaseModel):
    users: Annotated[dict[LinuxName, Annotated[list[DriftItem], Field(max_length=20)]], Field(max_length=2_000)] = {}
    groups: Annotated[dict[LinuxName, Annotated[list[DriftItem], Field(max_length=5)]], Field(max_length=500)] = {}


class Inventory(BaseModel):
    # Local human users (UID 1000-59999). Never includes password hashes.
    users: Annotated[list[InventoryUser], Field(max_length=5_000)]
    # Groups in the human GID range (not users' private groups) and the allowed system groups.
    groups: Annotated[list[InventoryGroup], Field(max_length=500)] = []
    # Reported by agent 0.3+.
    limits: AgentLimits | None = None
    # Reported by agent 0.4+: only users and groups with drift are listed.
    drift: InventoryDrift | None = None


# How a machine is doing overall, for the machines list.
SyncSummary = Literal["synced", "pending", "failed", "drift", "refused"]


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
    # None until the machine has reported.
    sync: SyncSummary | None = None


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
    groups: Annotated[list[UserResult], Field(max_length=500)] = []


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
    actor_email: str | None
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
# One authorized_keys line: "<type> <base64> [comment]", no options. Agents check the key
# data itself (types, RSA size); the server checks the shape.
SshKey = Annotated[
    str,
    StringConstraints(
        max_length=16_384,
        pattern=r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com"
        r"|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,2}( [^\x00-\x1f\x7f]*)?$",
    ),
]
GroupName = Annotated[str, StringConstraints(pattern=r"^[a-z_][a-z0-9_-]{0,31}$")]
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
    # Version 2 (milestone 3). Absent in version 1 documents.
    sudo: bool = False
    groups: Annotated[list[GroupName], Field(max_length=64)] = []
    ssh_keys: Annotated[list[SshKey], Field(max_length=100)] = []
    expires: date | None = None
    max_days: Annotated[int, Field(ge=1, le=99_999)] | None = None
    warn_days: Annotated[int, Field(ge=0, le=99_999)] | None = None
    # Version 3 (milestone 4): take over an existing user (FR-14), and the generation in which
    # the admin asked to make the machine match this user again after drift (FR-16).
    adopted: StrictBool = False
    reapply: Annotated[int, Field(ge=1)] | None = None

    @model_validator(mode="after")
    def _check_access(self) -> "DocUser":
        if len(self.groups) != len(set(self.groups)):
            raise ValueError("a group is listed twice")
        if "sudo" in self.groups:
            raise ValueError("use the sudo setting for sudo")
        if len({" ".join(k.split(" ")[:2]) for k in self.ssh_keys}) != len(self.ssh_keys):
            raise ValueError("an SSH key is listed twice")
        return self


class DocGroup(_Strict):
    """A group the app creates and deletes on the machine (FR-9)."""

    name: GroupName
    gid: Annotated[int, Field(ge=1000, le=59_999)] | None = None
    # Version 3: re-create the group if it was deleted on the machine (FR-16).
    reapply: Annotated[int, Field(ge=1)] | None = None


class DocDeleted(_Strict):
    """A deleted user, kept until the machine has applied the deletion."""

    name: Username
    remove_home: bool
    kill_sessions: bool
    # Generation in which the user was deleted.
    since: Annotated[int, Field(ge=1)]


_V1_USER_FIELDS = {"name", "gecos", "shell", "create_home", "locked", "password"}
_V3_FIELDS = {"adopted", "reapply"}


class DesiredState(_Strict):
    v: Literal[1, 2, 3]
    host_id: uuid.UUID
    generation: Annotated[int, Field(ge=1)]
    issued_at: datetime
    users: Annotated[list[DocUser], Field(max_length=1_000)]
    deleted: Annotated[list[DocDeleted], Field(max_length=1_000)]
    groups: Annotated[list[DocGroup], Field(max_length=200)] = []

    @model_validator(mode="after")
    def _check_names(self) -> "DesiredState":
        if self.v == 1 and (
            "groups" in self.model_fields_set or any(u.model_fields_set - _V1_USER_FIELDS for u in self.users)
        ):
            raise ValueError("version 1 documents have no access settings or groups")
        if self.v < 3 and any(x.model_fields_set & _V3_FIELDS for x in [*self.users, *self.groups]):
            raise ValueError("adopted and reapply need a version 3 document")
        names = [u.name for u in self.users] + [d.name for d in self.deleted]
        if len(names) != len(set(names)):
            raise ValueError("each username may appear only once")
        group_names = [g.name for g in self.groups]
        if len(group_names) != len(set(group_names)):
            raise ValueError("each group may appear only once")
        reserved = sorted(set(names) & RESERVED_USERNAMES)
        if reserved:
            raise ValueError(f"reserved usernames: {', '.join(reserved)}")
        return self


class StateUpload(BaseModel):
    generation: Annotated[int, Field(ge=1)]
    # The exact JSON text that was signed (requests are limited to 1 MB in all).
    document: Annotated[str, StringConstraints(max_length=900_000)]
    signature: Signature


class StateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    generation: int
    document: str
    signature: str
    created_at: datetime
