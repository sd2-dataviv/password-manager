import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

MIN_KDF_ITERATIONS = 600_000
MAX_KDF_ITERATIONS = 10_000_000

Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        min_length=3,
        max_length=254,
        pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
    ),
]
# base64 of exactly 32 bytes (client-derived auth key)
AuthKey = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9+/]{43}=$")]
# base64 of exactly 16 bytes (KDF salt)
Salt = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9+/]{22}==$")]
Iterations = Annotated[int, Field(ge=MIN_KDF_ITERATIONS, le=MAX_KDF_ITERATIONS)]
# Client ciphertext envelope: v1.<base64 iv>.<base64 ciphertext>
_ENVELOPE = r"^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$"
ProtectedKey = Annotated[str, StringConstraints(max_length=512, pattern=_ENVELOPE)]
EncryptedData = Annotated[str, StringConstraints(max_length=100_000, pattern=_ENVELOPE)]


class PreloginRequest(BaseModel):
    email: Email


class PreloginResponse(BaseModel):
    kdf_salt: str
    kdf_iterations: int


class RegisterRequest(BaseModel):
    email: Email
    kdf_salt: Salt
    kdf_iterations: Iterations
    auth_key: AuthKey
    protected_vault_key: ProtectedKey


class LoginRequest(BaseModel):
    email: Email
    auth_key: AuthKey


class AccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    email: str
    kdf_salt: str
    kdf_iterations: int
    protected_vault_key: str


class SessionResponse(BaseModel):
    token: str
    idle_timeout_seconds: int
    account: AccountOut


class MeResponse(BaseModel):
    email: str
    idle_timeout_seconds: int


class ChangePasswordRequest(BaseModel):
    current_auth_key: AuthKey
    new_kdf_salt: Salt
    new_kdf_iterations: Iterations
    new_auth_key: AuthKey
    new_protected_vault_key: ProtectedKey


class ItemCreate(BaseModel):
    id: uuid.UUID
    data: EncryptedData


class ItemUpdate(BaseModel):
    data: EncryptedData
    revision: Annotated[int, Field(ge=1)]


class ItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    data: str
    revision: int
    created_at: datetime
    updated_at: datetime
    # Platform mode: given to this user by an admin (their email); read-only for the user.
    assigned_by: str | None = None
