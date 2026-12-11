"""Immutable-ish domain records shared by the guard and acceptance harness."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class TokenState(StrEnum):
    ACTIVE = "active"
    RESETTING = "resetting"
    FENCED = "fenced"
    FAILED = "failed"


class DeviceRole(StrEnum):
    PRIMARY = "primary"
    STANDBY = "standby"
    INDEPENDENT = "independent"


class DeviceState(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    FAILED = "failed"


class KeyState(StrEnum):
    ACTIVE = "active"
    ROTATED = "rotated"
    REVOKED = "revoked"
    DESTROYED = "destroyed"


class KeyPurpose(StrEnum):
    SIGN = "sign"
    VERIFY = "verify"
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    WRAP = "wrap"
    UNWRAP = "unwrap"


class SessionState(StrEnum):
    ACTIVE = "active"
    FENCED = "fenced"
    CLOSED = "closed"


class LoginState(StrEnum):
    ACTIVE = "active"
    INVALID = "invalid"
    LOGGED_OUT = "logged_out"


class OperationState(StrEnum):
    ACTIVE = "active"
    COMPLETED = "completed"
    ABORTED = "aborted"
    FENCED = "fenced"
    UNCERTAIN = "uncertain"


class JournalStatus(StrEnum):
    IN_FLIGHT = "in_flight"
    COMPLETED = "completed"
    UNCERTAIN = "uncertain"
    FAILED = "failed"


class OutcomeStatus(StrEnum):
    SUCCESS = "success"
    REPLAYED = "replayed"
    UNCERTAIN = "uncertain"
    REJECTED = "rejected"


PURPOSE_BY_MODE = {
    "sign": KeyPurpose.SIGN,
    "verify": KeyPurpose.VERIFY,
    "encrypt": KeyPurpose.ENCRYPT,
    "decrypt": KeyPurpose.DECRYPT,
    "wrap": KeyPurpose.WRAP,
    "unwrap": KeyPurpose.UNWRAP,
}


@dataclass(frozen=True, slots=True)
class TokenEpoch:
    token_id: str
    generation: int
    device_id: str
    state: TokenState
    reason: str
    created_at: float

    def fingerprint(self) -> tuple[str, int, str]:
        return (self.token_id, self.generation, self.device_id)

    def estimated_size(self) -> int:
        return (
            len(self.token_id) + len(self.device_id) + len(self.reason) + 80
        )


@dataclass(slots=True)
class Device:
    device_id: str
    role: DeviceRole
    token_id: str
    state: DeviceState = DeviceState.HEALTHY
    endpoint: str = ""


@dataclass(slots=True)
class KeyVersion:
    key_version_id: str
    label: str
    tenant_id: str
    purpose: KeyPurpose
    version: int
    material: bytes
    token_id: str
    state: KeyState = KeyState.ACTIVE
    device_ids: tuple[str, ...] = ()
    created_at: float = 0.0
    revoked_at: float | None = None

    def estimated_size(self) -> int:
        return (
            len(self.key_version_id) + len(self.label) + len(self.tenant_id)
            + len(self.purpose.value) + len(self.token_id) + len(self.material)
            + sum(len(device_id) for device_id in self.device_ids) + 96
        )


@dataclass(slots=True)
class LabelBinding:
    label: str
    tenant_id: str
    purpose: KeyPurpose
    current_key_version_id: str
    generation: int
    updated_at: float

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.tenant_id, self.label, self.purpose.value)

    def estimated_size(self) -> int:
        return (
            len(self.label) + len(self.tenant_id)
            + len(self.purpose.value) + len(self.current_key_version_id) + 64
        )


@dataclass(slots=True)
class LoginContext:
    login_id: str
    session_id: str
    tenant_id: str
    principal: str
    credential_generation: int
    state: LoginState = LoginState.ACTIVE
    created_at: float = 0.0

    def estimated_size(self) -> int:
        return (
            len(self.login_id) + len(self.session_id) + len(self.tenant_id)
            + len(self.principal) + 64
        )


@dataclass(slots=True)
class SessionRecord:
    session_id: str
    worker_id: str
    tenant_id: str
    token_id: str
    device_id: str
    generation: int
    login_id: str | None = None
    logged_in: bool = False
    state: SessionState = SessionState.ACTIVE
    shared: bool = True
    created_at: float = 0.0
    last_seen: float = 0.0
    fence_reason: str | None = None

    def estimated_size(self) -> int:
        return sum(len(value) for value in (
            self.session_id, self.worker_id, self.tenant_id, self.token_id,
            self.device_id, self.login_id or "", self.fence_reason or "",
        )) + 96


@dataclass(frozen=True, slots=True)
class HandleRef:
    """Caller-held handle ticket.

    ``value`` is the PKCS#11 numeric object handle.  ``incarnation`` is the
    guard-owned identity of that exact allocation.  A reused numeric value gets
    a new incarnation and can never inherit the old ticket's permissions.
    """

    value: int
    incarnation: int
    token_id: str
    tenant_id: str
    key_version_id: str
    label: str
    purpose: KeyPurpose
    session_id: str
    generation: int
    device_id: str

    def estimated_size(self) -> int:
        return sum(len(value) if isinstance(value, str) else 24 for value in (
            self.token_id, self.tenant_id, self.key_version_id, self.label,
            self.purpose.value, self.session_id, self.device_id,
        )) + 80


@dataclass(slots=True)
class HandleBinding:
    ref: HandleRef
    active: bool = True
    created_at: float = 0.0
    fence_reason: str | None = None

    def estimated_size(self) -> int:
        return self.ref.estimated_size() + 48


@dataclass(slots=True)
class OperationLease:
    operation_id: str
    mode: str
    tenant_id: str
    worker_id: str
    session_id: str
    token_id: str
    generation: int
    device_id: str
    handle_ref: HandleRef
    key_version_id: str
    state: OperationState = OperationState.ACTIVE
    created_at: float = 0.0
    updated_at: float = 0.0
    chunk_count: int = 0
    bytes_processed: int = 0
    fence_reason: str | None = None
    backend_state: Any = None

    def estimated_size(self) -> int:
        return (
            len(self.operation_id) + len(self.mode) + len(self.tenant_id)
            + len(self.worker_id) + len(self.session_id) + len(self.token_id)
            + len(self.device_id) + len(self.key_version_id)
            + self.handle_ref.estimated_size() + 128
        )


@dataclass(frozen=True, slots=True)
class Receipt:
    request_id: str
    tenant_id: str
    status: OutcomeStatus
    output: bytes
    operation: str
    key_version_id: str
    label: str
    purpose: str
    token_id: str
    generation: int
    device_id: str
    session_id: str
    created_at: float
    replayed: bool = False

    def estimated_size(self) -> int:
        return (
            len(self.request_id) + len(self.tenant_id) + len(self.operation)
            + len(self.key_version_id) + len(self.label) + len(self.purpose)
            + len(self.token_id) + len(self.device_id) + len(self.session_id)
            + len(self.output) + 128
        )


@dataclass(slots=True)
class JournalEntry:
    request_id: str
    tenant_id: str
    operation: str
    status: JournalStatus
    created_at: float
    updated_at: float
    receipt: Receipt | None = None
    uncertainty_reason: str | None = None

    def estimated_size(self) -> int:
        return (
            len(self.request_id) + len(self.tenant_id) + len(self.operation)
            + len(self.uncertainty_reason or "")
            + (self.receipt.estimated_size() if self.receipt else 64)
        )


@dataclass(frozen=True, slots=True)
class OperationResult:
    status: OutcomeStatus
    output: bytes
    operation: str
    request_id: str | None
    operation_id: str | None
    tenant_id: str
    session_id: str
    token_id: str
    generation: int
    device_id: str
    key_version_id: str
    label: str
    purpose: str
    replayed: bool = False
    chunk_index: int | None = None

    def signature_hex(self) -> str:
        return self.output.hex()


@dataclass(slots=True)
class AuditEvent:
    seq: int
    at: float
    kind: str
    tenant_id: str | None
    detail: str


@dataclass(frozen=True, slots=True)
class FailoverReport:
    token_id: str
    old_generation: int
    new_generation: int
    old_device_id: str
    new_device_id: str
    reason: str
    duration_ms: float
    deadline_seconds: float
    within_deadline: bool
    fenced_sessions: int
    invalidated_logins: int
    fenced_handles: int
    fenced_operations: int
    replicated_key_versions: int
    audit_events: int
