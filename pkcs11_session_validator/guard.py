"""Authoritative PKCS#11 ownership and generation guard."""

from __future__ import annotations

import secrets
import threading
import uuid
from collections import deque
from dataclasses import asdict, dataclass, replace
from typing import Any, Callable

from .bounded import BoundedRegistry
from .clock import MonotonicClock
from .concurrency import ReadWriteLock
from .crypto import (
    SimCrypto,
    StreamingOpener,
    StreamingSealer,
    StreamingSigner,
)
from .errors import (
    AuthorizationError,
    CryptoVerificationError,
    HandleReusedError,
    InvalidHandleError,
    KeyRevokedError,
    KeyVersionNotCurrentError,
    NotLoggedInError,
    OperationFencedError,
    OperationUncertain,
    Pkcs11GuardError,
    ResourceLimitExceeded,
    SessionFencedError,
    StaleGenerationError,
    UnknownOperationError,
    UnknownSessionError,
)
from .faults import FaultPlan, SimulatedTimeout
from .limits import ResourceLimits
from .models import (
    AuditEvent,
    Device,
    DeviceRole,
    DeviceState,
    HandleBinding,
    HandleRef,
    JournalEntry,
    JournalStatus,
    KeyPurpose,
    KeyState,
    KeyVersion,
    LabelBinding,
    LoginContext,
    LoginState,
    OperationLease,
    OperationResult,
    OperationState,
    OutcomeStatus,
    PURPOSE_BY_MODE,
    Receipt,
    SessionRecord,
    SessionState,
    TokenEpoch,
    TokenState,
    FailoverReport,
)

DEFAULT_TOKEN_ID = "hsm-token-01"


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:18]}"


class HandleAllocator:
    """Models CK_OBJECT_HANDLE allocation and numeric-value reuse."""

    __slots__ = ("_next_value", "_free_values", "_lock")

    def __init__(self) -> None:
        self._next_value = 1
        self._free_values: deque[int] = deque()
        self._lock = threading.Lock()

    def allocate(self) -> int:
        with self._lock:
            if self._free_values:
                return self._free_values.popleft()
            value = self._next_value
            self._next_value += 1
            return value

    def release(self, value: int) -> None:
        with self._lock:
            self._free_values.append(value)

    def reset(self) -> None:
        with self._lock:
            self._next_value = 1
            self._free_values.clear()

    def free_count(self) -> int:
        with self._lock:
            return len(self._free_values)


@dataclass(slots=True)
class Authorization:
    session: SessionRecord
    login: LoginContext
    epoch: TokenEpoch
    binding: HandleBinding | None
    key: KeyVersion | None


class Pkcs11Guard:
    """Validates every guarded PKCS#11-style operation.

    All identity checks use server-side records.  A caller-supplied handle is
    only a ticket: its numeric value and incarnation are checked against the
    current binding.  Topology transitions hold the exclusive operation lock
    and fence all records from the previous token generation.
    """

    def __init__(
        self,
        limits: ResourceLimits | None = None,
        clock: MonotonicClock | None = None,
        crypto: SimCrypto | None = None,
        fault_plan: FaultPlan | None = None,
    ) -> None:
        self.limits = limits or ResourceLimits()
        self.clock = clock or MonotonicClock()
        self.crypto = crypto or SimCrypto()
        self.fault_plan = fault_plan
        self._rw = ReadWriteLock()
        self._state = threading.RLock()

        limit = self.limits
        self._tokens = BoundedRegistry(
            "token_epochs", limit.max_token_epochs, limit.max_registry_bytes,
            lambda key, value: len(key) + value.estimated_size(),
        )
        self._devices = BoundedRegistry(
            "devices", limit.max_devices, limit.max_registry_bytes,
            lambda key, value: len(key) + len(value.device_id) + len(value.endpoint),
        )
        self._sessions = BoundedRegistry(
            "sessions", limit.max_sessions, limit.max_registry_bytes,
            lambda key, value: len(key) + value.estimated_size(),
        )
        self._logins = BoundedRegistry(
            "login_contexts", limit.max_login_contexts, limit.max_registry_bytes,
            lambda key, value: len(key) + value.estimated_size(),
        )
        self._handles = BoundedRegistry(
            "object_handles", limit.max_handles, limit.max_registry_bytes,
            lambda key, value: len(key[0]) + 24 + value.estimated_size(),
        )
        self._keys = BoundedRegistry(
            "key_versions", limit.max_key_versions, limit.max_registry_bytes,
            lambda key, value: len(key) + value.estimated_size(),
        )
        self._labels = BoundedRegistry(
            "label_bindings", limit.max_label_bindings, limit.max_registry_bytes,
            lambda key, value: len(key[0]) + len(key[1]) + len(key[2])
            + value.estimated_size(),
        )
        self._operations = BoundedRegistry(
            "waiting_operations", limit.max_waiting_operations,
            limit.max_registry_bytes,
            lambda key, value: len(key) + value.estimated_size(),
        )
        self._journal = BoundedRegistry(
            "idempotency_records", limit.max_idempotency_records,
            limit.max_registry_bytes,
            lambda key, value: len(key[0]) + len(key[1]) + value.estimated_size(),
        )
        self._audit: deque[AuditEvent] = deque(maxlen=limit.max_audit_events)
        self._audit_seq = 0
        self._current_epochs: dict[str, TokenEpoch] = {}
        self._handle_seq = 0
        self._allocators: dict[str, HandleAllocator] = {}

    def _allocator_for(self, token_id: str) -> HandleAllocator:
        allocator = self._allocators.get(token_id)
        if allocator is None:
            allocator = HandleAllocator()
            self._allocators[token_id] = allocator
        return allocator

    # ------------------------------------------------------------------ audit

    def _audit_locked(self, kind: str, tenant_id: str | None, detail: str) -> None:
        self._audit_seq += 1
        self._audit.append(
            AuditEvent(self._audit_seq, self.clock.now(), kind, tenant_id, detail)
        )

    def audit_events(self) -> list[AuditEvent]:
        with self._state:
            return list(self._audit)

    # ------------------------------------------------------------- topology

    def add_device(
        self,
        device_id: str,
        role: DeviceRole = DeviceRole.INDEPENDENT,
        token_id: str = DEFAULT_TOKEN_ID,
        endpoint: str = "",
        state: DeviceState = DeviceState.HEALTHY,
    ) -> Device:
        with self._rw.write(), self._state:
            device = Device(device_id, role, token_id, state, endpoint)
            self._devices.put(device_id, device)
            self._audit_locked("device_added", None, f"{device_id} role={role.value}")
            return device

    def register_token(
        self,
        token_id: str = DEFAULT_TOKEN_ID,
        device_id: str = "device-primary",
        generation: int = 1,
        reason: str = "bootstrap",
    ) -> TokenEpoch:
        with self._rw.write(), self._state:
            if token_id in self._current_epochs:
                return self._current_epochs[token_id]
            if len(self._current_epochs) >= self.limits.max_tokens:
                raise ResourceLimitExceeded(
                    f"token limit reached: {self.limits.max_tokens}"
                )
            if device_id not in self._devices:
                role = DeviceRole.PRIMARY if generation == 1 else DeviceRole.STANDBY
                self._devices.put(
                    device_id, Device(device_id, role, token_id, DeviceState.HEALTHY)
                )
            epoch = TokenEpoch(
                token_id, generation, device_id, TokenState.ACTIVE, reason,
                self.clock.now(),
            )
            self._current_epochs[token_id] = epoch
            self._tokens.put(f"{token_id}:{generation}", epoch)
            self._audit_locked(
                "token_registered", None,
                f"{token_id} gen={generation} device={device_id}",
            )
            return epoch

    def bootstrap_cluster(self) -> None:
        """Create the common primary/standby plus an unaffected tenant device."""
        self.add_device(
            "device-primary", DeviceRole.PRIMARY, DEFAULT_TOKEN_ID,
            endpoint="hsm://primary",
        )
        self.add_device(
            "device-standby", DeviceRole.STANDBY, DEFAULT_TOKEN_ID,
            endpoint="hsm://standby",
        )
        self.add_device(
            "device-other", DeviceRole.INDEPENDENT, "hsm-other",
            endpoint="hsm://other-tenant",
        )
        self.register_token(DEFAULT_TOKEN_ID, "device-primary", 1)
        self.register_token("hsm-other", "device-other", 1)

    def current_epoch(self, token_id: str = DEFAULT_TOKEN_ID) -> TokenEpoch:
        with self._state:
            epoch = self._current_epochs.get(token_id)
            if epoch is None:
                raise UnknownSessionError(f"unknown token {token_id}")
            return epoch

    def reset_token(self, token_id: str = DEFAULT_TOKEN_ID,
                    reason: str = "token-reset") -> FailoverReport:
        with self._rw.write(), self._state:
            old = self._current_epochs.get(token_id)
            if old is None:
                raise InvalidHandleError(f"unknown token {token_id}")
            return self._advance_epoch_locked(
                token_id, old.device_id, reason, reset_device=False
            )

    def failover_token(
        self,
        token_id: str = DEFAULT_TOKEN_ID,
        standby_device_id: str = "device-standby",
        reason: str = "primary-standby-switch",
    ) -> FailoverReport:
        with self._rw.write(), self._state:
            old = self._current_epochs.get(token_id)
            if old is None:
                raise InvalidHandleError(f"unknown token {token_id}")
            if standby_device_id not in self._devices:
                raise InvalidHandleError(f"unknown standby device {standby_device_id}")
            primary = self._devices.get(old.device_id)
            if primary is not None:
                primary.state = DeviceState.FAILED
            standby = self._devices.get(standby_device_id)
            if standby is not None:
                standby.state = DeviceState.HEALTHY
            return self._advance_epoch_locked(
                token_id, standby_device_id, reason, reset_device=True
            )

    def _advance_epoch_locked(
        self, token_id: str, new_device_id: str, reason: str,
        *, reset_device: bool,
    ) -> FailoverReport:
        started = self.clock.now()
        old = self._current_epochs[token_id]
        now = self.clock.now()
        old_fenced = replace(old, state=TokenState.FENCED, reason=reason)
        self._tokens.put(
            f"{token_id}:{old.generation}", old_fenced, replace=True
        )
        new_generation = old.generation + 1
        new_epoch = TokenEpoch(
            token_id, new_generation, new_device_id, TokenState.ACTIVE,
            reason, now,
        )
        self._current_epochs[token_id] = new_epoch
        self._tokens.put(f"{token_id}:{new_generation}", new_epoch)

        fenced_sessions = 0
        invalidated_logins = 0
        for session in self._sessions.values():
            if (session.token_id == token_id and session.generation == old.generation
                    and session.state == SessionState.ACTIVE):
                session.state = SessionState.FENCED
                session.fence_reason = reason
                fenced_sessions += 1
                if session.login_id:
                    login = self._logins.get(session.login_id)
                    if login is not None and login.state == LoginState.ACTIVE:
                        login.state = LoginState.INVALID
                        invalidated_logins += 1

        fenced_handles = 0
        for handle_key, binding in self._handles.items():
            if (binding.ref.token_id == token_id
                    and binding.ref.generation == old.generation):
                binding.active = False
                binding.fence_reason = reason
                self._handles.discard(handle_key)
                fenced_handles += 1
        if reset_device:
            allocator = self._allocators.get(token_id)
            if allocator is not None:
                allocator.reset()

        fenced_operations = 0
        for operation in self._operations.values():
            if (operation.token_id == token_id
                    and operation.generation == old.generation
                    and operation.state == OperationState.ACTIVE):
                operation.state = OperationState.FENCED
                operation.fence_reason = reason
                fenced_operations += 1

        replicated_keys = 0
        for key in self._keys.values():
            if key.token_id == token_id and new_device_id not in key.device_ids:
                key.device_ids = tuple(dict.fromkeys(key.device_ids + (new_device_id,)))
                replicated_keys += 1

        elapsed_ms = max(0.0, (self.clock.now() - started) * 1000.0)
        deadline_ms = self.limits.switch_deadline_seconds * 1000.0
        report = FailoverReport(
            token_id=token_id,
            old_generation=old.generation,
            new_generation=new_generation,
            old_device_id=old.device_id,
            new_device_id=new_device_id,
            reason=reason,
            duration_ms=elapsed_ms,
            deadline_seconds=self.limits.switch_deadline_seconds,
            within_deadline=elapsed_ms <= deadline_ms,
            fenced_sessions=fenced_sessions,
            invalidated_logins=invalidated_logins,
            fenced_handles=fenced_handles,
            fenced_operations=fenced_operations,
            replicated_key_versions=replicated_keys,
            audit_events=len(self._audit),
        )
        self._audit_locked(
            "token_epoch_advanced", None,
            f"{token_id} {old.generation}->{new_generation} "
            f"device={new_device_id} reason={reason} "
            f"sessions={fenced_sessions} handles={fenced_handles} "
            f"ops={fenced_operations}",
        )
        return report

    # ------------------------------------------------------------- key catalog

    def create_key(
        self,
        *,
        tenant_id: str,
        label: str,
        purpose: KeyPurpose = KeyPurpose.SIGN,
        version: int = 1,
        key_version_id: str | None = None,
        material: bytes | None = None,
        token_id: str = DEFAULT_TOKEN_ID,
        device_ids: tuple[str, ...] | None = None,
        state: KeyState = KeyState.ACTIVE,
    ) -> KeyVersion:
        with self._rw.write(), self._state:
            return self._create_key_locked(
                tenant_id=tenant_id,
                label=label,
                purpose=purpose,
                version=version,
                key_version_id=key_version_id,
                material=material,
                token_id=token_id,
                device_ids=device_ids,
                state=state,
            )

    def _create_key_locked(
        self, *, tenant_id, label, purpose, version, key_version_id, material,
        token_id, device_ids, state,
    ) -> KeyVersion:
        now = self.clock.now()
        epoch = self._current_epochs.get(token_id)
        if key_version_id is None:
            key_version_id = f"{tenant_id}:{label}:{purpose.value}:v{version}"
        if key_version_id in self._keys:
            raise KeyError(f"key version already exists: {key_version_id}")
        if material is None:
            material = secrets.token_bytes(32)
        if device_ids is None:
            device_ids = (epoch.device_id,) if epoch is not None else ()
        key = KeyVersion(
            key_version_id=key_version_id,
            label=label,
            tenant_id=tenant_id,
            purpose=purpose,
            version=version,
            material=material,
            token_id=token_id,
            state=state,
            device_ids=tuple(device_ids),
            created_at=now,
        )
        self._keys.put(key.key_version_id, key)
        binding = LabelBinding(
            label=label,
            tenant_id=tenant_id,
            purpose=purpose,
            current_key_version_id=key.key_version_id,
            generation=epoch.generation if epoch else 0,
            updated_at=now,
        )
        self._labels.put(binding.key, binding, replace=True)
        self._audit_locked(
            "key_created", tenant_id,
            f"{key.key_version_id} label={label} purpose={purpose.value}",
        )
        return key

    def rotate_label(
        self,
        *,
        tenant_id: str,
        label: str,
        purpose: KeyPurpose = KeyPurpose.SIGN,
        material: bytes | None = None,
        revoke_previous: bool = False,
        reason: str = "label-rotation",
    ) -> tuple[KeyVersion, KeyVersion]:
        with self._rw.write(), self._state:
            binding = self._labels.require((tenant_id, label, purpose.value))
            old = self._keys.require(binding.current_key_version_id)
            new_version = old.version + 1
            new_id = f"{tenant_id}:{label}:{purpose.value}:v{new_version}"
            new_key = self._create_key_locked(
                tenant_id=tenant_id,
                label=label,
                purpose=purpose,
                version=new_version,
                key_version_id=new_id,
                material=material,
                token_id=old.token_id,
                device_ids=tuple(dict.fromkeys(old.device_ids)),
                state=KeyState.ACTIVE,
            )
            old.state = (
                KeyState.REVOKED if revoke_previous else KeyState.ROTATED
            )
            if revoke_previous:
                old.revoked_at = self.clock.now()
            binding.current_key_version_id = new_key.key_version_id
            epoch = self._current_epochs.get(old.token_id)
            binding.generation = epoch.generation if epoch else binding.generation
            binding.updated_at = self.clock.now()
            self._labels.put(binding.key, binding, replace=True)
            self._audit_locked(
                "key_label_rotated", tenant_id,
                f"{label}/{purpose.value} {old.key_version_id} -> "
                f"{new_key.key_version_id}; previous="
                f"{old.state.value}; reason={reason}",
            )
            return new_key, old

    def revoke_key_version(self, key_version_id: str,
                           reason: str = "administrative-revocation") -> KeyVersion:
        with self._rw.write(), self._state:
            key = self._keys.require(key_version_id)
            key.state = KeyState.REVOKED
            key.revoked_at = self.clock.now()
            self._audit_locked(
                "key_revoked", key.tenant_id,
                f"{key.key_version_id} reason={reason}",
            )
            return key

    def get_key(self, key_version_id: str) -> KeyVersion:
        with self._state:
            return self._keys.require(key_version_id)

    def current_label_key(self, tenant_id: str, label: str,
                          purpose: KeyPurpose) -> KeyVersion:
        with self._state:
            binding = self._labels.require((tenant_id, label, purpose.value))
            return self._keys.require(binding.current_key_version_id)

    # -------------------------------------------------------------- sessions

    def open_session(
        self,
        *,
        worker_id: str,
        tenant_id: str,
        token_id: str = DEFAULT_TOKEN_ID,
        shared: bool = True,
    ) -> SessionRecord:
        with self._rw.write(), self._state:
            epoch = self._current_epochs.get(token_id)
            if epoch is None:
                raise UnknownSessionError(f"unknown token {token_id}")
            now = self.clock.now()
            session = SessionRecord(
                session_id=new_id("sess"),
                worker_id=worker_id,
                tenant_id=tenant_id,
                token_id=token_id,
                device_id=epoch.device_id,
                generation=epoch.generation,
                logged_in=False,
                state=SessionState.ACTIVE,
                shared=shared,
                created_at=now,
                last_seen=now,
            )
            self._sessions.put(session.session_id, session)
            self._audit_locked(
                "session_opened", tenant_id,
                f"{session.session_id} worker={worker_id} gen={epoch.generation}",
            )
            return session

    def login(
        self,
        session_id: str,
        principal: str | None = None,
        credential_generation: int = 1,
    ) -> LoginContext:
        with self._rw.write(), self._state:
            session = self._sessions.require(session_id)
            if session.state != SessionState.ACTIVE:
                raise SessionFencedError(
                    f"session {session_id} is {session.state.value}"
                )
            if session.login_id is not None:
                existing = self._logins.get(session.login_id)
                if existing is not None and existing.state == LoginState.ACTIVE:
                    session.last_seen = self.clock.now()
                    return existing
            login = LoginContext(
                login_id=new_id("login"),
                session_id=session_id,
                tenant_id=session.tenant_id,
                principal=principal or session.worker_id,
                credential_generation=credential_generation,
                state=LoginState.ACTIVE,
                created_at=self.clock.now(),
            )
            self._logins.put(login.login_id, login)
            session.login_id = login.login_id
            session.logged_in = True
            session.last_seen = login.created_at
            self._audit_locked(
                "session_login", session.tenant_id,
                f"{session_id} principal={login.principal}",
            )
            return login

    def logout(self, session_id: str) -> None:
        with self._rw.write(), self._state:
            session = self._sessions.get(session_id)
            if session is None:
                return
            if session.login_id:
                login = self._logins.get(session.login_id)
                if login is not None:
                    login.state = LoginState.LOGGED_OUT
            session.logged_in = False
            session.login_id = None
            self._audit_locked("session_logout", session.tenant_id, session_id)

    def close_session(self, session_id: str) -> None:
        with self._rw.write(), self._state:
            session = self._sessions.pop(session_id)
            if session is not None and session.login_id:
                self._logins.discard(session.login_id)
            self._audit_locked("session_closed", None, session_id)

    def validate_session(self, session_id: str) -> SessionRecord:
        with self._rw.read(), self._state:
            session = self._sessions.require(session_id)
            self._authorize_session_locked(session)
            return session

    # ---------------------------------------------------------------- handles

    def open_handle(
        self,
        session_id: str,
        *,
        key_version_id: str | None = None,
        label: str | None = None,
        purpose: KeyPurpose | None = None,
    ) -> HandleRef:
        with self._rw.write(), self._state:
            session = self._sessions.require(session_id)
            login = self._authorize_session_locked(session)
            epoch = self._current_epochs[session.token_id]
            if key_version_id is not None:
                key = self._keys.require(key_version_id)
            else:
                if label is None or purpose is None:
                    raise ValueError("label and purpose are required without key_version_id")
                binding = self._labels.require(
                    (session.tenant_id, label, purpose.value)
                )
                key = self._keys.require(binding.current_key_version_id)
            if key.tenant_id != session.tenant_id or key.token_id != session.token_id:
                raise TenantMismatchError("key does not belong to session token/tenant")
            effective_purpose = purpose or key.purpose
            self._check_key_available_locked(key, epoch, effective_purpose)
            raw_value = self._allocator_for(session.token_id).allocate()
            self._handle_seq += 1
            incarnation = self._handle_seq
            ref = HandleRef(
                value=raw_value,
                incarnation=incarnation,
                token_id=session.token_id,
                tenant_id=session.tenant_id,
                key_version_id=key.key_version_id,
                label=key.label,
                purpose=key.purpose,
                session_id=session.session_id,
                generation=session.generation,
                device_id=session.device_id,
            )
            self._handles.put(
                (ref.token_id, ref.value),
                HandleBinding(ref=ref, active=True, created_at=self.clock.now()),
            )
            self._audit_locked(
                "handle_opened", session.tenant_id,
                f"value={raw_value} incarnation={incarnation} "
                f"key={key.key_version_id}",
            )
            return ref

    def resolve_handle(self, handle: HandleRef) -> HandleBinding:
        with self._rw.read(), self._state:
            return self._resolve_handle_locked(handle)

    def destroy_object(self, session_id: str, handle: HandleRef) -> dict[str, Any]:
        with self._rw.write(), self._state:
            authorization = self._authorize_locked(
                session_id, handle=handle, expected_purpose=None
            )
            binding = authorization.binding
            assert binding is not None
            handle_key = (handle.token_id, handle.value)
            self._handles.discard(handle_key)
            self._allocator_for(handle.token_id).release(handle.value)
            if authorization.key is not None:
                authorization.key.state = KeyState.DESTROYED
            self._audit_locked(
                "object_destroyed",
                handle.tenant_id,
                f"handle={handle.value} incarnation={handle.incarnation} "
                f"key={handle.key_version_id} session={session_id}",
            )
            return {
                "destroyed": True,
                "handle_value": handle.value,
                "incarnation": handle.incarnation,
                "key_version_id": handle.key_version_id,
                "tenant_id": handle.tenant_id,
            }

    # ------------------------------------------------------------ operations

    def sign(
        self,
        session_id: str,
        handle: HandleRef,
        data: bytes,
        *,
        request_id: str | None = None,
        worker_id: str | None = None,
        faults: FaultPlan | None = None,
    ) -> OperationResult:
        return self._invoke_one_shot(
            operation="sign",
            session_id=session_id,
            handle=handle,
            expected_purpose=KeyPurpose.SIGN,
            payload=data,
            request_id=request_id,
            worker_id=worker_id,
            faults=faults,
            crypto_call=lambda key: SimCrypto.sign(key.material, data),
        )

    def verify_signature(
        self,
        session_id: str,
        handle: HandleRef,
        data: bytes,
        signature: bytes,
        *,
        request_id: str | None = None,
        worker_id: str | None = None,
        faults: FaultPlan | None = None,
    ) -> OperationResult:
        def verify(key: KeyVersion) -> bytes:
            if not SimCrypto.verify(key.material, data, signature):
                raise CryptoVerificationError("signature does not verify")
            return b"valid"

        return self._invoke_one_shot(
            operation="verify",
            session_id=session_id,
            handle=handle,
            expected_purpose=KeyPurpose.SIGN,
            payload=data,
            request_id=request_id,
            worker_id=worker_id,
            faults=faults,
            crypto_call=verify,
        )

    def encrypt(
        self,
        session_id: str,
        handle: HandleRef,
        plaintext: bytes,
        *,
        nonce: bytes | None = None,
        request_id: str | None = None,
        worker_id: str | None = None,
        faults: FaultPlan | None = None,
    ) -> OperationResult:
        return self._invoke_one_shot(
            operation="encrypt",
            session_id=session_id,
            handle=handle,
            expected_purpose=KeyPurpose.ENCRYPT,
            payload=plaintext,
            request_id=request_id,
            worker_id=worker_id,
            faults=faults,
            crypto_call=lambda key: SimCrypto.seal(
                key.material, plaintext, nonce=nonce, domain=b"encrypt"
            ),
        )

    def decrypt(
        self,
        session_id: str,
        handle: HandleRef,
        blob: bytes,
        *,
        request_id: str | None = None,
        worker_id: str | None = None,
        faults: FaultPlan | None = None,
    ) -> OperationResult:
        return self._invoke_one_shot(
            operation="decrypt",
            session_id=session_id,
            handle=handle,
            expected_purpose=KeyPurpose.DECRYPT,
            payload=blob,
            request_id=request_id,
            worker_id=worker_id,
            faults=faults,
            crypto_call=lambda key: SimCrypto.open(key.material, blob, domain=b"encrypt"),
        )

    def wrap_key(
        self,
        session_id: str,
        handle: HandleRef,
        target_key_material: bytes,
        *,
        request_id: str | None = None,
        worker_id: str | None = None,
        faults: FaultPlan | None = None,
    ) -> OperationResult:
        return self._invoke_one_shot(
            operation="wrap",
            session_id=session_id,
            handle=handle,
            expected_purpose=KeyPurpose.WRAP,
            payload=target_key_material,
            request_id=request_id,
            worker_id=worker_id,
            faults=faults,
            crypto_call=lambda key: SimCrypto.seal(
                key.material, target_key_material, domain=b"wrap"
            ),
        )

    def unwrap_key(
        self,
        session_id: str,
        handle: HandleRef,
        wrapped_material: bytes,
        *,
        request_id: str | None = None,
        worker_id: str | None = None,
        faults: FaultPlan | None = None,
    ) -> OperationResult:
        return self._invoke_one_shot(
            operation="unwrap",
            session_id=session_id,
            handle=handle,
            expected_purpose=KeyPurpose.UNWRAP,
            payload=wrapped_material,
            request_id=request_id,
            worker_id=worker_id,
            faults=faults,
            crypto_call=lambda key: SimCrypto.open(
                key.material, wrapped_material, domain=b"wrap"
            ),
        )

    def begin_multipart(
        self,
        session_id: str,
        handle: HandleRef,
        mode: str = "sign",
        *,
        worker_id: str | None = None,
        nonce: bytes | None = None,
        expected_tag: bytes | None = None,
    ) -> OperationLease:
        if mode not in PURPOSE_BY_MODE:
            raise ValueError(f"unsupported multipart mode {mode!r}")
        expected_purpose = PURPOSE_BY_MODE[mode]
        with self._rw.read(), self._state:
            authorization = self._authorize_locked(
                session_id, handle=handle, expected_purpose=expected_purpose,
                worker_id=worker_id,
            )
            assert authorization.key is not None
            if mode == "sign":
                backend_state: Any = StreamingSigner(authorization.key.material)
            elif mode == "encrypt":
                backend_state = StreamingSealer(
                    authorization.key.material, nonce or secrets.token_bytes(16)
                )
            else:
                if nonce is None or expected_tag is None:
                    raise ValueError("decrypt multipart requires nonce and expected_tag")
                backend_state = StreamingOpener(
                    authorization.key.material, nonce, expected_tag
                )
            now = self.clock.now()
            lease = OperationLease(
                operation_id=new_id("op"),
                mode=mode,
                tenant_id=authorization.session.tenant_id,
                worker_id=worker_id or authorization.session.worker_id,
                session_id=session_id,
                token_id=authorization.epoch.token_id,
                generation=authorization.epoch.generation,
                device_id=authorization.epoch.device_id,
                handle_ref=handle,
                key_version_id=authorization.key.key_version_id,
                state=OperationState.ACTIVE,
                created_at=now,
                updated_at=now,
                backend_state=backend_state,
            )
            self._operations.put(lease.operation_id, lease)
            self._audit_locked(
                "multipart_begin", lease.tenant_id,
                f"{lease.operation_id} mode={mode} key={lease.key_version_id}",
            )
            return lease

    def update_multipart(self, operation_id: str, chunk: bytes) -> bytes:
        if not isinstance(chunk, bytes):
            raise TypeError("chunk must be bytes")
        with self._rw.read(), self._state:
            lease = self._operations.get(operation_id)
            if lease is None:
                raise UnknownOperationError(f"unknown operation {operation_id}")
            if lease.state != OperationState.ACTIVE:
                raise OperationFencedError(
                    f"operation {operation_id} is {lease.state.value}: "
                    f"{lease.fence_reason or 'terminal state'}"
                )
            self._authorize_lease_locked(lease)
            if len(chunk) > self.limits.max_payload_bytes:
                raise ResourceLimitExceeded("multipart chunk exceeds payload budget")
            if lease.bytes_processed + len(chunk) > self.limits.max_multipart_bytes:
                raise ResourceLimitExceeded("multipart operation exceeds byte budget")
            output = lease.backend_state.update(chunk)
            if output is None:
                output = b""
            lease.chunk_count += 1
            lease.bytes_processed += len(chunk)
            lease.updated_at = self.clock.now()
            return output

    def finalize_multipart(self, operation_id: str) -> OperationResult:
        with self._rw.read(), self._state:
            lease = self._operations.get(operation_id)
            if lease is None:
                raise UnknownOperationError(f"unknown operation {operation_id}")
            if lease.state != OperationState.ACTIVE:
                raise OperationFencedError(
                    f"operation {operation_id} is {lease.state.value}: "
                    f"{lease.fence_reason or 'terminal state'}"
                )
            self._authorize_lease_locked(lease)
            try:
                tail = lease.backend_state.final()
            except CryptoVerificationError:
                lease.state = OperationState.ABORTED
                lease.updated_at = self.clock.now()
                raise
            if lease.mode == "encrypt":
                output = lease.backend_state.nonce + tail
            elif lease.mode == "decrypt":
                output = b"verified"
            else:
                output = tail
            lease.state = OperationState.COMPLETED
            lease.updated_at = self.clock.now()
            result = self._result_from_lease(lease, output)
            self._operations.discard(operation_id)
            self._audit_locked(
                "multipart_complete", lease.tenant_id,
                f"{operation_id} chunks={lease.chunk_count} bytes={lease.bytes_processed}",
            )
            return result

    def abort_multipart(self, operation_id: str) -> None:
        with self._rw.write(), self._state:
            lease = self._operations.pop(operation_id)
            if lease is not None:
                lease.state = OperationState.ABORTED
                lease.updated_at = self.clock.now()

    # ------------------------------------------------------------- internals

    def _authorize_lease_locked(self, lease: OperationLease) -> Authorization:
        return self._authorize_locked(
            session_id=lease.session_id,
            handle=lease.handle_ref,
            expected_purpose=PURPOSE_BY_MODE[lease.mode],
            worker_id=lease.worker_id,
        )

    def _authorize_session_locked(self, session: SessionRecord) -> LoginContext:
        if session.state == SessionState.CLOSED:
            raise SessionFencedError(f"session {session.session_id} is closed")
        if session.state == SessionState.FENCED:
            raise SessionFencedError(
                f"session {session.session_id} was fenced: {session.fence_reason}"
            )
        epoch = self._current_epochs.get(session.token_id)
        if epoch is None:
            raise StaleGenerationError(f"token {session.token_id} no longer exists")
        if (session.generation != epoch.generation
                or session.device_id != epoch.device_id
                or epoch.state != TokenState.ACTIVE):
            session.state = SessionState.FENCED
            session.fence_reason = f"generation moved to {epoch.generation}"
            raise StaleGenerationError(
                f"session {session.session_id} presents generation "
                f"{session.generation}/{session.device_id}; current is "
                f"{epoch.generation}/{epoch.device_id}"
            )
        if not session.logged_in or session.login_id is None:
            raise NotLoggedInError(f"session {session.session_id} has no login context")
        login = self._logins.get(session.login_id)
        if login is None or login.state != LoginState.ACTIVE:
            raise NotLoggedInError(
                f"login context {session.login_id} is not active"
            )
        session.last_seen = self.clock.now()
        return login

    def _resolve_handle_locked(self, handle: HandleRef) -> HandleBinding:
        if not isinstance(handle, HandleRef):
            raise InvalidHandleError(
                "raw numeric handles cannot be used after reuse; pass HandleRef"
            )
        binding = self._handles.get((handle.token_id, handle.value))
        if binding is None:
            raise InvalidHandleError(
                f"handle {handle.value} for token {handle.token_id} is unknown"
            )
        if not binding.active:
            raise StaleGenerationError(
                f"handle {handle.value} was fenced by token generation change"
            )
        current = binding.ref
        if (current.incarnation != handle.incarnation
                or current.key_version_id != handle.key_version_id):
            raise HandleReusedError(
                f"handle value {handle.value} was reused: retained incarnation "
                f"{handle.incarnation} does not match current incarnation "
                f"{current.incarnation} (current key={current.key_version_id}, "
                f"tenant={current.tenant_id})"
            )
        if current != handle:
            raise HandleReusedError("handle ticket does not match current binding")
        return binding

    def _check_key_available_locked(
        self, key: KeyVersion, epoch: TokenEpoch, purpose: KeyPurpose,
    ) -> None:
        if key.state == KeyState.DESTROYED:
            raise KeyRevokedError(f"key {key.key_version_id} was destroyed")
        if key.state == KeyState.REVOKED:
            raise KeyRevokedError(
                f"key {key.key_version_id} is revoked and cannot {purpose.value}"
            )
        recoverable = {KeyPurpose.DECRYPT, KeyPurpose.UNWRAP, KeyPurpose.VERIFY}
        if key.state == KeyState.ROTATED and purpose not in recoverable:
            raise KeyVersionNotCurrentError(
                f"rotated key {key.key_version_id} cannot perform {purpose.value}; "
                "resolve the current label version"
            )
        if key.state == KeyState.ACTIVE:
            label_binding = self._labels.get((key.tenant_id, key.label, key.purpose.value))
            if (label_binding is not None
                    and label_binding.current_key_version_id != key.key_version_id
                    and purpose not in recoverable):
                raise KeyVersionNotCurrentError(
                    f"key {key.key_version_id} is no longer the current label "
                    f"version for {key.label}/{key.purpose.value}"
                )
        if epoch.device_id not in key.device_ids:
            raise AuthorizationError(
                f"key {key.key_version_id} is not available on device "
                f"{epoch.device_id}"
            )

    def _authorize_locked(
        self,
        session_id: str,
        *,
        handle: HandleRef | None = None,
        expected_purpose: KeyPurpose | None = None,
        worker_id: str | None = None,
        tenant_id: str | None = None,
    ) -> Authorization:
        session = self._sessions.get(session_id)
        if session is None:
            raise UnknownSessionError(f"unknown session {session_id}")
        login = self._authorize_session_locked(session)
        epoch = self._current_epochs[session.token_id]
        if tenant_id is not None and tenant_id != session.tenant_id:
            raise TenantMismatchError(
                f"caller tenant {tenant_id!r} does not match session tenant "
                f"{session.tenant_id!r}"
            )
        binding: HandleBinding | None = None
        key: KeyVersion | None = None
        if handle is not None:
            binding = self._resolve_handle_locked(handle)
            current_handle = binding.ref
            if current_handle.session_id != session.session_id:
                raise AuthorizationError(
                    "handle is bound to a different session; each operation must "
                    "use one coherent session"
                )
            if current_handle.tenant_id != session.tenant_id:
                raise TenantMismatchError("handle tenant does not match session")
            if current_handle.token_id != session.token_id:
                raise TenantMismatchError("handle token does not match session token")
            if (current_handle.generation != session.generation
                    or current_handle.device_id != session.device_id):
                raise StaleGenerationError("handle epoch does not match session epoch")
            if expected_purpose is not None and current_handle.purpose != expected_purpose:
                raise AuthorizationError(
                    f"handle purpose {current_handle.purpose.value} cannot perform "
                    f"{expected_purpose.value}"
                )
            key = self._keys.get(current_handle.key_version_id)
            if key is None:
                raise InvalidHandleError(
                    f"key {current_handle.key_version_id} is missing"
                )
            if key.tenant_id != session.tenant_id or key.token_id != session.token_id:
                raise TenantMismatchError("key ownership does not match session")
            self._check_key_available_locked(key, epoch, expected_purpose or key.purpose)
        return Authorization(session, login, epoch, binding, key)

    def _journal_begin_locked(
        self, tenant_id: str, request_id: str, operation: str,
    ) -> tuple[tuple[str, str], JournalEntry, bool]:
        key = (tenant_id, request_id)
        entry = self._journal.get(key)
        now = self.clock.now()
        if entry is None:
            entry = JournalEntry(
                request_id=request_id,
                tenant_id=tenant_id,
                operation=operation,
                status=JournalStatus.IN_FLIGHT,
                created_at=now,
                updated_at=now,
            )
            self._journal.put(key, entry)
            return key, entry, False
        if entry.status == JournalStatus.COMPLETED and entry.receipt is not None:
            return key, entry, True
        if entry.status == JournalStatus.UNCERTAIN:
            raise OperationUncertain(
                f"request {request_id} already has an uncertain outcome: "
                f"{entry.uncertainty_reason}",
                request_id=request_id,
                reason=entry.uncertainty_reason or "previous_uncertain_call",
            )
        entry.status = JournalStatus.IN_FLIGHT
        entry.updated_at = now
        entry.uncertainty_reason = None
        self._journal.put(key, entry, replace=True)
        return key, entry, False

    def _journal_complete_locked(self, key: tuple[str, str], receipt: Receipt) -> None:
        entry = self._journal.require(key)
        entry.status = JournalStatus.COMPLETED
        entry.receipt = receipt
        entry.updated_at = self.clock.now()
        self._journal.put(key, entry, replace=True)

    def _journal_uncertain_locked(self, key: tuple[str, str], reason: str) -> None:
        entry = self._journal.get(key)
        if entry is None:
            return
        entry.status = JournalStatus.UNCERTAIN
        entry.uncertainty_reason = reason
        entry.updated_at = self.clock.now()
        self._journal.put(key, entry, replace=True)

    def _result_from_auth(
        self,
        auth: Authorization,
        output: bytes,
        operation: str,
        *,
        request_id: str | None,
        replayed: bool = False,
    ) -> OperationResult:
        assert auth.key is not None
        return OperationResult(
            status=OutcomeStatus.REPLAYED if replayed else OutcomeStatus.SUCCESS,
            output=output,
            operation=operation,
            request_id=request_id,
            operation_id=None,
            tenant_id=auth.session.tenant_id,
            session_id=auth.session.session_id,
            token_id=auth.epoch.token_id,
            generation=auth.epoch.generation,
            device_id=auth.epoch.device_id,
            key_version_id=auth.key.key_version_id,
            label=auth.key.label,
            purpose=auth.key.purpose.value,
            replayed=replayed,
        )

    def _result_from_receipt(self, receipt: Receipt) -> OperationResult:
        return OperationResult(
            status=OutcomeStatus.REPLAYED,
            output=receipt.output,
            operation=receipt.operation,
            request_id=receipt.request_id,
            operation_id=None,
            tenant_id=receipt.tenant_id,
            session_id=receipt.session_id,
            token_id=receipt.token_id,
            generation=receipt.generation,
            device_id=receipt.device_id,
            key_version_id=receipt.key_version_id,
            label=receipt.label,
            purpose=receipt.purpose,
            replayed=True,
        )

    def _result_from_lease(self, lease: OperationLease, output: bytes) -> OperationResult:
        return OperationResult(
            status=OutcomeStatus.SUCCESS,
            output=output,
            operation=lease.mode,
            request_id=None,
            operation_id=lease.operation_id,
            tenant_id=lease.tenant_id,
            session_id=lease.session_id,
            token_id=lease.token_id,
            generation=lease.generation,
            device_id=lease.device_id,
            key_version_id=lease.key_version_id,
            label=lease.handle_ref.label,
            purpose=lease.handle_ref.purpose.value,
        )

    def _invoke_one_shot(
        self,
        *,
        operation: str,
        session_id: str,
        handle: HandleRef,
        expected_purpose: KeyPurpose,
        request_id: str | None,
        worker_id: str | None,
        faults: FaultPlan | None,
        crypto_call: Callable[[KeyVersion], bytes],
        payload: bytes | None = None,
    ) -> OperationResult:
        fault_plan = faults or self.fault_plan
        if payload is not None and len(payload) > self.limits.max_payload_bytes:
            raise ResourceLimitExceeded(
                f"operation input exceeds payload budget: "
                f"{len(payload)} > {self.limits.max_payload_bytes}"
            )
        journal_key: tuple[str, str] | None = None
        dispatched = False
        committed = False
        try:
            with self._rw.read():
                with self._state:
                    cached_receipt: Receipt | None = None
                    if request_id is not None:
                        journal_key, entry, cached = self._journal_begin_locked(
                            handle.tenant_id, request_id, operation
                        )
                        if cached and entry.receipt is not None:
                            return self._result_from_receipt(entry.receipt)
                    auth = self._authorize_locked(
                        session_id,
                        handle=handle,
                        expected_purpose=expected_purpose,
                        worker_id=worker_id,
                    )
                if fault_plan is not None:
                    fault_plan.before_dispatch(f"{operation}:{request_id or '-'}")
                dispatched = True
                output = crypto_call(auth.key)  # type: ignore[arg-type]
                if fault_plan is not None:
                    fault_plan.after_execution(f"{operation}:{request_id or '-'}")
                receipt: Receipt | None = None
                if request_id is not None:
                    receipt = Receipt(
                        request_id=request_id,
                        tenant_id=auth.session.tenant_id,
                        status=OutcomeStatus.SUCCESS,
                        output=output,
                        operation=operation,
                        key_version_id=auth.key.key_version_id,  # type: ignore[union-attr]
                        label=auth.key.label,  # type: ignore[union-attr]
                        purpose=auth.key.purpose.value,  # type: ignore[union-attr]
                        token_id=auth.epoch.token_id,
                        generation=auth.epoch.generation,
                        device_id=auth.epoch.device_id,
                        session_id=auth.session.session_id,
                        created_at=self.clock.now(),
                    )
                    with self._state:
                        assert journal_key is not None
                        self._journal_complete_locked(journal_key, receipt)
                    committed = True
                if fault_plan is not None:
                    fault_plan.after_commit(f"{operation}:{request_id or '-'}")
                return self._result_from_auth(
                    auth, output, operation, request_id=request_id
                )
        except SimulatedTimeout as exc:
            if request_id is not None and journal_key is not None:
                with self._state:
                    entry = self._journal.get(journal_key)
                    if entry is not None and entry.status == JournalStatus.COMPLETED:
                        raise OperationUncertain(
                            "response was lost after the idempotent outcome was "
                            "committed; retry with the same request_id to replay it",
                            request_id=request_id,
                            reason="response_loss_after_commit",
                        ) from exc
                    if not dispatched:
                        self._journal.discard(journal_key)
                        reason = "timeout_before_dispatch"
                    else:
                        self._journal_uncertain_locked(
                            journal_key, "timeout_after_execution"
                        )
                        reason = "timeout_after_execution"
                raise OperationUncertain(
                    f"call {operation} request={request_id} is uncertain: {exc}",
                    request_id=request_id,
                    reason=reason,
                ) from exc
            raise OperationUncertain(
                f"call {operation} is uncertain: {exc}", reason="fault_timeout"
            ) from exc
        except Exception:
            if request_id is not None and journal_key is not None and not committed:
                with self._state:
                    self._journal.discard(journal_key)
            raise

    # ------------------------------------------------------------- observability

    def journal_entry(self, tenant_id: str, request_id: str) -> JournalEntry | None:
        with self._state:
            return self._journal.get((tenant_id, request_id))

    def memory_stats(self) -> dict[str, Any]:
        registries = [
            self._tokens.stats(),
            self._devices.stats(),
            self._sessions.stats(),
            self._logins.stats(),
            self._handles.stats(),
            self._keys.stats(),
            self._labels.stats(),
            self._operations.stats(),
            self._journal.stats(),
        ]
        total_bytes = sum(int(item["estimated_bytes"]) for item in registries)
        active_operations = sum(
            1 for op in self._operations.values() if op.state == OperationState.ACTIVE
        )
        return {
            "limits": asdict(self.limits),
            "registries": registries,
            "total_estimated_bytes": total_bytes,
            "audit_events": len(self._audit),
            "audit_capacity": self.limits.max_audit_events,
            "current_tokens": len(self._current_epochs),
            "handle_allocator_free": sum(
                allocator.free_count() for allocator in self._allocators.values()
            ),
            "active_operations": active_operations,
            "within_entry_limits": all(
                int(item["entries"]) <= int(item["max_entries"]) for item in registries
            ),
            "within_byte_limit": total_bytes <= self.limits.max_registry_bytes
            * len(registries),
        }
