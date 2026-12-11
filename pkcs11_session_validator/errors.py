"""Typed failures used by the validation gateway."""

from __future__ import annotations


class Pkcs11GuardError(RuntimeError):
    """Base class for all guard rejections."""

    code = "guard_error"


class AuthorizationError(Pkcs11GuardError):
    """A call did not satisfy session, tenant, purpose or ownership rules."""

    code = "authorization_denied"


class UnknownSessionError(AuthorizationError):
    code = "unknown_session"


class NotLoggedInError(AuthorizationError):
    code = "not_logged_in"


class SessionFencedError(AuthorizationError):
    code = "session_fenced"


class StaleGenerationError(AuthorizationError):
    """The caller presented a token epoch that has been reset or switched."""

    code = "stale_token_generation"


class TenantMismatchError(AuthorizationError):
    code = "tenant_mismatch"


class InvalidHandleError(AuthorizationError):
    code = "invalid_handle"


class HandleReusedError(InvalidHandleError):
    """A numeric handle was reused and the retained incarnation is stale."""

    code = "handle_incarnation_reused"


class KeyRevokedError(AuthorizationError):
    code = "key_revoked"


class KeyVersionNotCurrentError(AuthorizationError):
    code = "key_version_not_current"


class OperationFencedError(Pkcs11GuardError):
    """A multipart operation was bound to a generation that no longer exists."""

    code = "operation_fenced"


class UnknownOperationError(Pkcs11GuardError):
    code = "unknown_operation"


class ResourceLimitExceeded(Pkcs11GuardError):
    """A bounded registry or payload budget was reached."""

    code = "resource_limit_exceeded"


# Backwards-compatible alias for callers that prefer the shorter name.
CapacityExceeded = ResourceLimitExceeded


class CryptoVerificationError(Pkcs11GuardError):
    code = "crypto_verification_failed"


class OperationUncertain(Pkcs11GuardError):
    """The caller cannot prove whether an operation reached the HSM.

    This is intentionally not a successful result.  A retry must use the same
    idempotency key and must not silently resolve a different key version.
    """

    code = "operation_uncertain"

    def __init__(self, message: str, *, request_id: str | None = None,
                 reason: str = "timeout_or_response_loss") -> None:
        super().__init__(message)
        self.request_id = request_id
        self.reason = reason
