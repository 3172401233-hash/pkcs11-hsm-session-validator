"""Fenced PKCS#11 session, handle, key-generation and retry validator.

The package implements a deterministic in-process HSM gateway.  It is not a
PKCS#11 driver: it is the ownership and generation boundary that a PKCS#11
worker pool must call before touching a shared session or object handle.
"""

from .bounded import BoundedRegistry
from .clock import FakeClock, MonotonicClock
from .crypto import SimCrypto
from .errors import (
    AuthorizationError,
    CapacityExceeded,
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
    TenantMismatchError,
    UnknownOperationError,
    UnknownSessionError,
)
from .failover import FailoverCoordinator
from .guard import Pkcs11Guard
from .limits import ResourceLimits
from .models import (
    Device,
    HandleRef,
    KeyPurpose,
    KeyState,
    OperationResult,
    TokenEpoch,
)

__version__ = "1.0.0"

__all__ = [
    "BoundedRegistry",
    "FakeClock",
    "MonotonicClock",
    "SimCrypto",
    "AuthorizationError",
    "CapacityExceeded",
    "CryptoVerificationError",
    "HandleReusedError",
    "InvalidHandleError",
    "KeyRevokedError",
    "KeyVersionNotCurrentError",
    "NotLoggedInError",
    "OperationFencedError",
    "OperationUncertain",
    "Pkcs11GuardError",
    "ResourceLimitExceeded",
    "SessionFencedError",
    "StaleGenerationError",
    "TenantMismatchError",
    "UnknownOperationError",
    "UnknownSessionError",
    "FailoverCoordinator",
    "Pkcs11Guard",
    "ResourceLimits",
    "Device",
    "HandleRef",
    "KeyPurpose",
    "KeyState",
    "OperationResult",
    "TokenEpoch",
    "__version__",
]
