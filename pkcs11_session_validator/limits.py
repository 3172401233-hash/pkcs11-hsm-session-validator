"""Hard resource budgets for every long-lived registry in the guard."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    max_tokens: int = 16
    max_devices: int = 32
    max_token_epochs: int = 512
    max_sessions: int = 256
    max_login_contexts: int = 256
    max_handles: int = 512
    max_key_versions: int = 256
    max_label_bindings: int = 256
    max_waiting_operations: int = 256
    max_idempotency_records: int = 1024
    max_audit_events: int = 2048
    max_payload_bytes: int = 1 * 1024 * 1024
    max_multipart_bytes: int = 16 * 1024 * 1024
    max_registry_bytes: int = 32 * 1024 * 1024
    switch_deadline_seconds: float = 3.0

    def __post_init__(self) -> None:
        for name in (
            "max_tokens",
            "max_devices",
            "max_token_epochs",
            "max_sessions",
            "max_login_contexts",
            "max_handles",
            "max_key_versions",
            "max_label_bindings",
            "max_waiting_operations",
            "max_idempotency_records",
            "max_audit_events",
            "max_payload_bytes",
            "max_multipart_bytes",
            "max_registry_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.switch_deadline_seconds <= 0:
            raise ValueError("switch_deadline_seconds must be positive")
