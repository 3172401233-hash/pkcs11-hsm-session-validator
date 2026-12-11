"""Coordinated reset/rotation/failover entry point with an explicit deadline."""

from __future__ import annotations

from .clock import MonotonicClock
from .guard import Pkcs11Guard
from .models import FailoverReport


class FailoverCoordinator:
    """Runs a token reset or primary/standby switch and enforces the SLO.

    The guard performs the actual fence atomically.  This wrapper measures the
    wall-clock switch path and makes the 3-second recovery budget visible in
    reports and tests.
    """

    def __init__(self, guard: Pkcs11Guard, clock: MonotonicClock | None = None,
                 deadline_seconds: float | None = None) -> None:
        self.guard = guard
        self.clock = clock or MonotonicClock()
        self.deadline_seconds = (
            deadline_seconds
            if deadline_seconds is not None
            else guard.limits.switch_deadline_seconds
        )

    def reset(self, token_id: str = "hsm-token-01",
              reason: str = "token-reset") -> FailoverReport:
        started = self.clock.now()
        report = self.guard.reset_token(token_id, reason)
        return self._with_outer_timing(report, started)

    def switch_to_standby(
        self,
        token_id: str = "hsm-token-01",
        standby_device_id: str = "device-standby",
        reason: str = "primary-standby-switch",
    ) -> FailoverReport:
        started = self.clock.now()
        report = self.guard.failover_token(token_id, standby_device_id, reason)
        return self._with_outer_timing(report, started)

    def _with_outer_timing(
        self, report: FailoverReport, started: float,
    ) -> FailoverReport:
        duration_ms = max(0.0, (self.clock.now() - started) * 1000.0)
        within = duration_ms <= self.deadline_seconds * 1000.0
        return FailoverReport(
            token_id=report.token_id,
            old_generation=report.old_generation,
            new_generation=report.new_generation,
            old_device_id=report.old_device_id,
            new_device_id=report.new_device_id,
            reason=report.reason,
            duration_ms=duration_ms,
            deadline_seconds=self.deadline_seconds,
            within_deadline=within and report.within_deadline,
            fenced_sessions=report.fenced_sessions,
            invalidated_logins=report.invalidated_logins,
            fenced_handles=report.fenced_handles,
            fenced_operations=report.fenced_operations,
            replicated_key_versions=report.replicated_key_versions,
            audit_events=report.audit_events,
        )
