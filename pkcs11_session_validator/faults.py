"""Deterministic fault injection for timeout and response-loss scenarios."""

from __future__ import annotations

from dataclasses import dataclass, field


class SimulatedTimeout(TimeoutError):
    """Raised by the fault plan to model a lost or delayed client response."""


@dataclass(slots=True)
class FaultPlan:
    fail_before_dispatch: bool = False
    timeout_after_execution: bool = False
    lose_response_after_commit: bool = False
    fault_sequence: list[str] = field(default_factory=list)
    calls: dict[str, int] = field(default_factory=dict)

    def _record(self, phase: str) -> None:
        self.calls[phase] = self.calls.get(phase, 0) + 1
        if self.fault_sequence:
            planned = self.fault_sequence.pop(0)
            if planned != phase:
                raise AssertionError(
                    f"fault sequence expected {planned!r}, got {phase!r}"
                )

    def before_dispatch(self, context: str) -> None:
        self._record("before_dispatch")
        if self.fail_before_dispatch:
            raise SimulatedTimeout(f"fault before HSM dispatch: {context}")

    def after_execution(self, context: str) -> None:
        self._record("after_execution")
        if self.timeout_after_execution:
            raise SimulatedTimeout(
                f"HSM executed but response was lost before journal commit: {context}"
            )

    def after_commit(self, context: str) -> None:
        self._record("after_commit")
        if self.lose_response_after_commit:
            raise SimulatedTimeout(
                f"operation committed but client response was lost: {context}"
            )

    @classmethod
    def timeout_after_execution_once(cls) -> "FaultPlan":
        return cls(timeout_after_execution=True)

    @classmethod
    def response_loss_once(cls) -> "FaultPlan":
        return cls(lose_response_after_commit=True)

    @classmethod
    def before_dispatch_once(cls) -> "FaultPlan":
        return cls(fail_before_dispatch=True)
