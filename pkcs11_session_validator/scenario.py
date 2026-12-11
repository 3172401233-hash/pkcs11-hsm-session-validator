"""End-to-end chaos scenario for the PKCS#11 ownership requirements."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from .crypto import SimCrypto
from .errors import (
    HandleReusedError,
    OperationFencedError,
    OperationUncertain,
    Pkcs11GuardError,
)
from .failover import FailoverCoordinator
from .faults import FaultPlan
from .guard import Pkcs11Guard
from .limits import ResourceLimits
from .models import KeyPurpose, KeyState, SessionState

SWITCH_DEADLINE_SECONDS = 3.0


class CheckRecorder:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def check(self, name: str, condition: bool, detail: str = "",
              **extra: Any) -> bool:
        record = {
            "name": name,
            "passed": bool(condition),
            "detail": detail,
        }
        record.update(extra)
        self.checks.append(record)
        return bool(condition)

    @property
    def all_pass(self) -> bool:
        return all(item["passed"] for item in self.checks)


def expect_rejection(
    recorder: CheckRecorder,
    name: str,
    operation: Callable[[], Any],
    expected_codes: set[str] | None = None,
) -> Pkcs11GuardError | None:
    try:
        operation()
    except Pkcs11GuardError as exc:
        allowed = expected_codes is None or exc.code in expected_codes
        recorder.check(
            name,
            allowed,
            f"{type(exc).__name__}: code={exc.code}; {exc}",
            error_code=exc.code,
        )
        return exc
    except Exception as exc:  # pragma: no cover - scenario diagnostic
        recorder.check(
            name, False,
            f"unexpected exception {type(exc).__name__}: {exc}",
        )
        return None
    recorder.check(name, False, "operation unexpectedly succeeded")
    return None


def run_tenant_traffic(
    guard: Pkcs11Guard,
    session_id: str,
    handle: Any,
    *,
    operations: int = 128,
    workers: int = 4,
    tenant: str = "globex",
) -> dict[str, Any]:
    per_worker = max(1, operations // workers)
    total = per_worker * workers
    errors: list[str] = []
    generations: set[int] = set()
    key_versions: set[str] = set()
    lock = threading.Lock()

    def worker(worker_index: int) -> None:
        local_errors: list[str] = []
        local_generations: set[int] = set()
        local_keys: set[str] = set()
        for index in range(per_worker):
            payload = f"{tenant}-traffic-{worker_index}-{index}".encode()
            try:
                result = guard.sign(session_id, handle, payload)
                local_generations.add(result.generation)
                local_keys.add(result.key_version_id)
            except Exception as exc:  # traffic must be counted, not swallowed
                local_errors.append(f"{type(exc).__name__}: {exc}")
        with lock:
            errors.extend(local_errors)
            generations.update(local_generations)
            key_versions.update(local_keys)

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(worker, index) for index in range(workers)]
        for future in futures:
            future.result()
    elapsed = time.perf_counter() - started
    return {
        "operations": total,
        "workers": workers,
        "errors": len(errors),
        "first_error": errors[0] if errors else "",
        "generations": sorted(generations),
        "key_versions": sorted(key_versions),
        "elapsed_seconds": elapsed,
        "ops_per_second": total / max(elapsed, 1e-9),
        "success": not errors and generations == {1},
    }


def run_chaos_scenario() -> dict[str, Any]:
    recorder = CheckRecorder()
    guard = Pkcs11Guard(ResourceLimits(
        max_sessions=128,
        max_login_contexts=128,
        max_handles=256,
        max_key_versions=128,
        max_label_bindings=128,
        max_waiting_operations=128,
        max_idempotency_records=512,
        max_audit_events=4096,
    ))
    guard.bootstrap_cluster()

    sign_v1 = guard.create_key(
        tenant_id="acme", label="payment-sign", purpose=KeyPurpose.SIGN,
        version=1, material=b"acme-sign-v1-material-0123456789",
    )
    decrypt_v1 = guard.create_key(
        tenant_id="acme", label="payment-data", purpose=KeyPurpose.DECRYPT,
        version=1, material=b"acme-decrypt-v1-material-012345678",
    )
    wrap_v1 = guard.create_key(
        tenant_id="acme", label="payment-wrap", purpose=KeyPurpose.WRAP,
        version=1, material=b"acme-wrap-v1-material-012345678901",
    )
    other_key = guard.create_key(
        tenant_id="globex", label="ledger-sign", purpose=KeyPurpose.SIGN,
        version=1, material=b"globex-independent-key-material-0123",
        token_id="hsm-other", device_ids=("device-other",),
    )

    old_session = guard.open_session(
        worker_id="worker-old-shared", tenant_id="acme"
    )
    guard.login(old_session.session_id, principal="acme-shared-worker")
    other_session = guard.open_session(
        worker_id="globex-worker", tenant_id="globex", token_id="hsm-other"
    )
    guard.login(other_session.session_id, principal="globex-operator")

    h_sign = guard.open_handle(
        old_session.session_id, key_version_id=sign_v1.key_version_id
    )
    h_decrypt = guard.open_handle(
        old_session.session_id, key_version_id=decrypt_v1.key_version_id
    )
    h_wrap = guard.open_handle(
        old_session.session_id, key_version_id=wrap_v1.key_version_id
    )
    h_other = guard.open_handle(
        other_session.session_id, key_version_id=other_key.key_version_id
    )

    payload = b"payment-transfer:0001:100.00"
    old_signature = guard.sign(old_session.session_id, h_sign, payload).output
    old_blob = SimCrypto.seal(
        decrypt_v1.material, b"old-customer-secret",
        nonce=b"1234567890abcdef", domain=b"encrypt",
    )
    old_decrypted = guard.decrypt(old_session.session_id, h_decrypt, old_blob).output
    wrapped_target = b"new-data-key-material-0123456789abcdef"
    old_wrapped = guard.wrap_key(
        old_session.session_id, h_wrap, wrapped_target
    ).output
    recorder.check(
        "baseline_operations_use_v1",
        old_decrypted == b"old-customer-secret" and len(old_wrapped) > 32
        and len(old_signature) == 32,
        f"signature={old_signature.hex()[:16]} decrypt={old_decrypted!r}",
    )

    old_mp = guard.begin_multipart(
        old_session.session_id, h_sign, "sign",
        worker_id="worker-old-shared",
    )
    guard.update_multipart(old_mp.operation_id, b"payment-")
    guard.update_multipart(old_mp.operation_id, b"transfer")

    uncertain_request = "acme-retry-uncertain-0001"
    uncertain_payload = b"uncertain-timeout-payload"
    expect_rejection(
        recorder,
        "first_timeout_after_execution_is_uncertain",
        lambda: guard.sign(
            old_session.session_id, h_sign, uncertain_payload,
            request_id=uncertain_request,
            faults=FaultPlan.timeout_after_execution_once(),
        ),
        {"operation_uncertain"},
    )

    lost_request = "acme-retry-response-loss-0001"
    lost_payload = b"response-lost-payload"
    expect_rejection(
        recorder,
        "response_loss_is_explicit_uncertain",
        lambda: guard.sign(
            old_session.session_id, h_sign, lost_payload,
            request_id=lost_request,
            faults=FaultPlan.response_loss_once(),
        ),
        {"operation_uncertain"},
    )
    lost_entry_before = guard.journal_entry("acme", lost_request)
    lost_receipt = lost_entry_before.receipt if lost_entry_before else None
    recorder.check(
        "response_loss_receipt_is_pinned_to_v1",
        lost_receipt is not None
        and lost_receipt.key_version_id == sign_v1.key_version_id
        and lost_receipt.generation == 1,
        f"receipt={lost_receipt.key_version_id if lost_receipt else None}",
    )

    traffic_during: dict[str, Any] = {}
    traffic_thread = threading.Thread(
        target=lambda: traffic_during.update(run_tenant_traffic(
            guard, other_session.session_id, h_other,
            operations=256, workers=4, tenant="globex-during",
        )),
        name="globex-traffic-during-switch",
    )
    traffic_thread.start()
    time.sleep(0.002)

    new_sign, revoked_old = guard.rotate_label(
        tenant_id="acme",
        label="payment-sign",
        purpose=KeyPurpose.SIGN,
        material=b"acme-sign-v2-material-0123456789",
        revoke_previous=True,
        reason="combined-label-rotation",
    )
    switch = FailoverCoordinator(guard).switch_to_standby(
        token_id="hsm-token-01",
        standby_device_id="device-standby",
        reason="combined-token-reset-failover",
    )
    traffic_thread.join(timeout=15)
    recorder.check(
        "switch_completes_within_3_seconds",
        switch.within_deadline and switch.duration_ms <= SWITCH_DEADLINE_SECONDS * 1000,
        f"duration_ms={switch.duration_ms:.3f} deadline_s={switch.deadline_seconds}",
        duration_ms=switch.duration_ms,
    )

    recorder.check(
        "old_session_still_displays_logged_in_but_is_fenced",
        old_session.logged_in is True
        and old_session.state == SessionState.FENCED
        and old_session.fence_reason is not None,
        f"logged_in={old_session.logged_in} state={old_session.state.value} "
        f"reason={old_session.fence_reason}",
    )
    old_login = guard._logins.get(old_session.login_id or "")
    recorder.check(
        "old_login_context_invalidated",
        old_login is not None and old_login.state.value == "invalid",
        f"login_state={old_login.state.value if old_login else None}",
    )

    expect_rejection(
        recorder, "old_session_cannot_sign_after_switch",
        lambda: guard.sign(old_session.session_id, h_sign, payload),
        {"session_fenced", "stale_token_generation"},
    )
    expect_rejection(
        recorder, "old_session_cannot_decrypt_after_switch",
        lambda: guard.decrypt(old_session.session_id, h_decrypt, old_blob),
        {"session_fenced", "stale_token_generation"},
    )
    expect_rejection(
        recorder, "old_session_cannot_wrap_after_switch",
        lambda: guard.wrap_key(old_session.session_id, h_wrap, wrapped_target),
        {"session_fenced", "stale_token_generation"},
    )
    expect_rejection(
        recorder, "old_session_cannot_destroy_after_switch",
        lambda: guard.destroy_object(old_session.session_id, h_sign),
        {"session_fenced", "stale_token_generation"},
    )
    expect_rejection(
        recorder, "old_multipart_update_is_fenced",
        lambda: guard.update_multipart(old_mp.operation_id, b"tail"),
        {"operation_fenced"},
    )
    expect_rejection(
        recorder, "old_multipart_final_is_fenced",
        lambda: guard.finalize_multipart(old_mp.operation_id),
        {"operation_fenced"},
    )
    recorder.check(
        "old_multipart_lease_marked_fenced_without_cross_version_continuation",
        old_mp.state.value == "fenced"
        and old_mp.key_version_id == sign_v1.key_version_id,
        f"state={old_mp.state.value} key={old_mp.key_version_id}",
    )

    uncertain_retry = expect_rejection(
        recorder,
        "uncertain_retry_never_executes_new_key_version",
        lambda: guard.sign(
            old_session.session_id, h_sign, uncertain_payload,
            request_id=uncertain_request,
        ),
        {"operation_uncertain"},
    )
    uncertain_entry = guard.journal_entry("acme", uncertain_request)
    recorder.check(
        "uncertain_journal_remains_uncertain",
        uncertain_entry is not None and uncertain_entry.status.value == "uncertain"
        and uncertain_retry is not None
        and uncertain_retry.request_id == uncertain_request,
        f"status={uncertain_entry.status.value if uncertain_entry else None}",
    )

    lost_replay = guard.sign(
        old_session.session_id, h_sign, lost_payload,
        request_id=lost_request,
    )
    recorder.check(
        "response_loss_retry_replays_same_v1_result",
        lost_replay.replayed
        and lost_replay.key_version_id == sign_v1.key_version_id
        and lost_replay.generation == 1
        and lost_replay.output == lost_receipt.output,
        f"replayed={lost_replay.replayed} key={lost_replay.key_version_id} "
        f"gen={lost_replay.generation}",
    )

    beta_session = guard.open_session(worker_id="beta-new-tenant", tenant_id="beta")
    guard.login(beta_session.session_id, principal="beta-tenant")
    beta_key = guard.create_key(
        tenant_id="beta", label="reused-handle-object",
        purpose=KeyPurpose.SIGN, version=1,
        material=b"beta-new-tenant-key-material-0123456789",
    )
    beta_handle = guard.open_handle(
        beta_session.session_id, key_version_id=beta_key.key_version_id
    )
    recorder.check(
        "numeric_handle_value_is_reused_with_new_incarnation",
        beta_handle.value == h_sign.value
        and beta_handle.incarnation != h_sign.incarnation
        and beta_handle.tenant_id == "beta"
        and h_sign.tenant_id == "acme",
        f"old=({h_sign.value},inc{h_sign.incarnation},acme) "
        f"new=({beta_handle.value},inc{beta_handle.incarnation},beta)",
    )
    expect_rejection(
        recorder,
        "stale_handle_ticket_cannot_resolve_reused_value",
        lambda: guard.resolve_handle(h_sign),
        {"handle_incarnation_reused"},
    )
    expect_rejection(
        recorder,
        "old_destroy_ticket_cannot_delete_reused_beta_key",
        lambda: guard.destroy_object(beta_session.session_id, h_sign),
        {"handle_incarnation_reused"},
    )
    beta_result = guard.sign(beta_session.session_id, beta_handle, b"beta-safe")
    beta_key_after = guard.get_key(beta_key.key_version_id)
    recorder.check(
        "new_tenant_key_remains_active_and_usable",
        beta_result.key_version_id == beta_key.key_version_id
        and beta_key_after.state == KeyState.ACTIVE
        and guard.resolve_handle(beta_handle).active,
        f"beta_signature={beta_result.output.hex()[:16]} state={beta_key_after.state}",
    )

    acme_session = guard.open_session(
        worker_id="acme-worker-after-switch", tenant_id="acme"
    )
    guard.login(acme_session.session_id, principal="acme-recovery")
    new_handle = guard.open_handle(
        acme_session.session_id, label="payment-sign", purpose=KeyPurpose.SIGN
    )
    new_result = guard.sign(acme_session.session_id, new_handle, payload)
    expected_v2 = SimCrypto.sign(new_sign.material, payload)
    recorder.check(
        "affected_tenant_recovers_on_standby_with_current_v2",
        new_result.generation == 2
        and new_result.device_id == "device-standby"
        and new_result.key_version_id == new_sign.key_version_id
        and new_result.output == expected_v2
        and new_result.output != old_signature,
        f"gen={new_result.generation} device={new_result.device_id} "
        f"key={new_result.key_version_id}",
    )
    verify_result = guard.verify_signature(
        acme_session.session_id, new_handle, payload, new_result.output
    )
    recorder.check(
        "new_v2_signature_verifies",
        verify_result.output == b"valid",
        "verify returned valid",
    )

    new_mp = guard.begin_multipart(
        acme_session.session_id, new_handle, "sign",
        worker_id="acme-worker-after-switch",
    )
    guard.update_multipart(new_mp.operation_id, payload[:16])
    guard.update_multipart(new_mp.operation_id, payload[16:])
    new_mp_result = guard.finalize_multipart(new_mp.operation_id)
    recorder.check(
        "new_multipart_operation_is_bound_to_one_v2_version",
        new_mp_result.key_version_id == new_sign.key_version_id
        and new_mp_result.output == expected_v2,
        f"key={new_mp_result.key_version_id} operation={new_mp_result.operation_id}",
    )

    decrypt_recovery_handle = guard.open_handle(
        acme_session.session_id, key_version_id=decrypt_v1.key_version_id,
        purpose=KeyPurpose.DECRYPT,
    )
    recovered_plaintext = guard.decrypt(
        acme_session.session_id, decrypt_recovery_handle, old_blob
    ).output
    recorder.check(
        "replicated_non_revoked_v1_can_serve_new_generation_session",
        recovered_plaintext == b"old-customer-secret"
        and decrypt_v1.state == KeyState.ACTIVE,
        f"plaintext={recovered_plaintext!r} key_state={decrypt_v1.state}",
    )

    traffic_after = run_tenant_traffic(
        guard, other_session.session_id, h_other,
        operations=128, workers=4, tenant="globex-after",
    )
    recorder.check(
        "unaffected_tenant_has_continuous_service",
        traffic_during.get("success") is True
        and traffic_after["success"] is True
        and traffic_during.get("errors") == 0
        and traffic_after["errors"] == 0,
        f"during={traffic_during.get('operations')}ops/"
        f"err={traffic_during.get('errors')}; after={traffic_after['operations']}ops/"
        f"err={traffic_after['errors']} gens={traffic_after['generations']}",
        traffic_during=traffic_during,
        traffic_after=traffic_after,
    )

    memory = guard.memory_stats()
    recorder.check(
        "all_registries_respect_real_entry_and_byte_caps",
        memory["within_entry_limits"] and memory["within_byte_limit"]
        and memory["audit_events"] <= memory["audit_capacity"],
        f"total_bytes={memory['total_estimated_bytes']} "
        f"audit={memory['audit_events']}/{memory['audit_capacity']}",
        memory=memory,
    )

    evidence = {
        "switch": {
            "duration_ms": switch.duration_ms,
            "deadline_seconds": switch.deadline_seconds,
            "within_deadline": switch.within_deadline,
            "old_generation": switch.old_generation,
            "new_generation": switch.new_generation,
            "old_device": switch.old_device_id,
            "new_device": switch.new_device_id,
            "fenced_sessions": switch.fenced_sessions,
            "invalidated_logins": switch.invalidated_logins,
            "fenced_handles": switch.fenced_handles,
            "fenced_operations": switch.fenced_operations,
            "replicated_key_versions": switch.replicated_key_versions,
        },
        "old_signature_prefix": old_signature.hex()[:32],
        "new_v2_signature_prefix": new_result.output.hex()[:32],
        "handle_reuse": {
            "old_value": h_sign.value,
            "old_incarnation": h_sign.incarnation,
            "beta_value": beta_handle.value,
            "beta_incarnation": beta_handle.incarnation,
        },
        "retry": {
            "uncertain_request": uncertain_request,
            "lost_request": lost_request,
            "lost_replayed_key": lost_replay.key_version_id,
            "lost_replayed_generation": lost_replay.generation,
            "uncertain_status": uncertain_entry.status.value if uncertain_entry else None,
        },
        "traffic_during": traffic_during,
        "traffic_after": traffic_after,
        "memory": memory,
        "audit_event_count": len(guard.audit_events()),
    }
    return {
        "scenario": "combined_token_reset_label_rotation_primary_standby_switch",
        "checks": recorder.checks,
        "all_pass": recorder.all_pass,
        "evidence": evidence,
    }


def run_resource_budget_checks() -> dict[str, Any]:
    recorder = CheckRecorder()

    from .bounded import BoundedRegistry
    from .errors import ResourceLimitExceeded

    registry = BoundedRegistry("test-entries", max_entries=2)
    registry.put("a", b"x")
    registry.put("b", b"y")
    try:
        registry.put("c", b"z")
    except ResourceLimitExceeded:
        recorder.check("bounded_registry_rejects_entry_overflow", True)
    else:
        recorder.check("bounded_registry_rejects_entry_overflow", False)

    byte_registry = BoundedRegistry(
        "test-bytes", max_entries=10, max_bytes=8,
        size_fn=lambda key, value: len(value),
    )
    byte_registry.put("a", b"abcd")
    try:
        byte_registry.put("b", b"abcdefgh")
    except ResourceLimitExceeded:
        recorder.check("bounded_registry_rejects_byte_overflow", True)
    else:
        recorder.check("bounded_registry_rejects_byte_overflow", False)

    limits = ResourceLimits(
        max_sessions=2,
        max_login_contexts=2,
        max_handles=2,
        max_key_versions=2,
        max_label_bindings=2,
        max_waiting_operations=2,
        max_idempotency_records=2,
        max_audit_events=4,
        max_registry_bytes=10_000_000,
    )
    guard = Pkcs11Guard(limits)
    guard.bootstrap_cluster()
    first = guard.open_session(worker_id="w1", tenant_id="a")
    guard.login(first.session_id)
    second = guard.open_session(worker_id="w2", tenant_id="a")
    guard.login(second.session_id)
    try:
        guard.open_session(worker_id="w3", tenant_id="a")
    except ResourceLimitExceeded:
        recorder.check("guard_session_cap_is_hard", True)
    else:
        recorder.check("guard_session_cap_is_hard", False)

    for index in range(10):
        guard._audit_locked("test_audit", None, f"event-{index}")
    recorder.check(
        "audit_ring_has_real_capacity",
        len(guard.audit_events()) <= limits.max_audit_events,
        f"events={len(guard.audit_events())} cap={limits.max_audit_events}",
    )

    payload_limits = ResourceLimits(
        max_payload_bytes=16,
        max_multipart_bytes=64,
        max_audit_events=16,
    )
    payload_guard = Pkcs11Guard(payload_limits)
    payload_guard.bootstrap_cluster()
    key = payload_guard.create_key(
        tenant_id="budget", label="mp", purpose=KeyPurpose.SIGN,
        material=b"budget-key-material-0123456789",
    )
    session = payload_guard.open_session(worker_id="budget-w", tenant_id="budget")
    payload_guard.login(session.session_id)
    handle = payload_guard.open_handle(session.session_id, key_version_id=key.key_version_id)
    operation = payload_guard.begin_multipart(session.session_id, handle, "sign")
    try:
        payload_guard.update_multipart(operation.operation_id, b"x" * 17)
    except ResourceLimitExceeded:
        recorder.check("single_chunk_payload_cap_is_enforced", True)
    else:
        recorder.check("single_chunk_payload_cap_is_enforced", False)

    payload_guard.update_multipart(operation.operation_id, b"x" * 10)
    try:
        payload_guard.update_multipart(operation.operation_id, b"y" * 60)
    except ResourceLimitExceeded:
        recorder.check("cumulative_multipart_byte_cap_is_enforced", True)
    else:
        recorder.check("cumulative_multipart_byte_cap_is_enforced", False)

    stats = guard.memory_stats()
    recorder.check(
        "memory_stats_reports_caps",
        stats["within_entry_limits"] and stats["audit_capacity"] == 4,
        str({item["name"]: item["entries"] for item in stats["registries"]}),
    )
    return {"checks": recorder.checks, "all_pass": recorder.all_pass}
