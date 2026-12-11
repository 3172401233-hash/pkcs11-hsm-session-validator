"""Throughput and P99 overhead benchmark for the validation guard."""

from __future__ import annotations

import gc
import math
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from .crypto import SimCrypto
from .guard import Pkcs11Guard
from .limits import ResourceLimits
from .models import KeyPurpose

THROUGHPUT_FLOOR = 0.75
P99_OVERHEAD_LIMIT = 1.15


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = math.floor(position)
    high = math.ceil(position)
    if low == high:
        return ordered[low]
    weight = position - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def _run_round(target: Callable[[bytes], object], operations: int,
               workers: int, payload: bytes) -> dict[str, float | int]:
    per_worker = max(1, operations // workers)
    total_operations = per_worker * workers
    latencies: list[float] = []
    errors: list[str] = []

    def worker() -> list[float]:
        local_latencies: list[float] = []
        for _ in range(per_worker):
            started = time.perf_counter()
            try:
                target(payload)
            except Exception as exc:  # benchmark must report, not hide
                errors.append(f"{type(exc).__name__}: {exc}")
            finally:
                local_latencies.append((time.perf_counter() - started) * 1000.0)
        return local_latencies

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(worker) for _ in range(workers)]
        for future in as_completed(futures):
            latencies.extend(future.result())
    elapsed = max(time.perf_counter() - started, 1e-9)
    return {
        "operations": total_operations,
        "elapsed_seconds": elapsed,
        "throughput_ops_per_second": total_operations / elapsed,
        "p50_ms": percentile(latencies, 0.50),
        "p99_ms": percentile(latencies, 0.99),
        "p999_ms": percentile(latencies, 0.999),
        "max_ms": max(latencies),
        "errors": len(errors),
        "first_error": errors[0] if errors else "",
    }


def _median(values: list[float]) -> float:
    return percentile(values, 0.5)


def run_performance_benchmark(*, quick: bool = False,
                              guard: Pkcs11Guard | None = None) -> dict:
    if quick:
        operations = 480
        payload_size = 1024
        workers = 4
        rounds = 3
        warmup = 60
        hsm_latency_ms = 2.0
    else:
        operations = 2400
        payload_size = 1024
        workers = 8
        rounds = 5
        warmup = 200
        hsm_latency_ms = 4.0
    hsm_latency_seconds = hsm_latency_ms / 1000.0

    own_guard = guard is None
    if own_guard:
        guard = Pkcs11Guard(ResourceLimits(
            max_sessions=16,
            max_login_contexts=16,
            max_handles=32,
            max_key_versions=16,
            max_label_bindings=16,
            max_waiting_operations=64,
            max_idempotency_records=64,
            max_audit_events=256,
        ))
        guard.bootstrap_cluster()

    assert guard is not None
    key = guard.create_key(
        tenant_id="benchmark-tenant",
        label="benchmark-sign",
        purpose=KeyPurpose.SIGN,
        version=1,
        material=b"benchmark-key-material-0123456789abcdef",
    )
    session = guard.open_session(worker_id="benchmark-worker", tenant_id="benchmark-tenant")
    guard.login(session.session_id, principal="benchmark")
    handle = guard.open_handle(session.session_id, key_version_id=key.key_version_id)
    payload = b"benchmark-payload-" + b"x" * (payload_size - 18)

    raw_key_material = key.material
    def baseline_target(data: bytes) -> bytes:
        try:
            return SimCrypto.sign(raw_key_material, data)
        finally:
            # Models the device/network round trip present in a real HSM call.
            time.sleep(hsm_latency_seconds)

    def guarded_target(data: bytes) -> OperationResult:
        result = guard.sign(session.session_id, handle, data)
        time.sleep(hsm_latency_seconds)
        return result

    for _ in range(warmup):
        baseline_target(payload)
        guarded_target(payload)

    baseline_rounds: list[dict] = []
    guarded_rounds: list[dict] = []
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for round_index in range(rounds):
            if round_index % 2 == 0:
                baseline_round = _run_round(
                    baseline_target, operations, workers, payload
                )
                guarded_round = _run_round(
                    guarded_target, operations, workers, payload
                )
            else:
                guarded_round = _run_round(
                    guarded_target, operations, workers, payload
                )
                baseline_round = _run_round(
                    baseline_target, operations, workers, payload
                )
            baseline_rounds.append(baseline_round)
            guarded_rounds.append(guarded_round)
    finally:
        if gc_was_enabled:
            gc.enable()

    baseline_throughput = _median([
        float(round_result["throughput_ops_per_second"]) for round_result in baseline_rounds
    ])
    guarded_throughput = _median([
        float(round_result["throughput_ops_per_second"]) for round_result in guarded_rounds
    ])
    baseline_p99 = _median([
        float(round_result["p99_ms"]) for round_result in baseline_rounds
    ])
    guarded_p99 = _median([
        float(round_result["p99_ms"]) for round_result in guarded_rounds
    ])
    paired_throughput_ratios = [
        float(guarded["throughput_ops_per_second"])
        / max(float(baseline["throughput_ops_per_second"]), 1e-9)
        for baseline, guarded in zip(baseline_rounds, guarded_rounds)
    ]
    paired_p99_ratios = [
        float(guarded["p99_ms"]) / max(float(baseline["p99_ms"]), 1e-9)
        for baseline, guarded in zip(baseline_rounds, guarded_rounds)
    ]
    throughput_ratio = _median(paired_throughput_ratios)
    p99_ratio = _median(paired_p99_ratios)
    error_count = sum(int(round_result["errors"]) for round_result in guarded_rounds)

    gates = {
        "throughput_ratio_at_least_0_75": throughput_ratio >= THROUGHPUT_FLOOR,
        "p99_ratio_at_most_1_15": p99_ratio <= P99_OVERHEAD_LIMIT,
        "no_guarded_errors": error_count == 0,
    }
    return {
        "config": {
            "operations_per_round": operations,
            "payload_bytes": payload_size,
            "workers": workers,
            "rounds": rounds,
            "warmup": warmup,
            "hsm_round_trip_latency_ms": hsm_latency_ms,
        },
        "baseline": {
            "median_throughput_ops_per_second": baseline_throughput,
            "median_p99_ms": baseline_p99,
            "rounds": baseline_rounds,
        },
        "guarded": {
            "median_throughput_ops_per_second": guarded_throughput,
            "median_p99_ms": guarded_p99,
            "rounds": guarded_rounds,
            "error_count": error_count,
        },
        "ratios": {
            "throughput_guarded_over_baseline": throughput_ratio,
            "p99_guarded_over_baseline": p99_ratio,
            "throughput_floor": THROUGHPUT_FLOOR,
            "p99_limit": P99_OVERHEAD_LIMIT,
            "paired_throughput_ratios": paired_throughput_ratios,
            "paired_p99_ratios": paired_p99_ratios,
        },
        "gates": gates,
        "all_pass": all(gates.values()),
    }
