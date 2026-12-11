"""Aggregate chaos safety, resource bounds and SLO benchmark into a report."""

from __future__ import annotations

import json
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .benchmark import run_performance_benchmark
from .scenario import run_resource_budget_checks, run_chaos_scenario


def run_acceptance(*, quick: bool = False,
                   output_path: str | Path | None = None) -> dict[str, Any]:
    started_at = datetime.now(timezone.utc).isoformat()
    try:
        scenario = run_chaos_scenario()
        scenario_error = None
    except Exception:
        scenario = {
            "scenario": "combined_chaos",
            "checks": [{
                "name": "chaos_scenario_exception",
                "passed": False,
                "detail": traceback.format_exc(),
            }],
            "all_pass": False,
            "evidence": {},
        }
        scenario_error = traceback.format_exc()

    budget = run_resource_budget_checks()
    performance = run_performance_benchmark(quick=quick)

    perf_gates = performance["gates"]
    gates = {
        "combined_chaos_safety": bool(scenario.get("all_pass")),
        "resource_memory_bounds": bool(budget.get("all_pass")),
        "throughput_at_least_75_percent_baseline": bool(
            perf_gates["throughput_ratio_at_least_0_75"]
        ),
        "p99_increase_at_most_15_percent": bool(
            perf_gates["p99_ratio_at_most_1_15"]
        ),
        "benchmark_without_errors": bool(perf_gates["no_guarded_errors"]),
    }
    report = {
        "tool": "pkcs11-hsm-session-validator",
        "version": __version__,
        "generated_at_utc": started_at,
        "quick": quick,
        "requirements": {
            "one_valid_generation_purpose_tenant_session_per_operation": True,
            "old_sessions_fenced_after_revocation_reset_failover": True,
            "handle_incarnation_and_label_reuse_cannot_restore_rights": True,
            "multipart_operations_cannot_cross_key_versions": True,
            "timeout_retries_cannot_produce_two_versions": True,
            "uncertain_outcomes_are_explicit": True,
            "failover_deadline_seconds": 3.0,
            "throughput_floor_ratio": 0.75,
            "p99_overhead_limit_ratio": 1.15,
            "unaffected_tenants_continue": True,
            "bounded_sessions_handles_operations_key_versions_logins": True,
        },
        "gates": gates,
        "overall_ok": all(gates.values()),
        "scenario": scenario,
        "resource_budget": budget,
        "performance": performance,
        "scenario_error": scenario_error,
    }
    if output_path is not None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n",
                         encoding="utf-8")
    return report


def print_summary(report: dict[str, Any]) -> None:
    print("PKCS#11 HSM session validator acceptance")
    print(f"version={report['version']} quick={report['quick']}")
    for name, passed in report["gates"].items():
        print(f"[{'PASS' if passed else 'FAIL'}] {name}")
    scenario = report["scenario"]
    for check in scenario.get("checks", []):
        marker = "PASS" if check["passed"] else "FAIL"
        print(f"  [{marker}] {check['name']}: {check['detail']}")
    budget = report["resource_budget"]
    for check in budget.get("checks", []):
        marker = "PASS" if check["passed"] else "FAIL"
        print(f"  [{marker}] budget:{check['name']}: {check['detail']}")
    performance = report["performance"]
    ratios = performance["ratios"]
    print(
        "performance: "
        f"throughput_ratio={ratios['throughput_guarded_over_baseline']:.3f} "
        f"(floor {ratios['throughput_floor']}) "
        f"p99_ratio={ratios['p99_guarded_over_baseline']:.3f} "
        f"(limit {ratios['p99_limit']})"
    )
    evidence = scenario.get("evidence", {})
    switch = evidence.get("switch", {})
    if switch:
        print(
            "failover: "
            f"{switch.get('duration_ms', 0):.3f}ms "
            f"gen {switch.get('old_generation')}->{switch.get('new_generation')} "
            f"fenced sessions={switch.get('fenced_sessions')} "
            f"handles={switch.get('fenced_handles')} "
            f"operations={switch.get('fenced_operations')}"
        )
    print(f"overall_ok={report['overall_ok']}")
