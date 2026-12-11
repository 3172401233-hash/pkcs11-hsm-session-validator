import unittest

from pkcs11_session_validator.scenario import (
    run_resource_budget_checks,
    run_chaos_scenario,
)


class AcceptanceScenarioTests(unittest.TestCase):
    def test_combined_chaos_scenario_passes_all_checks(self) -> None:
        report = run_chaos_scenario()
        failed = [check for check in report["checks"] if not check["passed"]]
        self.assertTrue(
            report["all_pass"],
            "failed checks: " + "; ".join(
                f"{check['name']}: {check['detail']}" for check in failed
            ),
        )
        self.assertLessEqual(report["evidence"]["switch"]["duration_ms"], 3000)

    def test_resource_budget_checks_pass(self) -> None:
        report = run_resource_budget_checks()
        failed = [check for check in report["checks"] if not check["passed"]]
        self.assertTrue(
            report["all_pass"],
            "failed budget checks: " + "; ".join(
                f"{check['name']}: {check['detail']}" for check in failed
            ),
        )


if __name__ == "__main__":
    unittest.main()
