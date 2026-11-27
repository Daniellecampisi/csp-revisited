import unittest

from mobile_bui.driver_factory import chrome_capabilities
from mobile_bui.models import ExecutionStatus, OracleStatus
from mobile_bui.oracle import classify_observations


class DriverAndOracleTests(unittest.TestCase):
    def test_disable_fre_is_excluded(self):
        capabilities = chrome_capabilities("emulator-5554")
        self.assertEqual(["disable-fre"], capabilities["goog:chromeOptions"]["excludeSwitches"])
        self.assertTrue(capabilities["appium:chromedriverAutodownload"])
        self.assertTrue(capabilities["appium:noReset"])

    def test_blob_consistent_requires_execution_sentinel(self):
        status, execution, _ = classify_observations(
            "blob",
            action_supported=True,
            navigation_success=True,
            resulting_scheme="blob",
            script_executed=True,
            report_received=False,
            csp_violations=[{"message": "Refused to connect: Content Security Policy directive connect-src 'none'"}],
        )
        self.assertEqual(OracleStatus.CONSISTENT, status)
        self.assertEqual(ExecutionStatus.PASS, execution)

    def test_report_is_candidate_not_confirmed_bug(self):
        status, execution, reason = classify_observations(
            "data",
            action_supported=True,
            navigation_success=True,
            resulting_scheme="http",
            script_executed=None,
            report_received=True,
        )
        self.assertEqual(OracleStatus.CANDIDATE_INCONSISTENCY, status)
        self.assertEqual(ExecutionStatus.FAIL, execution)
        self.assertIn("manual", reason.lower())

    def test_failed_navigation_is_inconclusive(self):
        status, execution, _ = classify_observations(
            "blob",
            action_supported=True,
            navigation_success=False,
            resulting_scheme=None,
            script_executed=None,
            report_received=False,
        )
        self.assertEqual(OracleStatus.INCONCLUSIVE, status)
        self.assertEqual(ExecutionStatus.INCONCLUSIVE, execution)

    def test_absent_report_without_violation_is_inconclusive(self):
        for source_set, executed in (("blob", True), ("data", False)):
            with self.subTest(source_set=source_set):
                status, _, reason = classify_observations(
                    source_set, action_supported=True, navigation_success=True,
                    resulting_scheme=source_set, script_executed=executed, report_received=False,
                )
                self.assertEqual(OracleStatus.INCONCLUSIVE, status)
                self.assertIn("No", reason)

    def test_data_enforcement_needs_blocked_script_and_script_src_violation(self):
        status, execution, _ = classify_observations(
            "data", action_supported=True, navigation_success=True, resulting_scheme="data",
            script_executed=False, report_received=False,
            csp_violations=[{"message": "Content Security Policy directive script-src 'nonce-123'"}],
        )
        self.assertEqual((OracleStatus.CONSISTENT, ExecutionStatus.PASS), (status, execution))

    def test_data_execution_is_candidate_even_without_report(self):
        status, execution, _ = classify_observations(
            "data", action_supported=True, navigation_success=True, resulting_scheme="data",
            script_executed=True, report_received=False,
        )
        self.assertEqual((OracleStatus.CANDIDATE_INCONSISTENCY, ExecutionStatus.FAIL), (status, execution))

    def test_baseline_report_or_missing_telemetry_is_inconclusive(self):
        common = dict(source_set="blob", action_supported=True, navigation_success=True,
                      resulting_scheme="blob", script_executed=True, report_received=False)
        for extra in ({"baseline_report_received": True}, {"observation_complete": False}):
            with self.subTest(extra=extra):
                status, execution, _ = classify_observations(**common, **extra)
                self.assertEqual((OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE), (status, execution))


if __name__ == "__main__":
    unittest.main()
