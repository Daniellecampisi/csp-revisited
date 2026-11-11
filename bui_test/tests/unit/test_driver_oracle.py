import unittest

from mobile_bui.driver_factory import chrome_capabilities
from mobile_bui.models import ExecutionStatus, OracleStatus
from mobile_bui.oracle import classify_observations


class DriverAndOracleTests(unittest.TestCase):
    def test_disable_fre_is_excluded(self):
        capabilities = chrome_capabilities("emulator-5554")
        self.assertEqual(["disable-fre"], capabilities["goog:chromeOptions"]["excludeSwitches"])
        self.assertTrue(capabilities["appium:chromedriverAutodownload"])

    def test_blob_consistent_requires_execution_sentinel(self):
        status, execution, _ = classify_observations(
            "blob",
            action_supported=True,
            navigation_success=True,
            resulting_scheme="blob",
            script_executed=True,
            report_received=False,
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


if __name__ == "__main__":
    unittest.main()
