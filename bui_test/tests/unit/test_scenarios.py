import unittest
from unittest.mock import patch

from mobile_bui.config import PROJECT_ROOT, LabConfig
from mobile_bui.corpus import ORIGINAL_ROOT, validate_corpus
from mobile_bui.models import ActionSupport, ExecutionStatus, OracleStatus
from mobile_bui.runner import run_case
from mobile_bui.scenario_loader import classify_action, load_scenarios


class ScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_scenarios(
            ORIGINAL_ROOT / "scenarios" / "blob",
            ORIGINAL_ROOT / "scenarios" / "data",
            source_root=PROJECT_ROOT,
        )

    def test_all_42_scenarios_parse(self):
        self.assertEqual(42, len(self.cases))
        self.assertEqual(21, sum(case.source_set == "blob" for case in self.cases))
        self.assertEqual(21, sum(case.source_set == "data" for case in self.cases))

    def test_known_blob_case_preserves_csp_and_action(self):
        case = next(case for case in self.cases if case.case_id == "2479_DEPTH1")
        self.assertEqual("sep_134", case.template_id)
        self.assertEqual("script-src 'nonce-123' 'unsafe-eval'; connect-src 'none';", case.csp)
        self.assertEqual(ActionSupport.UNSUPPORTED, case.primary_action.support)
        self.assertEqual("Open link in new tab", case.primary_action.title)
        self.assertIsNone(case.primary_action.android_mapping)
        self.assertIn("blob:", case.primary_action.equivalence_note)

    def test_support_exception_is_scoped_to_browser_scheme_and_action(self):
        action = {"type": "mouse", "tag": "#a1", "interaction": {"title": "Open link in new tab"}}
        self.assertEqual(ActionSupport.UNSUPPORTED, classify_action(action, "blob")[0])
        self.assertEqual(ActionSupport.IMPLEMENTED, classify_action(action, "data")[0])
        other_action = {"type": "click", "tag": "#a1", "interaction": {"title": "Left click"}}
        self.assertEqual(ActionSupport.IMPLEMENTED, classify_action(other_action, "blob")[0])

    def test_runner_records_blob_as_unsupported_without_creating_driver(self):
        case = next(case for case in self.cases if case.case_id == "2479_DEPTH1")
        with patch("mobile_bui.runner.create_chrome_driver") as driver, patch("mobile_bui.runner.append_result") as append:
            result = run_case(case, LabConfig(), run_id="classification-test")
        driver.assert_not_called()
        append.assert_called_once_with(result)
        self.assertEqual((OracleStatus.UNSUPPORTED, ExecutionStatus.UNSUPPORTED),
                         (result.oracle_status, result.execution_status))
        self.assertIn("blob:", result.reason)

    def test_data_new_tab_pilot_remains_supported(self):
        case = next(case for case in self.cases if case.case_id == "1680_DEPTH1")
        self.assertEqual(ActionSupport.IMPLEMENTED, case.primary_action.support)
        self.assertEqual("android_chrome_native_long_press_open_in_new_tab", case.primary_action.android_mapping)

    def test_middle_click_is_not_silently_mapped(self):
        case = next(case for case in self.cases if case.case_id == "1671_DEPTH1")
        self.assertEqual(ActionSupport.CANDIDATE_EQUIVALENT_NEEDS_VALIDATION, case.primary_action.support)
        self.assertIsNone(case.primary_action.android_mapping)

    def test_action_classification_counts(self):
        counts = {}
        for case in self.cases:
            key = case.primary_action.support.value
            counts[key] = counts.get(key, 0) + 1
        self.assertEqual(3, counts[ActionSupport.IMPLEMENTED.value])
        self.assertEqual(9, counts[ActionSupport.CANDIDATE_EQUIVALENT_NEEDS_VALIDATION.value])
        self.assertEqual(30, counts[ActionSupport.UNSUPPORTED.value])

    def test_imported_corpus_hashes_and_counts_validate(self):
        validation = validate_corpus()
        self.assertTrue(validation["valid"], validation)


if __name__ == "__main__":
    unittest.main()
