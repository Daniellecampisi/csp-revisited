import unittest

from mobile_bui.config import PROJECT_ROOT
from mobile_bui.corpus import ORIGINAL_ROOT, validate_corpus
from mobile_bui.models import ActionSupport
from mobile_bui.scenario_loader import load_scenarios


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
        self.assertEqual(ActionSupport.IMPLEMENTED, case.primary_action.support)
        self.assertEqual("Open link in new tab", case.primary_action.title)

    def test_middle_click_is_not_silently_mapped(self):
        case = next(case for case in self.cases if case.case_id == "1671_DEPTH1")
        self.assertEqual(ActionSupport.CANDIDATE_EQUIVALENT_NEEDS_VALIDATION, case.primary_action.support)
        self.assertIsNone(case.primary_action.android_mapping)

    def test_action_classification_counts(self):
        counts = {}
        for case in self.cases:
            key = case.primary_action.support.value
            counts[key] = counts.get(key, 0) + 1
        self.assertEqual(11, counts[ActionSupport.IMPLEMENTED.value])
        self.assertEqual(9, counts[ActionSupport.CANDIDATE_EQUIVALENT_NEEDS_VALIDATION.value])
        self.assertEqual(22, counts[ActionSupport.UNSUPPORTED.value])

    def test_imported_corpus_hashes_and_counts_validate(self):
        validation = validate_corpus()
        self.assertTrue(validation["valid"], validation)


if __name__ == "__main__":
    unittest.main()
