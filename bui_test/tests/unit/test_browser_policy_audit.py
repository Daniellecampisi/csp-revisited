from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from browser_policy_audit import normalized_policy,config_key,is_csp_observation

class PolicyCoverageTests(unittest.TestCase):
    def test_meta_and_response_header_delivery_are_not_collapsed(self):
        self.assertNotEqual(config_key('hash',"script-src 'none'",'ordinary','meta'),config_key('hash',"script-src 'none'",'ordinary','meta+response-header'))
    def test_whitespace_is_not_a_new_policy(self):
        self.assertEqual(normalized_policy("script-src  'none';"),normalized_policy(" script-src 'none' ; "))
    def test_activation_and_fixture_changes_are_distinct_configurations(self):
        a=config_key('hash',"script-src 'none';",'anchor')
        self.assertEqual(a,config_key('hash',"script-src  'none'",'anchor'))
        self.assertNotEqual(a,config_key('other',"script-src 'none'",'anchor'))
        self.assertNotEqual(a,config_key('hash',"script-src 'none'",'menu'))
    def test_permissive_control_is_not_enforcement_coverage(self):
        self.assertFalse(is_csp_observation(dict(oracle_status='CONSISTENT',execution_status='PASS',exact_csp="script-src 'unsafe-inline'",classification='permissive control')))
    def test_load_without_csp_verdict_is_not_coverage(self):
        self.assertFalse(is_csp_observation(dict(oracle_status='INCONCLUSIVE',execution_status='OBSERVED',exact_csp="script-src 'none'",classification='adapted')))
