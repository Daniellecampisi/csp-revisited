from pathlib import Path
import shlex
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from firefox_alternatives import adb_text_argument,walk,evaluate,DATA_POLICY,BLOB_POLICY,ORIGINAL_ROOT
from mobile_bui.scenario_loader import parse_scenario


class AlternativesTests(unittest.TestCase):
    def test_data_payload_is_one_remote_shell_argument(self):
        value="data:text/html,<script>window.location='https://attacker.com/report/report'</script>"
        self.assertEqual([value],shlex.split(adb_text_argument(value)))

    def test_android_space_escape_is_explicit_and_unambiguous(self):
        value='data:text/plain,one two'
        self.assertEqual(value,shlex.split(adb_text_argument(value))[0].replace('%s',' '))
        with self.assertRaises(ValueError):adb_text_argument('data:text/plain,literal%s')

    def test_nested_contexts_are_not_dropped(self):
        self.assertEqual(['top','child'],[n['context'] for n in walk([dict(context='top',children=[dict(context='child')])])])

    def test_protocol_exception_is_not_a_document_result(self):
        class Fake:
            def call(self,*args):return dict(type='exception',exceptionDetails={})
        with self.assertRaises(RuntimeError):evaluate(Fake(),'ctx','location.href')

    def test_original_policy_values_preserved_for_all_target_ids(self):
        for case in ['1680','1682','1683','1684','1686','1687','1688','1690','1691']:
            self.assertEqual(DATA_POLICY,parse_scenario(ORIGINAL_ROOT/'scenarios/data'/(case+'_DEPTH1.json'),'data').csp)
        for case in ['2482','2486','2491','2496']:
            self.assertEqual(BLOB_POLICY,parse_scenario(ORIGINAL_ROOT/'scenarios/blob'/(case+'_DEPTH1.json'),'blob').csp)
