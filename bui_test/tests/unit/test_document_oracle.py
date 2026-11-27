import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

from mobile_bui.config import PROJECT_ROOT
from mobile_bui.document_oracle import evaluate
from mobile_bui.models import OracleStatus


class DocumentOracleTests(unittest.TestCase):
    def check_record(self, source, template, href, doc, logs):
        return evaluate(SimpleNamespace(source_set=source, template_id=template), href=href,
                        document=doc, logs=logs, reports=[], baseline_reports=False, telemetry_complete=True)

    def test_real_titleless_blob_fixture_and_wrong_source(self):
        root = PROJECT_ROOT / 'investigation/full_suite_readiness/artifacts/original_20261117T224349749745Z'
        record = json.loads((root / 'result.json').read_text())
        doc = dict(url=record['document']['url'], ready=record['document']['ready'], script_executed=None)
        logs = json.loads((root / 'browser_logs.json').read_text())
        result = self.check_record('blob', 'sep_134', record['link_href'], doc, logs)
        self.assertEqual(OracleStatus.CONSISTENT, result[0])
        self.assertTrue(result[3]['document_loaded'])
        wrong = [{**entry, 'message': entry['message'].replace(doc['url'], 'http://creator/')} for entry in logs]
        self.assertEqual(OracleStatus.INCONCLUSIVE, self.check_record('blob', 'sep_134', record['link_href'], doc, wrong)[0])

    def test_real_data_fixture_percent_encoding(self):
        record = json.loads((PROJECT_ROOT / 'results/raw/6516a0ff-715e-470c-989f-d914b63fae51_1680_DEPTH1_trial1.json').read_text())
        doc = dict(url=record['resulting_url'], ready='complete', script_executed=False)
        result = self.check_record('data', 'sep_100', record['baseline_observations']['link_href'], doc, record['csp_violations'])
        self.assertEqual(OracleStatus.CONSISTENT, result[0])

    def test_uninstrumented_marker_remains_unknown(self):
        href = 'data:text/html,<script>window.location="http://collector/"</script>'
        doc = dict(url=href, ready='complete', script_executed=None)
        logs = [dict(message=href + " 0 Executing inline script violates script-src 'nonce-123'. The action has been blocked.", source='security')]
        result = self.check_record('data', 'sep_101', href, doc, logs)
        self.assertEqual(OracleStatus.CONSISTENT, result[0])
        self.assertIsNone(result[3]['script_execution_established'])
        self.assertEqual(OracleStatus.INCONCLUSIVE, self.check_record('data', 'sep_101', href, doc, [dict(message='http://creator/ 0 ' + logs[0]['message'])])[0])

    def test_wrong_blob_url_and_absent_telemetry_are_inconclusive(self):
        doc = dict(url='blob:http://creator/wrong', ready='complete', script_executed=True)
        self.assertEqual(OracleStatus.INCONCLUSIVE, self.check_record('blob', 'sep_134', 'blob:http://creator/expected', doc, [])[0])


if __name__ == '__main__':
    unittest.main()
