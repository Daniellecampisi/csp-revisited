import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from csp_completion import prepost_verdict, target_point, inline_scripts, chrome_blocks, baseline_blocks


class CompletionTests(unittest.TestCase):
    def evidence(self):
        return dict(loaded=True,baseline_blocks=[1],post_blocks=[1],baseline_reports=[],reports=[],executed=True,payload_verified=True)

    def test_complete_prepost_block_is_consistent(self):
        self.assertEqual('CONSISTENT',prepost_verdict(**self.evidence()))

    def test_missing_positive_evidence_never_passes(self):
        for key,value in [('baseline_blocks',[]),('post_blocks',[]),('loaded',False),('executed',False),('payload_verified',False)]:
            evidence=self.evidence();evidence[key]=value
            self.assertEqual('INCONCLUSIVE',prepost_verdict(**evidence),key)

    def test_preexisting_report_is_ambiguous_and_post_report_is_candidate(self):
        e=self.evidence();e['baseline_reports']=[1]
        self.assertEqual('INCONCLUSIVE',prepost_verdict(**e))
        e=self.evidence();e['reports']=[1]
        self.assertEqual('CANDIDATE_INCONSISTENCY',prepost_verdict(**e))

    def test_common_native_target_requires_unique_clickable_node(self):
        xml='<hierarchy><node resource-id="a1" clickable="true" bounds="[10,20][30,60]"/></hierarchy>'
        self.assertEqual(20,target_point(xml,'a1')['x'])
        with self.assertRaises(RuntimeError):target_point(xml,'other')

    def test_original_back_probe_is_imported_without_payload_change(self):
        scripts=inline_scripts()
        self.assertIn('window.__cspProbeExecuted = true;',scripts['probe'])
        self.assertIn('securitypolicyviolation',scripts['setup'])
        self.assertIn('script.remove()',scripts['cleanup'])

    def test_unrelated_console_error_cannot_establish_baseline(self):
        logs=[dict(message="http://wrong/ 0 Connecting to http://report/ violates connect-src; blocked")]
        self.assertFalse(chrome_blocks(logs,'http://right/','http://report/'))

    def test_structured_baseline_requires_exact_document_request_and_enforcement(self):
        violation=dict(documentURI='http://creator/',blockedURI='http://report/',effectiveDirective='connect-src',disposition='enforce')
        self.assertEqual([violation],baseline_blocks([violation],'http://creator/','http://report/'))
        for field,value in [('documentURI','http://other/'),('blockedURI','http://other/'),('disposition','report')]:
            changed=dict(violation);changed[field]=value
            self.assertFalse(baseline_blocks([changed],'http://creator/','http://report/'))
