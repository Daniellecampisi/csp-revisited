import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from browser_final import inline_verdict,policy_from_list

class FinalInvestigationTests(unittest.TestCase):
    def sample(self):return dict(loaded=True,baseline=dict(plain=False,nonce123=True),post=dict(plain=False,nonce123=True),blocks=[{'raw':'attributed original script block'}],payload_verified=True,attempts=[])
    def test_load_without_original_block_is_not_csp_success(self):
        v=self.sample();v['blocks']=[];self.assertEqual('INCONCLUSIVE',inline_verdict(**v))
    def test_wrong_payload_or_missing_nonce_control_cannot_pass(self):
        for key,value in [('payload_verified',False),('post',dict(plain=False,nonce123=False))]:
            v=self.sample();v[key]=value;self.assertEqual('INCONCLUSIVE',inline_verdict(**v))
    def test_request_attempt_is_candidate_not_consistent(self):
        v=self.sample();v['attempts']=[{'request':'original report'}];self.assertEqual('CANDIDATE_INCONSISTENCY',inline_verdict(**v))
    def test_positive_attributed_enforcement_with_controls(self):self.assertEqual('CONSISTENT',inline_verdict(**self.sample()))
    def test_selected_policies_come_from_exact_original_source_url(self):
        a,p=policy_from_list(3,'sep_100');b,q=policy_from_list(8,'sep_100')
        self.assertIn("script-src-elem  'nonce-123' 'strict-dynamic'",a);self.assertIn("'unsafe-inline'",b)
        self.assertNotEqual(a,b);self.assertIn('/sep_100?',p['url']);self.assertIn('/sep_100?',q['url'])
