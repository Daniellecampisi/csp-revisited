import json,tempfile,unittest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from mobile_bui.server_app import create_app
from mobile_bui.mobile_interactions import PAGE,POLICY,baseline_blocks
from run_mobile_interactions import verdict,observe,normalize

class MobileInteractionTests(unittest.TestCase):
    def test_violation_filter_requires_document_target_directive_and_enforcement(self):
        valid=dict(documentURI='document',blockedURI='target',effectiveDirective='connect-src',disposition='enforce')
        invalid=[dict(valid,**{key:'different'}) for key in valid]
        self.assertEqual([valid],baseline_blocks([valid]+invalid,'document','target'))
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.client=create_app(Path(self.tmp.name)/'events.sqlite').test_client()
    def tearDown(self):self.tmp.cleanup()
    def test_fixture_header_nonce_and_unique_reload_identity(self):
        a=self.client.get(PAGE+'?run_id=unit&case_id=refresh');b=self.client.get(PAGE+'?run_id=unit&case_id=refresh')
        self.assertEqual(POLICY,a.headers['Content-Security-Policy']);self.assertIn(b'<script nonce="123">',a.data)
        self.assertNotEqual(a.headers['X-Mobile-Document-ID'],b.headers['X-Mobile-Document-ID'])
    def test_head_verification_is_not_logged_as_a_document_reload(self):
        self.client.head(PAGE+'?run_id=unit&case_id=head')
        events=self.client.get('/api/events?run_id=unit&case_id=head').get_json()
        self.assertEqual('HEAD',events[0]['method']);self.assertFalse(json.loads(events[0]['body_text'])['document_id'])
        self.assertEqual(POLICY,json.loads(events[0]['body_text'])['response_headers']['Content-Security-Policy'])
    def test_telemetry_uses_existing_event_storage(self):
        self.client.post('/mobile-experiments/events?run_id=unit&case_id=e',data=json.dumps({'type':'nonce-start','documentId':'unit'}))
        events=self.client.get('/api/events?run_id=unit&case_id=e').get_json();self.assertEqual('mobile_event',events[0]['event_type'])
    def observation(self):return dict(response_csp_header=POLICY,nonce_ran=True,violations=[{'raw':'positive CSP evidence'}],browser_header_checks=[{'csp':POLICY}],blocked_request_reached_server=False,request_resolved=False)
    def test_failed_gesture_is_not_a_csp_pass(self):
        self.assertEqual('INCONCLUSIVE',verdict(False,self.observation(),self.observation()))
    def test_reached_blocked_endpoint_is_never_consistent(self):
        a=self.observation();b=self.observation();b['blocked_request_reached_server']=True
        self.assertEqual('CANDIDATE_INCONSISTENCY',verdict(True,a,b))
    def test_firefox_absolute_report_uri_preserves_policy_comparison(self):
        firefox=POLICY.replace('report-uri /mobile-experiments/report','report-uri http://10.0.2.2:8765/mobile-experiments/report')
        self.assertEqual(normalize(POLICY),normalize(firefox))
        self.assertNotEqual(normalize(POLICY),normalize(firefox.replace("'nonce-123'","'unsafe-inline'")))
