import copy
from html.parser import HTMLParser
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from native_menu_diagnostic import fixture, controls_passed


class DiagnosticTests(unittest.TestCase):
    def controls(self):
        result=dict(status='PASS',session_closed=True,observations=[dict(scheme='https',status='PASS',
                    native_action_available=True,new_tab_verified=True,owned_tab_cleanup='complete')])
        return {browser:copy.deepcopy(result) for browser in ('chrome','firefox')}

    def test_two_verified_https_controls_open_gate(self):
        self.assertTrue(controls_passed(self.controls()))

    def test_missing_browser_or_failed_control_keeps_gate_closed(self):
        self.assertFalse(controls_passed({}))
        controls=self.controls();del controls['firefox']
        self.assertFalse(controls_passed(controls))
        controls=self.controls();controls['firefox']['observations'][0]['status']='UNSUPPORTED_NATIVE_ACTION'
        self.assertFalse(controls_passed(controls))

    def test_action_without_new_tab_is_not_positive(self):
        controls=self.controls();controls['chrome']['observations'][0]['new_tab_verified']=False
        self.assertFalse(controls_passed(controls))

    def test_teardown_or_owned_tab_cleanup_failure_keeps_gate_closed(self):
        controls=self.controls();controls['chrome']['session_closed']=False
        self.assertFalse(controls_passed(controls))
        controls=self.controls();controls['firefox']['observations'][0]['cleanup_error']='failure'
        self.assertFalse(controls_passed(controls))

    def test_all_scheme_fixtures_omit_navigation_shortcuts(self):
        class Anchors(HTMLParser):
            def __init__(self):super().__init__();self.anchors=[]
            def handle_starttag(self,tag,attrs):
                if tag=='a':self.anchors.append(dict(attrs))
        for scheme in ('http','https','data','blob'):
            body=fixture(scheme).decode();parser=Anchors();parser.feed(body)
            self.assertEqual(1,len(parser.anchors))
            self.assertNotIn('target',parser.anchors[0])
            self.assertNotIn('window.open',body)
            self.assertNotIn('.click(',body)
            self.assertNotIn('window.location',body)


if __name__=='__main__':unittest.main()
