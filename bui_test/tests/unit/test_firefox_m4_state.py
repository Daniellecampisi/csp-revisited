import sys
import unittest
import xml.etree.ElementTree as E
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from firefox_m4_native import is_tray,view_state,document,fresh_post_return

class M4StateTests(unittest.TestCase):
    def test_tab_counter_is_not_proof_of_tray(self):
        t=E.fromstring('<h><n content-desc="Non-private Tabs Open: 9. Tap to switch tabs."/></h>')
        self.assertFalse(is_tray(t))
    def test_actual_tray_actions_are_distinct_from_page(self):
        t=E.fromstring('<h><n content-desc="Open tabs menu"/><n content-desc="Add tab"/></h>')
        self.assertEqual('TAB_TRAY',view_state(t,'original','second'))
    def test_page_requires_title_and_actual_document_marker(self):
        t=E.fromstring('<h><n class="android.webkit.WebView" text="original"/><n text="Document: 4df821da-478b-4e87-989a-bdf1916fa96a"/></h>')
        self.assertEqual('ORIGINAL_PAGE',view_state(t,'original','second'))
        self.assertEqual('4df821da-478b-4e87-989a-bdf1916fa96a',document(t))
        self.assertEqual('UNKNOWN',view_state(E.fromstring('<h><n class="android.webkit.WebView" text="original"/></h>'),'original','second'))
    def test_new_tab_not_confused_with_loaded_test_document(self):
        self.assertEqual('NEW_TAB',view_state(E.fromstring('<h><n content-desc="Firefox"/></h>'),'original','second'))
    def test_beacon_arrival_order_does_not_replace_browser_time(self):
        probe=dict(time=100,event_id=28)
        o=dict(header='policy',violations=[dict(time=110,event_id=26)],events=[dict(type='header',reason='native-probe-button',time=120,csp='policy')])
        self.assertTrue(fresh_post_return(o,probe))
        o['violations']=[dict(time=90,event_id=30)]
        self.assertFalse(fresh_post_return(o,probe))

if __name__=='__main__':unittest.main()
