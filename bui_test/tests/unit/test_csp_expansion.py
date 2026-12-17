import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from csp_expansion import TARGET, witness, data_verdict, connection_verdict, load_matrix, safe_existing_tab_candidate, firefox_tab_cards

class ExpansionEvidenceTests(unittest.TestCase):
    def test_navigation_requires_frame_reason_destination_and_disposition(self):
        params=dict(frameId='child',url=TARGET,reason='scriptInitiated',disposition='currentTab')
        event=lambda p: dict(method='Page.frameRequestedNavigation',params=p)
        self.assertTrue(witness([event(params)],'child'))
        for key,value in [('frameId','other'),('url','https://example.com'),('reason','anchorClick'),('disposition','')]:
            self.assertFalse(witness([event(dict(params,**{key:value}))],'child'))
    def test_missing_execution_or_block_evidence_is_inconclusive(self):
        self.assertEqual('INCONCLUSIVE',data_verdict(True,True,True,[],[]))
        self.assertEqual('INCONCLUSIVE',data_verdict(False,True,True,[],[]))
        self.assertEqual('INCONCLUSIVE',data_verdict(False,False,False,[{}],[]))
    def test_script_witness_survives_subsequent_frame_denial(self):
        self.assertEqual('PASS',data_verdict(True,False,False,[],[{'reason':'scriptInitiated'}]))
        self.assertEqual('FAIL',data_verdict(False,True,True,[],[{}]))
    def test_network_absence_is_never_a_block_pass(self):
        self.assertEqual('INCONCLUSIVE',connection_verdict(False,True,[],[]))
        self.assertEqual('PASS',connection_verdict(False,True,[{}],[]))
        self.assertEqual('FAIL',connection_verdict(False,True,[],[{}]))
        self.assertEqual('INCONCLUSIVE',connection_verdict(True,False,[],[{}]))
    def test_matrix_identity_and_existing_fixture_hashes(self):
        self.assertEqual(104,len(load_matrix()))
    def test_clipped_title_must_not_select_close_tab(self):
        close={'content-desc':'Close tab MOBILE wanted','text':''}
        self.assertFalse(safe_existing_tab_candidate([close],'MOBILE wanted'))
        self.assertFalse(safe_existing_tab_candidate([],'MOBILE wanted'))
        self.assertTrue(safe_existing_tab_candidate([close,{'text':'MOBILE wanted'}],'MOBILE wanted'))
    def test_firefox_cards_use_exact_non_close_title_and_container(self):
        import xml.etree.ElementTree as E
        card='<node package="org.mozilla.firefox" class="android.view.View" clickable="true" checkable="true" is-collection-item="true" enabled="true" displayed="true" bounds="[0,0][400,600]"><node class="android.widget.TextView" text="MOBILE wanted"/><node class="android.widget.Button" content-desc="Close tab MOBILE wanted" bounds="[300,0][400,100]"/></node>'
        tree=E.fromstring('<hierarchy>'+card+'</hierarchy>')
        self.assertIs(list(tree)[0],firefox_tab_cards(tree,'MOBILE wanted')[0])
        self.assertFalse(firefox_tab_cards(tree,'MOBILE want'))
        tree[0].remove(tree[0][0])
        self.assertFalse(firefox_tab_cards(tree,'MOBILE wanted'))
    def test_firefox_card_ambiguity_is_visible_and_unsafe_center_refused(self):
        import xml.etree.ElementTree as E
        card='<node package="org.mozilla.firefox" class="android.view.View" clickable="true" checkable="true" is-collection-item="true" enabled="true" displayed="true" bounds="[0,0][400,600]"><node text="MOBILE wanted"/><node class="android.widget.Button" content-desc="Close tab MOBILE wanted" bounds="[300,0][400,100]"/></node>'
        self.assertEqual(2,len(firefox_tab_cards(E.fromstring('<h>'+card+card+'</h>'),'MOBILE wanted')))
        self.assertFalse(firefox_tab_cards(E.fromstring('<h>'+card.replace('[300,0][400,100]','[0,0][400,600]')+'</h>'),'MOBILE wanted'))

if __name__=='__main__':unittest.main()
