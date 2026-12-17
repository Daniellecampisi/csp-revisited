"""Guard against silently tapping an ambiguous or mismatched tablet control."""
import sys,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import tablet_night as tablet

class TabletTargetSafetyTests(unittest.TestCase):
    def browser(self,xml,identity=None):
        driver=SimpleNamespace(execute_script=Mock(return_value=identity or dict(id='a1',text='click',tag='A',href='data:text/html,test')))
        return SimpleNamespace(d=driver,snap=Mock(return_value=xml))
    def test_unique_accessible_link_with_nonclickable_text_child(self):
        b=self.browser('<hierarchy><node clickable="true" content-desc="click" bounds="[10,20][50,60]"/><node clickable="false" text="click" bounds="[10,20][50,60]"/></hierarchy>')
        with tempfile.TemporaryDirectory() as tmp:
            point=tablet.tablet_target(b,Path(tmp),'a1')
            self.assertEqual((30,40),(point['x'],point['y']))
            self.assertEqual('a1',point['dom_identity']['id'])
    def test_ambiguous_native_labels_never_inject_input(self):
        b=self.browser('<hierarchy><node clickable="true" content-desc="click" bounds="[0,0][10,10]"/><node clickable="true" text="click" bounds="[20,20][30,30]"/></hierarchy>')
        with tempfile.TemporaryDirectory() as tmp,patch.object(tablet,'adb') as adb:
            with self.assertRaisesRegex(RuntimeError,'found 2'):tablet.tablet_tap(b,Path(tmp),'a1')
            adb.assert_not_called()
    def test_unrelated_native_control_never_injects_input(self):
        b=self.browser('<hierarchy><node clickable="true" text="different" bounds="[0,0][10,10]"/></hierarchy>')
        with tempfile.TemporaryDirectory() as tmp,patch.object(tablet,'adb') as adb:
            with self.assertRaisesRegex(RuntimeError,'found 0'):tablet.tablet_tap(b,Path(tmp),'a1')
            adb.assert_not_called()
    def test_missing_dom_identity_never_reads_or_taps_native_ui(self):
        b=self.browser('<hierarchy/>');b.d.execute_script.return_value=None
        with tempfile.TemporaryDirectory() as tmp,patch.object(tablet,'adb') as adb:
            with self.assertRaisesRegex(RuntimeError,'No unique DOM identity'):tablet.tablet_tap(b,Path(tmp),'a1')
            b.snap.assert_not_called();adb.assert_not_called()
