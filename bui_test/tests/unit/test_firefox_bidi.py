import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from firefox_bidi import blob_csp_evidence
from smoke_firefox_android import command


class FirefoxAttributionTests(unittest.TestCase):
    def test_utf8_android_output_survives_windows_default_encoding(self):
        result = command(sys.executable, "-c", "import sys;sys.stdout.buffer.write(bytes([0xe2,0x80,0x9d]))")
        self.assertEqual(0, result["returncode"])
        self.assertEqual(chr(0x201d), result["stdout"])

    def test_creator_context_cannot_prove_blob_block(self):
        event = {"method": "log.entryAdded", "params": {"source": {"context": "creator"},
                 "text": "Content-Security-Policy blocked connect-src http://collector/?trial=1 violates policy"}}
        tree = {"contexts": [{"context": "target", "url": "blob:target"}]}
        self.assertEqual([], blob_csp_evidence([event], tree, "blob:target", "http://collector/?trial=1"))
        event["params"]["source"]["context"] = "target"
        self.assertEqual([event], blob_csp_evidence([event], tree, "blob:target", "http://collector/?trial=1"))
        self.assertEqual([], blob_csp_evidence([event], tree, "blob:target", "http://collector/?trial=2"))

    def test_missing_events_are_not_block_evidence(self):
        self.assertEqual([], blob_csp_evidence([], {"contexts": []}, "blob:target", "http://collector"))
