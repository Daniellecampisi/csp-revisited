import tempfile
from pathlib import Path
from urllib.parse import urlencode
import unittest
from mobile_bui.server_app import create_app


class NoTargetControlTests(unittest.TestCase):
    def test_only_target_changes_and_policy_header_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            client = create_app(Path(directory) / "events.sqlite3").test_client()
            policy = "script-src 'nonce-123' 'unsafe-eval'; connect-src 'none';"
            url = "/render/sep_134?" + urlencode(dict(csp=policy, adapt="mobile"))
            original = client.get(url)
            variant = client.get(url + "&firefox_no_target=1")
            self.assertEqual(200, variant.status_code)
            self.assertEqual(original.data.replace(b' target="_blank"', b'', 1), variant.data)
            self.assertEqual(policy, variant.headers["Content-Security-Policy"])
            self.assertEqual(policy, original.headers["Content-Security-Policy"])
