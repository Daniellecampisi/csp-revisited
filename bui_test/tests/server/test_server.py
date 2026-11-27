import json
import tempfile
import unittest
from pathlib import Path

from mobile_bui.server_app import create_app


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "events.sqlite3"
        self.app = create_app(self.db)
        self.app.testing = True
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def test_health(self):
        response = self.client.get("/health")
        self.assertEqual(200, response.status_code)
        self.assertEqual("ok", response.get_json()["status"])

    def test_exact_csp_header_and_template(self):
        csp = "script-src 'nonce-123' 'unsafe-eval'; connect-src 'none';"
        response = self.client.get(
            "/render/sep_134",
            query_string={"csp": csp, "adapt": "mobile", "run_id": "r1", "case_id": "2479_DEPTH1"},
        )
        self.assertEqual(200, response.status_code)
        self.assertEqual(csp, response.headers["Content-Security-Policy"])
        self.assertEqual("adapted", response.headers["X-Mobile-BUI-Template-Variant"])
        body = response.get_data(as_text=True)
        self.assertIn("mobileBuiScriptExecuted", body)
        self.assertIn("run_id=r1", body)

    def test_missing_csp_is_400_and_unknown_template_is_404(self):
        self.assertEqual(400, self.client.get("/render/sep_134").status_code)
        self.assertEqual(404, self.client.get("/render/sep_9999", query_string={"csp": "default-src 'none'"}).status_code)

    def test_data_pilot_adaptation_has_execution_sentinel_and_tracking(self):
        response = self.client.get(
            "/render/sep_100",
            query_string={"csp": "script-src 'nonce-123';", "adapt": "mobile", "run_id": "r-data", "case_id": "1680_DEPTH1"},
        )
        self.assertEqual("adapted", response.headers["X-Mobile-BUI-Template-Variant"])
        body = response.get_data(as_text=True)
        self.assertIn("mobileBuiScriptExecuted", body)
        self.assertIn("run_id=r-data", body)
        self.assertIn("case_id=1680_DEPTH1", body)

    def test_report_event_is_queryable(self):
        response = self.client.get("/report/report", query_string={"run_id": "r2", "case_id": "c2"})
        self.assertEqual(200, response.status_code)
        events = self.client.get("/api/events", query_string={"run_id": "r2", "case_id": "c2"}).get_json()
        self.assertEqual(1, len(events))
        self.assertEqual("report", events[0]["event_type"])


if __name__ == "__main__":
    unittest.main()
