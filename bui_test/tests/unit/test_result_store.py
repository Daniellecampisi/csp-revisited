import json
import tempfile
import unittest
import sqlite3
import uuid
from contextlib import closing
from pathlib import Path

from mobile_bui.models import ExecutionStatus, OracleStatus, TrialResult
from mobile_bui.result_store import append_result
from mobile_bui.result_store import DEFAULT_JSONL


class ResultStoreTests(unittest.TestCase):
    def test_result_serializes_enums_and_appends_jsonl(self):
        result = TrialResult(
            run_id=str(uuid.uuid4()), timestamp_utc="2026-11-10T00:00:00+00:00", trial=1,
            case_id="case", source_set="blob", upstream_commit="sha",
            original_html_filename="sep_1.html", original_html_sha256="h",
            original_json_filename="case.json", original_json_sha256="j",
            source_browser="brave", tested_browser="Android Chrome",
            original_corpus_url="https://attacker.com", adapted_url="http://10.0.2.2",
            csp="script-src 'none'", response_csp_header="script-src 'none'",
            interaction_source_title="Open link in new tab", interaction_source_type="mouse",
            android_mapping="mapping", precondition_satisfied=True, navigation_success=True,
            new_tab_count=1, resulting_url="blob:http://x/id", resulting_scheme="blob",
            script_executed=True, report_request_received=False,
            oracle_status=OracleStatus.CONSISTENT, execution_status=ExecutionStatus.PASS,
            reason="expected",
        )
        self.assertEqual("CONSISTENT", result.to_dict()["oracle_status"])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            append_result(result, root / "results.sqlite3", root / "trials.jsonl")
            payload = json.loads((root / "trials.jsonl").read_text(encoding="utf-8"))
            self.assertEqual("PASS", payload["execution_status"])
            self.assertEqual("synthetic_fixture", payload["result_origin"])
            per_trial = root / f"{result.run_id}_{result.case_id}_trial1.json"
            self.assertEqual(payload, json.loads(per_trial.read_text(encoding="utf-8")))
            self.assertFalse((DEFAULT_JSONL.parent / per_trial.name).exists())
            with closing(sqlite3.connect(root / "results.sqlite3")) as connection:
                self.assertEqual(1, connection.execute("SELECT count(*) FROM trials").fetchone()[0])
            with self.assertRaises(FileExistsError):
                append_result(result, root / "results.sqlite3", root / "trials.jsonl")
            self.assertEqual(1, len((root / 'trials.jsonl').read_text().splitlines()))
            with closing(sqlite3.connect(root / 'results.sqlite3')) as connection:
                self.assertEqual(1, connection.execute('SELECT count(*) FROM trials').fetchone()[0])


if __name__ == "__main__":
    unittest.main()
