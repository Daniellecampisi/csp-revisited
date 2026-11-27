import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mobile_bui.config import PROJECT_ROOT, LabConfig
from mobile_bui.corpus import ORIGINAL_ROOT
from mobile_bui.models import ExecutionStatus
from mobile_bui.runner import run_case
from mobile_bui.scenario_loader import load_scenarios
from mobile_bui.startup_diagnostics import capture_startup_failure


class StartupDiagnosticTests(unittest.TestCase):
    def test_bundle_records_available_evidence_and_capture_failures(self):
        def adb_result(command, **_kwargs):
            action = tuple(command[3:])
            outputs = {
                ("shell", "dumpsys", "activity", "activities"): b"topResumedActivity=ActivityRecord{com.android.chrome/.FirstRunActivity}\n",
                ("shell", "dumpsys", "window", "windows"): b"mCurrentFocus=Window{com.android.chrome}\n",
                ("shell", "pidof", "com.android.chrome"): b"1234\n",
                ("exec-out", "screencap", "-p"): b"\x89PNG\r\n\x1a\nimage",
                ("exec-out", "uiautomator", "dump", "/dev/tty"): b"<?xml version='1.0'?><hierarchy></hierarchy>",
                ("logcat", "-d", "-b", "main", "-b", "system", "-b", "crash", "-t", "1500", "-v", "threadtime"): b"Chrome: FirstRunActivity\nOther: noise\nAndroidRuntime: FATAL EXCEPTION\n",
            }
            return subprocess.CompletedProcess(command, 0, outputs[action], b"")

        with tempfile.TemporaryDirectory() as temporary, patch("mobile_bui.startup_diagnostics.subprocess.run", side_effect=adb_result) as run:
            bundle = capture_startup_failure("emulator-5554", "run-123", RuntimeError("chrome not reachable"),
                                             case_id="1680_DEPTH1", root=Path(temporary))
            manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual("run-123", manifest["run_id"])
            self.assertIn("1680_DEPTH1", bundle.name)
            self.assertIn("FirstRunActivity", (bundle / "foreground_activity.txt").read_text(encoding="utf-8"))
            self.assertEqual("1234\n", (bundle / "chrome_pid.txt").read_text(encoding="utf-8"))
            self.assertTrue((bundle / "screen.png").read_bytes().startswith(b"\x89PNG"))
            self.assertTrue((bundle / "native_hierarchy.xml").is_file())
            self.assertIn("FATAL EXCEPTION", (bundle / "logcat_relevant.txt").read_text(encoding="utf-8"))
            self.assertNotIn("Other: noise", (bundle / "logcat_relevant.txt").read_text(encoding="utf-8"))
            self.assertIn("chrome not reachable", (bundle / "appium_chromedriver_error.txt").read_text(encoding="utf-8"))
            self.assertEqual(6, run.call_count)

    def test_adb_unavailable_still_writes_manifest_and_error(self):
        with tempfile.TemporaryDirectory() as temporary, patch("mobile_bui.startup_diagnostics.subprocess.run", side_effect=FileNotFoundError("adb")):
            bundle = capture_startup_failure("emulator-5554", "run-456", RuntimeError("session failed"), root=Path(temporary))
            manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
            self.assertIn("adb", manifest["captures"]["activity"]["error"])
            self.assertIn("session failed", (bundle / "appium_chromedriver_error.txt").read_text(encoding="utf-8"))

    def test_runner_preserves_session_error_when_diagnostics_fail(self):
        cases = load_scenarios(ORIGINAL_ROOT / "scenarios" / "blob", ORIGINAL_ROOT / "scenarios" / "data",
                               source_root=PROJECT_ROOT)
        case = next(item for item in cases if item.case_id == "1680_DEPTH1")
        with tempfile.TemporaryDirectory() as temporary, \
             patch("mobile_bui.runner.prepare_chrome", return_value={}), \
             patch("mobile_bui.runner._response_csp", return_value=case.csp), \
             patch("mobile_bui.runner.create_chrome_driver", side_effect=RuntimeError("chrome not reachable")), \
             patch("mobile_bui.runner.capture_startup_failure", side_effect=OSError("disk full")), \
             patch("mobile_bui.runner.append_result") as append:
            result = run_case(case, LabConfig(), run_id="startup-test", artifact_root=Path(temporary))
        append.assert_called_once_with(result)
        self.assertEqual(ExecutionStatus.ERROR, result.execution_status)
        self.assertIn("chrome not reachable", result.reason)
        self.assertIn("disk full", result.evidence["startup_diagnostics_error"])

    def test_runner_links_bundle_to_failed_trial(self):
        cases = load_scenarios(ORIGINAL_ROOT / "scenarios" / "blob", ORIGINAL_ROOT / "scenarios" / "data",
                               source_root=PROJECT_ROOT)
        case = next(item for item in cases if item.case_id == "1680_DEPTH1")
        bundle = Path("results/startup_diagnostics/example")
        with tempfile.TemporaryDirectory() as temporary, \
             patch("mobile_bui.runner.prepare_chrome", return_value={}), \
             patch("mobile_bui.runner._response_csp", return_value=case.csp), \
             patch("mobile_bui.runner.create_chrome_driver", side_effect=RuntimeError("chrome not reachable")), \
             patch("mobile_bui.runner.capture_startup_failure", return_value=bundle) as capture, \
             patch("mobile_bui.runner.append_result"):
            result = run_case(case, LabConfig(), run_id="startup-link-test", artifact_root=Path(temporary))
        capture.assert_called_once()
        self.assertEqual(str(bundle), result.evidence["startup_diagnostics"])
        self.assertEqual(ExecutionStatus.ERROR, result.execution_status)


if __name__ == "__main__":
    unittest.main()
