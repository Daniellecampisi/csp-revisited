"""One gated Firefox 2479_DEPTH1 trial; original corpus and Chrome stay unchanged."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from smoke_firefox_android import command, dump, environment
from firefox_bidi import Recorder, blob_csp_evidence
from mobile_bui.config import LabConfig, PROJECT_ROOT
from mobile_bui.context_menu import NativeActionUnavailable
from mobile_bui.corpus import ORIGINAL_ROOT
from mobile_bui.document_oracle import evaluate
from mobile_bui.firefox_driver import create_firefox_driver, firefox_capabilities
from mobile_bui.models import ExecutionStatus, OracleStatus
from mobile_bui.result_store import append_result
from mobile_bui.runner import _new_result, _events, _host_url, ADAPTED_BLOB_CASES
from mobile_bui.scenario_loader import parse_scenario
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait


def adb(device, *args):
    result = command("adb", "-s", device, *args)
    if result["returncode"]:
        raise RuntimeError(json.dumps(result))
    return result["stdout"]


def native_snapshot(device, bundle, name):
    remote = f"/sdcard/firefox-bui-{bundle.name}-{name}.xml"
    args = ["adb", "-s", device, "exec-out", "screencap", "-p"]
    print("COMMAND " + subprocess.list2cmdline(args), flush=True)
    png = subprocess.run(args, capture_output=True, timeout=30, check=True).stdout
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        raise RuntimeError("ADB returned no valid native screenshot")
    (bundle / f"{name}_native.png").write_bytes(png)
    time.sleep(1)
    diagnostics = []
    for attempt in range(2):
        diagnostics.append(adb(device, "shell", "uiautomator", "dump", "--compressed", remote))
        check = command("adb", "-s", device, "shell", "cat", remote)
        dump(bundle / f"{name}_dump_diagnostics.json", dict(outputs=diagnostics, read=check))
        if check["returncode"] == 0:
            xml = check["stdout"]
            ET.fromstring(xml)
            (bundle / f"{name}_native.xml").write_text(xml, encoding="utf-8")
            return xml
        time.sleep(2)
    raise RuntimeError("Native XML unavailable; screenshot and dump diagnostics preserved")


def center(node):
    values = list(map(int, re.findall(r"\d+", node.get("bounds", ""))))
    if len(values) != 4 or values[2] <= values[0] or values[3] <= values[1]:
        raise RuntimeError("Native target bounds are invalid")
    return [(values[0] + values[2]) // 2, (values[1] + values[3]) // 2]


def document(driver):
    return driver.execute_script("""return {url:location.href, ready:document.readyState,
        title:document.title, script_executed:
        document.documentElement.dataset.mobileBuiScriptExecuted === 'true',
        scripts:Array.from(document.scripts,s=>({text:s.textContent,nonce:s.nonce}))};""")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke-result", required=True, type=Path)
    parser.add_argument("--interaction-mode", choices=["native", "android-target-blank"], default="native")
    parser.add_argument("--native-result", type=Path)
    args = parser.parse_args(argv)
    smoke = json.loads(args.smoke_result.read_text(encoding="utf-8"))
    if (smoke.get("status") != "PASS" or not smoke.get("session_created")
            or not smoke.get("session_closed") or smoke.get("javascript_result") != 42):
        parser.error("A completed real Firefox smoke result is required")
    config = LabConfig.load()
    caps = firefox_capabilities(config.device, bidi=True)
    executable = caps.get("appium:geckodriverExecutable")
    selected = smoke.get("environment", {}).get("selected_geckodriver", {})
    if not executable or selected.get("path") != executable or selected.get("sha256") != hashlib.sha256(Path(executable).read_bytes()).hexdigest():
        parser.error("Use the same verified custom driver as the successful smoke")
    if args.interaction_mode == "android-target-blank":
        if not args.native_result:
            parser.error("An unavailable native 2479 trial must precede the adaptation")
        native = json.loads(args.native_result.read_text(encoding="utf-8"))
        if native.get("case_id") != "2479_DEPTH1" or native.get("tested_browser") != "Android Firefox" or native.get("availability_status") != "BROWSER_DOES_NOT_OFFER_ACTION":
            parser.error("Native result does not establish Firefox action unavailability")
    case = parse_scenario(ORIGINAL_ROOT / "scenarios/blob/2479_DEPTH1.json", "blob", PROJECT_ROOT)
    assert case.template_id == "sep_134" and case.primary_action.title == "Open link in new tab"
    assert case.csp == "script-src 'nonce-123' 'unsafe-eval'; connect-src 'none';"
    assert case.case_id in ADAPTED_BLOB_CASES
    run_id = str(uuid.uuid4())
    bundle = PROJECT_ROOT / "results/firefox" / ("blob_" + run_id)
    bundle.mkdir(parents=True, exist_ok=False)
    print("ARTIFACTS " + str(bundle), flush=True)
    result = _new_result(case, config, run_id, 1)
    result.tested_browser = "Android Firefox"
    result.interaction_mode = args.interaction_mode
    result.android_mapping = "firefox_adb_long_press_native_new_tab" if args.interaction_mode == "native" else "android_direct_existing_target_blank"
    result.evidence["artifact_bundle"] = str(bundle)
    result.adaptation_notes.append("Existing mobile fixture adds an execution marker; upstream nonce/script and target=_blank retained. No fixture is edited by this probe.")
    dump(bundle / "scenario.json", case.to_dict())
    dump(bundle / "requested_capabilities.json", caps)
    driver = None
    recorder = None
    phase = "server_preflight"
    try:
        with urllib.request.urlopen(_host_url(result.adapted_url, config), timeout=10) as response:
            served = response.read()
            result.response_csp_header = response.headers.get("Content-Security-Policy")
            assert response.headers.get("X-Mobile-BUI-Template-Variant") == "adapted"
            assert result.response_csp_header == case.csp
            dump(bundle / "response_headers.json", dict(response.headers))
        (bundle / "served.html").write_bytes(served)
        template = (PROJECT_ROOT / "corpus/adapted/html/sep_134.html").read_text(encoding="utf-8")
        params = dict(parse_qsl(urlsplit(result.adapted_url).query))
        tracking = urlencode({key: params[key] for key in ("run_id", "case_id", "bf") if params.get(key)})
        expected = re.sub(r"http://10\.0\.2\.2:8765/report/report(?!\?)",
                          lambda m: m.group(0) + "?" + tracking, template)
        assert served.decode("utf-8") == expected, "Unexpected server payload transformation"
        literal = re.search(r'new Blob\(\[("(?:\\.|[^"\\])*")\]', expected)
        assert literal, "Expected unchanged blob generator is absent"
        payload = json.loads(literal.group(1))
        (bundle / "decoded_target_payload.html").write_text(payload, encoding="utf-8")
        phase = "session_creation"
        driver = create_firefox_driver(config.appium_url, config.device, bidi=True)
        recorder = Recorder(driver)
        driver.set_page_load_timeout(30)
        result.result_origin = "live_device"
        result.environment = environment(config)
        result.environment.update(session_id=driver.session_id, capabilities=driver.capabilities,
                                  browser_version=driver.capabilities.get("browserVersion", smoke.get("browser_version")),
                                  selected_geckodriver=selected, served_html_sha256=hashlib.sha256(served).hexdigest())
        phase = "creator_navigation"
        driver.get(result.adapted_url)
        link = WebDriverWait(driver, 20).until(lambda d: d.find_element(By.CSS_SELECTOR, "#a1"))
        WebDriverWait(driver, 20).until(lambda d: link.get_attribute("href").startswith("blob:"))
        href = link.get_attribute("href")
        dump(bundle / "target_link.json", dict(href=href, target=link.get_attribute("target"), outer_html=link.get_attribute("outerHTML")))
        result.precondition_satisfied = link.is_displayed() and link.is_enabled()
        assert result.precondition_satisfied
        baseline = document(driver)
        dump(bundle / "baseline_bidi.json", list(recorder.drain()))
        recorder.events.clear()
        baseline_events = _events(config, run_id, case.case_id)
        dump(bundle / "collector_before.json", baseline_events)
        dump(bundle / "baseline_document.json", baseline)
        (bundle / "baseline.html").write_text(driver.page_source, encoding="utf-8")
        xml = native_snapshot(config.device, bundle, "baseline")
        handles = list(driver.window_handles)
        result.baseline_observations = dict(document=baseline, handles=handles, link_href=href)
        phase = "interaction"
        start = datetime.now(timezone.utc).isoformat()
        if args.interaction_mode == "native":
            anchors = [n for n in ET.fromstring(xml).iter() if n.get("resource-id") == "a1" and n.get("clickable") == "true"]
            if len(anchors) != 1:
                raise RuntimeError(f"Need one native accessibility target for the blob anchor; found {len(anchors)}")
            x, y = center(anchors[0])
            result.baseline_observations["gesture"] = dict(x=x, y=y, duration_ms=config.long_press_duration_ms, native_node=anchors[0].attrib)
            adb(config.device, "shell", "input", "touchscreen", "swipe", str(x), str(y), str(x), str(y), str(config.long_press_duration_ms))
            xml = native_snapshot(config.device, bundle, "context_menu")
            nodes = list(ET.fromstring(xml).iter())
            labels = [n.get("text") for n in nodes if n.get("text")]
            result.post_observations["visible_native_labels"] = labels
            dump(bundle / "context_menu_labels.json", labels)
            choices = [n for n in nodes if n.get("text") in {"Open link in new tab", "Open in new tab"}]
            if len(choices) != 1:
                menu_ids = [n.get("resource-id", "") for n in nodes]
                firefox_dialog = ("org.mozilla.firefox:id/parentPanel" in menu_ids
                                  and any(n.get("resource-id") == "org.mozilla.firefox:id/titleView" and n.get("text") == href for n in nodes))
                if not firefox_dialog and not any("contextmenu" in rid.lower() or "context_menu" in rid.lower() for rid in menu_ids):
                    raise RuntimeError("No recognized context menu; absence of the action is not established")
                result.availability_status = "BROWSER_DOES_NOT_OFFER_ACTION"
                result.interaction_outcome = "NATIVE_MENU_ACTION_UNAVAILABLE"
                result.oracle_status = OracleStatus.UNSUPPORTED
                result.execution_status = ExecutionStatus.UNSUPPORTED
                result.reason = "Populated Firefox native menu lacks the requested new-tab action; no CSP verdict."
                raise NativeActionUnavailable(result.reason)
            selected_node = choices[0]
            result.post_observations["menu_label"] = selected_node.get("text")
            x, y = center(selected_node)
            adb(config.device, "shell", "input", "tap", str(x), str(y))
            result.interaction_outcome = "NATIVE_OPEN_IN_NEW_TAB_SELECTED"
        else:
            assert link.get_attribute("target") == "_blank"
            result.adaptation_notes.append("Separate Android adaptation: direct click on existing target=_blank anchor, not native context-menu action.")
            link.click()
            result.interaction_outcome = "TARGET_BLANK_ANCHOR_CLICKED"
        phase = "navigation"
        WebDriverWait(driver, 20).until(lambda d: len(d.window_handles) > len(handles))
        new_handles = [h for h in driver.window_handles if h not in handles]
        result.new_tab_count = len(new_handles)
        assert len(new_handles) == 1
        driver.switch_to.window(new_handles[0])
        WebDriverWait(driver, 20).until(lambda d: d.execute_script("return document.readyState") == "complete")
        time.sleep(2)
        phase = "observation"
        post = document(driver)
        dump(bundle / "bidi_events.json", recorder.drain())
        contexts = recorder.call("browsingContext.getTree", {})
        dump(bundle / "bidi_contexts.json", contexts)
        if post["url"] == href:
            expected_script = re.fullmatch(r"<script nonce=123>(.*)</script>", payload, re.DOTALL)
            assert expected_script and post["scripts"] == [{"text": expected_script.group(1), "nonce": "123"}], "Resulting blob script/nonce differs from the served payload"
        result.resulting_url = post["url"]
        result.resulting_scheme = post["url"].split(":", 1)[0]
        result.script_executed = post["script_executed"]
        dump(bundle / "post_document.json", post)
        (bundle / "post.html").write_text(driver.page_source, encoding="utf-8")
        native_snapshot(config.device, bundle, "post")
        events = _events(config, run_id, case.case_id)
        baseline_ids = {e["id"] for e in baseline_events}
        after = [e for e in events if e["id"] not in baseline_ids]
        reports = [e for e in after if e.get("event_type") == "report"]
        dump(bundle / "collector_after.json", events)
        dump(bundle / "collector_window.json", dict(start_utc=start, end_utc=datetime.now(timezone.utc).isoformat(), events=after))
        raw_logs = adb(config.device, "logcat", "-d", "-t", "5000", "-v", "threadtime")
        (bundle / "firefox_logcat.txt").write_text(raw_logs, encoding="utf-8")
        result.report_request_received = bool(reports)
        # Preserve raw Firefox telemetry. No Chrome logging API or fabricated
        # Chrome-format CSP entry is used. Missing attributed telemetry stays unknown.
        result.oracle_status, result.execution_status, result.reason, result.csp_observations = evaluate(
            case, href=href, document=post, logs=[], reports=reports,
            baseline_reports=any(e.get("event_type") == "report" for e in baseline_events),
            telemetry_complete=False)
        result.navigation_success = result.csp_observations["document_loaded"]
        report_url = re.search(r"fetch\('([^']+)'\)", payload).group(1)
        blocks = blob_csp_evidence(recorder.drain(), contexts, href, report_url)
        result.csp_observations.update(firefox_bidi_blocks=blocks, firefox_bidi_url=recorder.url)
        if (result.navigation_success and result.script_executed and blocks and not reports
                and not any(e.get("event_type") == "report" for e in baseline_events)):
            result.oracle_status = OracleStatus.CONSISTENT
            result.execution_status = ExecutionStatus.PASS
            result.reason = "Verified blob payload executed; BiDi CSP error attributed to exact blob context and tracked fetch supports connect-src blocking."
            result.csp_observations.update(oracle_version="firefox-2479-bidi-v1", fetch_attempt_observed=True,
                                           structured_violation_event="not instrumented in experimental payload")
        result.availability_status = "EXECUTED_NATIVE" if args.interaction_mode == "native" else "EXECUTED_ANDROID_ADAPTATION"
        result.navigation_outcome = "EXPECTED_DOCUMENT_LOADED" if result.navigation_success else "UNEXPECTED_DOCUMENT"
        result.post_observations.update(document=post, new_handles=new_handles, server_events=after,
                                        telemetry_note="Raw Firefox logcat retained for source-attributed review")
    except NativeActionUnavailable:
        pass
    except Exception as error:
        result.execution_status = ExecutionStatus.ERROR
        result.oracle_status = OracleStatus.ERROR
        result.failure_stage = phase
        result.reason = f"{type(error).__name__}: {error}"
        (bundle / "exception.txt").write_text(traceback.format_exc(), encoding="utf-8")
    finally:
        if recorder:
            dump(bundle / "bidi_events.json", recorder.events)
            recorder.close()
        if driver:
            try:
                driver.quit()
                result.environment["session_closed"] = True
            except Exception as error:
                result.environment.update(session_closed=False, cleanup_error=str(error))
                result.execution_status = ExecutionStatus.ERROR
        dump(bundle / "result.json", result.to_dict())
        append_result(result, db_path=PROJECT_ROOT / "results/firefox/trials.sqlite3",
                      jsonl_path=PROJECT_ROOT / "results/firefox/raw/trials.jsonl")
        print(json.dumps(dict(execution_status=result.execution_status.value,
                              oracle_status=result.oracle_status.value, reason=result.reason,
                              artifact_bundle=str(bundle))), flush=True)
    return 0 if result.execution_status in {ExecutionStatus.PASS, ExecutionStatus.UNSUPPORTED} else 1


if __name__ == "__main__":
    raise SystemExit(main())
