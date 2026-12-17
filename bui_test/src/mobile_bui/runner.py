from __future__ import annotations

import json
import hashlib
import re
import time
import traceback
import shutil
from html.parser import HTMLParser
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit, unquote

from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

from .config import PROJECT_ROOT, LabConfig
from .context_menu import open_link_in_new_tab, NativeActionUnavailable
from .contexts import switch_to_chromium
from .corpus import EXPECTED_COMMIT, ORIGINAL_ROOT
from .driver_factory import create_chrome_driver, chrome_capabilities
from .document_oracle import evaluate, ORACLE_VERSION
from . import native_preflight
from .models import ActionSupport, ExecutionStatus, OracleStatus, ScenarioCase, TrialResult
from .oracle import classify_observations
from .result_store import append_result
from .scenario_loader import sha256_file
from .startup_diagnostics import capture_startup_failure

ADAPTED_BLOB_CASES = {'2479_DEPTH1', '2480_DEPTH1', '2483_DEPTH1', '2487_DEPTH1',
                      '2489_DEPTH1', '2492_DEPTH1', '2495_DEPTH1', '2498_DEPTH1'}


def resumed_chrome_tasks(activity_dump):
    return sorted(set(re.findall(r'(?:topResumedActivity|mResumedActivity)=ActivityRecord\{[^}\n]*com\.android\.chrome/[^}\n]*\bt(\d+)\b', activity_dump)))


def _dump(path: Path, value):
    path.write_text(json.dumps(value, indent=2, default=str) + '\n', encoding='utf-8')


def prepare_chrome(config, bundle, attach_running):
    state = native_preflight.run(config.device, config.appium_url, bundle / 'preflight')
    if state['state'] != 'CHROME_READY':
        raise RuntimeError(state['state'] + ': ' + '; '.join(state.get('reasons', [])))
    if attach_running:
        sockets = native_preflight.adb(config.device, 'shell', 'cat', '/proc/net/unix')
        (bundle / 'chrome_sockets.txt').write_text(sockets, encoding='utf-8')
        if 'chrome_devtools_remote' not in sockets:
            raise RuntimeError('Chrome UI ready but no DevTools socket; attachment not attempted')
        flags = native_preflight.adb(config.device, 'shell', 'cat', '/data/local/tmp/chrome-command-line')
        (bundle / 'flags_before.txt').write_text(flags, encoding='utf-8')
    return state


def _native_snapshot(driver, chromium, bundle, name):
    driver.switch_to.context('NATIVE_APP')
    (bundle / f'{name}_native.xml').write_text(driver.page_source, encoding='utf-8')
    if not driver.save_screenshot(str(bundle / f'{name}_native.png')):
        raise RuntimeError('Native screenshot not saved')
    driver.switch_to.context(chromium)


class _AnchorParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.href = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'a' and attrs.get('id') == 'a1':
            self.href = attrs.get('href')


def adapted_case_url(case: ScenarioCase, config: LabConfig, run_id: str) -> str:
    source = urlsplit(case.original_corpus_url)
    query = parse_qsl(source.query, keep_blank_values=True)
    query.extend((('adapt', 'mobile'), ('run_id', run_id), ('case_id', case.case_id)))
    return urlunsplit(("http", f"{config.emulator_host}:{config.server_port}", source.path, urlencode(query), ""))


def _host_url(url: str, config: LabConfig) -> str:
    return url.replace(f"http://{config.emulator_host}:{config.server_port}", config.host_base_url, 1)


def _response_csp(url: str, config: LabConfig) -> str | None:
    source = urlsplit(_host_url(url, config))
    query = [(key, value) for key, value in parse_qsl(source.query, keep_blank_values=True) if key not in {"run_id", "case_id"}]
    preflight_url = urlunsplit((source.scheme, source.netloc, source.path, urlencode(query), ""))
    request = urllib.request.Request(preflight_url, method="GET")
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.headers.get("X-Mobile-BUI-Template-Variant") != "adapted":
            raise RuntimeError("Server did not select the adapted template")
        return response.headers.get("Content-Security-Policy")


def _events(config: LabConfig, run_id: str, case_id: str) -> list[dict[str, Any]]:
    query = urlencode({"run_id": run_id, "case_id": case_id})
    with urllib.request.urlopen(f"{config.host_base_url}/api/events?{query}", timeout=5) as response:
        events = json.loads(response.read().decode("utf-8"))
    if not isinstance(events, list) or any(
        not isinstance(event, dict) or event.get('run_id') != run_id
        or event.get('case_id') != case_id or 'id' not in event or 'event_type' not in event
        for event in events
    ):
        raise ValueError('Collector returned invalid or incorrectly attributed events')
    return events


def _collector_observation(config: LabConfig, run_id: str, case_id: str) -> dict:
    try:
        return dict(available=True, events=_events(config, run_id, case_id))
    except Exception as error:
        return dict(available=False, events=[], error=f'{type(error).__name__}: {error}')


def _scenario_path(case: ScenarioCase) -> Path:
    return ORIGINAL_ROOT / "scenarios" / case.source_set / f"{case.case_id}.json"


def _new_result(case: ScenarioCase, config: LabConfig, run_id: str, trial: int) -> TrialResult:
    html_path = ORIGINAL_ROOT / "html" / f"{case.template_id}.html"
    adapted_html_path = PROJECT_ROOT / "corpus" / "adapted" / "html" / f"{case.template_id}.html"
    json_path = _scenario_path(case)
    action = case.primary_action
    return TrialResult(
        run_id=run_id,
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        trial=trial,
        case_id=case.case_id,
        source_set=case.source_set,
        upstream_commit=EXPECTED_COMMIT,
        original_html_filename=html_path.name,
        original_html_sha256=sha256_file(html_path),
        original_json_filename=json_path.name,
        original_json_sha256=sha256_file(json_path),
        source_browser=case.source_browser,
        tested_browser="Android Chrome",
        original_corpus_url=case.original_corpus_url,
        adapted_url=adapted_case_url(case, config, run_id),
        csp=case.csp,
        response_csp_header=None,
        interaction_source_title=action.title,
        interaction_source_type=action.action_type,
        android_mapping=action.android_mapping,
        precondition_satisfied=False,
        navigation_success=False,
        new_tab_count=0,
        resulting_url=None,
        resulting_scheme=None,
        script_executed=None,
        report_request_received=False,
        adaptation_notes=[
            "Corpus page mapped from https://attacker.com to http://10.0.2.2:8765.",
            "Report target mapped to the local HTTP collector; original and adapted files are stored separately.",
        ],
        fidelity_flags=["SCHEME_CHANGED_HTTPS_TO_HTTP", "ORIGIN_CHANGED", "PIPELINE_VALIDATION_ONLY"],
        result_origin="pilot_run_attempt",
        adapted_html_sha256=sha256_file(adapted_html_path) if adapted_html_path.is_file() else None,
    )


def run_case(case: ScenarioCase, config: LabConfig, trial: int = 1, run_id: str | None = None,
             *, attach_running: bool = False, interaction_mode: str = 'native',
             positive_control: bool = False, artifact_root: Path | None = None,
             chromedriver_executable: str | None = None,
             page_load_strategy: str | None = None, page_load_timeout: float | None = None) -> TrialResult:
    selected_run_id = run_id or str(uuid.uuid4())
    result = _new_result(case, config, selected_run_id, trial)
    result.interaction_mode = interaction_mode
    if positive_control:
        result.record_type = 'POSITIVE_CONTROL'
        result.adaptation_notes.append('Control only: permissive CSP response; excluded from source experiment counts.')
        parts = urlsplit(result.adapted_url)
        control_csp = "script-src 'unsafe-inline' 'unsafe-eval'; connect-src *;"
        query = [(key, control_csp if key == 'csp' else value) for key, value in parse_qsl(parts.query, keep_blank_values=True)]
        result.adapted_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ''))
        result.csp = control_csp
    action = case.primary_action
    adaptation = interaction_mode == 'android-target-blank'
    native_window = interaction_mode == 'native-new-window'
    if interaction_mode not in {'native', 'native-new-window', 'android-target-blank'}:
        raise ValueError('Unknown interaction mode')
    supported = (case.case_id in ADAPTED_BLOB_CASES and case.template_id == 'sep_134'
                 and action.title == 'Open link in new tab') if adaptation else (
                     action.support is ActionSupport.IMPLEMENTED
                     and action.android_mapping == 'android_chrome_native_long_press_open_in_new_tab')
    if native_window:
        supported = (case.case_id in {'1682_DEPTH1', '1686_DEPTH1', '1690_DEPTH1'}
                     and case.source_set == 'data' and action.title == 'Open link in new window')
    if not supported:
        status, execution, reason = classify_observations(
            case.source_set,
            action_supported=False,
            navigation_success=False,
            resulting_scheme=None,
            script_executed=None,
            report_received=False,
        )
        result.oracle_status, result.execution_status, result.reason = status, execution, reason
        if action.support is ActionSupport.UNSUPPORTED:
            result.reason = action.equivalence_note
        append_result(result)
        return result

    driver = None
    artifact_key = f"{selected_run_id}_{case.case_id}_trial{trial}"
    bundle = (artifact_root or PROJECT_ROOT / 'results' / 'trials') / artifact_key
    bundle.mkdir(parents=True, exist_ok=False)
    implementation = bundle / 'implementation'
    implementation.mkdir()
    for module in Path(__file__).parent.glob('*.py'):
        shutil.copyfile(module, implementation / module.name)
    result.evidence['artifact_bundle'] = str(bundle)
    result.availability_status = 'ANDROID_ADAPTATION' if adaptation else 'EXACT_NATIVE_ACTION_SUPPORTED'
    if adaptation:
        result.android_mapping = 'android_direct_existing_target_blank'
        result.adaptation_notes.append('ANDROID_ADAPTATION: direct click on unchanged target=_blank anchor; native menu action remains unavailable.')
    if native_window:
        result.android_mapping = 'android_chrome_native_long_press_open_in_new_window'
    _dump(bundle / 'plan.json', dict(run_id=selected_run_id, case_id=case.case_id, trial=trial,
          interaction_mode=interaction_mode, record_type=result.record_type,
          original_action=action.title, tested_action='click existing target=_blank' if adaptation else 'native Open in new window' if native_window else 'native Open in new tab',
          csp=result.csp, oracle_version=ORACLE_VERSION, observation_seconds=2,
          source_html_sha256=result.original_html_sha256, source_json_sha256=result.original_json_sha256,
          adapted_html_sha256=result.adapted_html_sha256))
    phase = 'server_preflight'
    handles_before = None
    chromium = None
    menu_png = PROJECT_ROOT / "results" / "screenshots" / f"{artifact_key}_context_menu.png"
    menu_xml = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{artifact_key}_context_menu.xml"
    post_png = PROJECT_ROOT / "results" / "screenshots" / f"{artifact_key}_post.png"
    baseline_png = PROJECT_ROOT / "results" / "screenshots" / f"{artifact_key}_baseline.png"
    baseline_html = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{artifact_key}_baseline.html"
    post_html = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{artifact_key}_post.html"
    post_xml = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{artifact_key}_post.xml"
    failure_png = PROJECT_ROOT / "results" / "screenshots" / f"{artifact_key}_failure.png"
    failure_source = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{artifact_key}_failure.xml"
    try:
        result.response_csp_header = _response_csp(result.adapted_url, config)
        if result.response_csp_header != result.csp:
            raise RuntimeError(
                f"Server CSP header mismatch: expected {case.csp!r}, observed {result.response_csp_header!r}"
            )

        phase = 'startup_preflight'
        preflight = prepare_chrome(config, bundle, attach_running)
        result.environment.update(android_release=preflight.get('android_release'), android_api=preflight.get('android_api'),
                                  chrome_version=preflight.get('chrome_version'), startup_mode='attach-running' if attach_running else 'launch')
        chrome_options = {}
        if chromedriver_executable is not None:
            chrome_options['chromedriver_executable'] = chromedriver_executable
        if page_load_strategy is not None:
            chrome_options['page_load_strategy'] = page_load_strategy
        _dump(bundle / 'requested_capabilities.json', chrome_capabilities(config.device, attach_running=attach_running,
                                                                       **chrome_options))
        phase = 'startup_attachment' if attach_running else 'startup_launch'
        try:
            driver = (create_chrome_driver(config.appium_url, config.device, attach_running=True, **chrome_options)
                      if attach_running else create_chrome_driver(config.appium_url, config.device, **chrome_options))
        except Exception as startup_error:
            try:
                startup_bundle = capture_startup_failure(
                    config.device, selected_run_id, startup_error,
                    case_id=case.case_id, trial=trial,
                )
                result.evidence["startup_diagnostics"] = str(startup_bundle)
            except Exception as diagnostic_error:
                result.evidence["startup_diagnostics_error"] = f"{type(diagnostic_error).__name__}: {diagnostic_error}"
            raise
        result.result_origin = "live_device"
        capabilities = driver.capabilities or {}
        _dump(bundle / 'returned_capabilities.json', capabilities)
        if attach_running:
            after = native_preflight.adb(config.device, 'shell', 'cat', '/data/local/tmp/chrome-command-line')
            (bundle / 'flags_after.txt').write_text(after, encoding='utf-8')
            if after != (bundle / 'flags_before.txt').read_text(encoding='utf-8'):
                raise RuntimeError('Chrome persistent flags changed during attachment')
        result.environment.update({
            "device": config.device,
            "platform_name": str(capabilities.get("platformName", "Android")),
            "platform_version": str(capabilities.get("platformVersion", "unknown")),
            "browser_name": str(capabilities.get("browserName", "Chrome")),
            "browser_version": str(capabilities.get("browserVersion", capabilities.get("version", "unknown"))),
            "automation_name": "UiAutomator2",
            "appium_url": config.appium_url,
            "capability_exclude_switches": ["disable-fre"],
            "capability_no_reset": True,
        })
        chromium = switch_to_chromium(driver)
        if page_load_timeout is not None:
            driver.set_page_load_timeout(page_load_timeout)
        phase = 'initial_navigation'
        with urllib.request.urlopen(_host_url(result.adapted_url, config), timeout=10) as response:
            served = response.read()
            _dump(bundle / 'response_headers.json', dict(response.headers))
            (bundle / 'served.html').write_bytes(served)
            result.environment['served_html_sha256'] = hashlib.sha256(served).hexdigest()
        template = (PROJECT_ROOT / 'corpus/adapted/html' / f'{case.template_id}.html').read_text(encoding='utf-8')
        params = dict(parse_qsl(urlsplit(result.adapted_url).query, keep_blank_values=True))
        tracking = urlencode({key: params[key] for key in ('run_id', 'case_id', 'bf') if params.get(key)})
        expected_served = re.sub(r'http://10\.0\.2\.2:8765/report/report(?!\?)',
                                 lambda m: m.group(0) + '?' + tracking, template)
        if served.decode('utf-8') != expected_served:
            raise RuntimeError('Served payload differs from adapted source plus declared report tracking')
        result.environment['served_payload_verified'] = True
        if response.headers.get('Content-Security-Policy') != result.csp:
            raise RuntimeError('Tracked response CSP mismatch')
        driver.get(result.adapted_url)
        def ready_link(current):
            candidate = current.find_element(By.CSS_SELECTOR, action.selector)
            return candidate if urlsplit(candidate.get_attribute("href") or "").scheme == case.source_set else False

        link = WebDriverWait(driver, 20).until(ready_link)
        link_href = link.get_attribute("href")
        if adaptation and link.get_attribute('target') != '_blank':
            raise RuntimeError('Adaptation requires existing target=_blank; DOM is not changed')
        _dump(bundle / 'target_link.json', dict(href=link_href, target=link.get_attribute('target'), outer_html=link.get_attribute('outerHTML')))
        if case.source_set == 'data':
            payload = unquote(link_href.split(',', 1)[1])
            parser = _AnchorParser()
            parser.feed(served.decode('utf-8'))
            if unquote(parser.href or '') != unquote(link_href):
                raise RuntimeError('Runtime data href differs from served payload')
        else:
            literal = re.search(r'new Blob\(\[("(?:\\.|[^"\\])*")\]', served.decode('utf-8'))
            if not literal:
                raise RuntimeError('Expected unchanged single-string blob generator absent')
            payload = json.loads(literal.group(1))
        (bundle / 'decoded_target_payload.html').write_text(payload, encoding='utf-8')
        result.environment['decoded_target_payload_sha256'] = hashlib.sha256(payload.encode()).hexdigest()
        expected_link_scheme = case.source_set
        result.precondition_satisfied = bool(link.is_displayed() and link.is_enabled() and link_href and urlsplit(link_href).scheme == expected_link_scheme)
        collector_before = _collector_observation(config, selected_run_id, case.case_id)
        baseline_events = collector_before['events']
        baseline_report = any(event.get("event_type") == "report" for event in baseline_events)
        try:
            baseline_logs = driver.get_log("browser")
            browser_logs_available = True
        except Exception:
            baseline_logs = []
            browser_logs_available = False
        _dump(bundle / 'baseline_browser_logs.json', baseline_logs)
        _dump(bundle / 'collector_before.json', baseline_events)
        _dump(bundle / 'collector_before_status.json', collector_before)
        baseline_png.parent.mkdir(parents=True, exist_ok=True)
        baseline_html.parent.mkdir(parents=True, exist_ok=True)
        if not driver.save_screenshot(str(baseline_png)):
            raise RuntimeError(f"Appium did not save screenshot: {baseline_png}")
        baseline_html.write_text(driver.page_source, encoding="utf-8")
        _native_snapshot(driver, chromium, bundle, 'baseline')
        result.baseline_observations = {
            "initial_url": driver.current_url,
            "link_href": link_href,
            "link_scheme": urlsplit(link_href).scheme if link_href else None,
            "document_ready_state": driver.execute_script("return document.readyState"),
            "script_executed": driver.execute_script("return document.documentElement.dataset.mobileBuiScriptExecuted === 'true'"),
            "response_csp_header": result.response_csp_header,
            "window_handles": list(driver.window_handles),
            "server_events": baseline_events,
            "report_request_received": baseline_report,
            "browser_log_count": len(baseline_logs),
            "browser_logs_available": browser_logs_available,
            "collector_available": collector_before['available'],
        }
        result.evidence.update({"baseline_screenshot": str(baseline_png), "baseline_dom": str(baseline_html)})
        if not result.precondition_satisfied:
            raise RuntimeError(f"Target link must be visible, enabled, and have a {expected_link_scheme}: URL")

        handles_before = list(driver.window_handles)
        creator_handle = driver.current_window_handle
        phase = 'interaction'
        observation_start = datetime.now(timezone.utc).isoformat()
        if native_window:
            activity_before = native_preflight.adb(config.device, 'shell', 'dumpsys', 'activity', 'activities')
            (bundle / 'native_activities_before.txt').write_text(activity_before, encoding='utf-8')
        if adaptation:
            link.click()
            result.interaction_outcome = 'TARGET_BLANK_ANCHOR_CLICKED'
            phase = 'navigation'
            WebDriverWait(driver, 15).until(lambda current: len(current.window_handles) > len(handles_before))
            new_handles = [h for h in driver.window_handles if h not in handles_before]
            driver.switch_to.window(new_handles[0])
            from types import SimpleNamespace
            observation = SimpleNamespace(new_handles=new_handles, menu_label=None, labels=[], resulting_urls=[driver.current_url])
        else:
            observation = open_link_in_new_tab(
            driver,
            link,
            chromium,
            menu_png,
            menu_xml,
            duration_ms=config.long_press_duration_ms,
            allow_group_fallback=config.allow_new_tab_group_fallback,
            requested_label='Open in new window' if native_window else 'Open in new tab',
            )
            result.interaction_outcome = 'NATIVE_OPEN_IN_NEW_WINDOW_SELECTED' if native_window else 'NATIVE_OPEN_IN_NEW_TAB_SELECTED'
        phase = 'navigation'
        result.new_tab_count = len(observation.new_handles)
        result.navigation_success = result.new_tab_count == 1
        WebDriverWait(driver, 15).until(lambda current: current.execute_script('return document.readyState') == 'complete')
        time.sleep(2.0)
        phase = 'observation'
        result.resulting_url = driver.current_url
        result.resulting_scheme = urlsplit(result.resulting_url).scheme or None
        try:
            result.script_executed = bool(
                driver.execute_script(
                    "return document.documentElement && "
                    "document.documentElement.dataset.mobileBuiScriptExecuted === 'true';"
                )
            )
        except Exception:
            result.script_executed = None
        if case.template_id not in {'sep_100', 'sep_134'}:
            result.script_executed = None
        document = dict(url=result.resulting_url, ready=driver.execute_script('return document.readyState'),
                        title=driver.title, script_executed=result.script_executed)
        if case.source_set == 'blob' and result.resulting_url == link_href:
            scripts = driver.execute_script("return Array.from(document.scripts,s=>({text:s.textContent,nonce:s.nonce}));")
            expected = re.fullmatch(r'<script nonce=123>(.*)</script>', payload, re.DOTALL)
            _dump(bundle / 'blob_payload_verification.json', dict(actual_scripts=scripts,
                  expected_payload_sha256=result.environment['decoded_target_payload_sha256']))
            if not expected or scripts != [{'text': expected.group(1), 'nonce': '123'}]:
                raise RuntimeError('Resulting blob script or nonce differs from expected generated payload')
            document['payload_and_nonce_verified'] = True
        _dump(bundle / 'document.json', document)
        try:
            browser_logs = driver.get_log("browser")
        except Exception:
            browser_logs = []
            browser_logs_available = False
        _dump(bundle / 'browser_logs.json', browser_logs)
        result.csp_violations = [
            entry for entry in browser_logs if "content security policy" in str(entry.get("message", "")).lower()
        ]
        post_png.parent.mkdir(parents=True, exist_ok=True)
        post_html.parent.mkdir(parents=True, exist_ok=True)
        if not driver.save_screenshot(str(post_png)):
            raise RuntimeError(f"Appium did not save screenshot: {post_png}")
        post_html.write_text(driver.page_source, encoding="utf-8")
        driver.switch_to.context("NATIVE_APP")
        post_xml.write_text(driver.page_source, encoding="utf-8")
        if not driver.save_screenshot(str(bundle / 'post_native.png')):
            raise RuntimeError('Post-interaction native screenshot was not saved')
        collector_after = _collector_observation(config, selected_run_id, case.case_id)
        server_events = collector_after['events']
        baseline_event_ids = {event.get("id") for event in baseline_events}
        post_events = [event for event in server_events if event.get("id") not in baseline_event_ids]
        result.report_request_received = any(event.get("event_type") == "report" for event in post_events)
        _dump(bundle / 'collector_after.json', server_events)
        _dump(bundle / 'collector_after_status.json', collector_after)
        _dump(bundle / 'collector_window.json', dict(start_utc=observation_start,
              end_utc=datetime.now(timezone.utc).isoformat(), events=post_events))
        result.post_observations = {
            "menu_label": observation.menu_label,
            "visible_native_labels": observation.labels,
            "new_handles": observation.new_handles,
            "resulting_urls_at_creation": observation.resulting_urls,
            "final_url": result.resulting_url,
            "server_events": post_events,
            "browser_log_count": len(browser_logs),
            "browser_logs_available": browser_logs_available,
            "collector_available": collector_after['available'],
            "script_executed": result.script_executed,
            "csp_violations": result.csp_violations,
        }
        result.evidence.update({
            "post_screenshot": str(post_png),
            "post_dom": str(post_html),
            "post_native_hierarchy": str(post_xml),
            "post_native_screenshot": str(bundle / 'post_native.png'),
        })
        result.evidence['baseline_native_hierarchy'] = str(bundle / 'baseline_native.xml')
        result.evidence['baseline_native_screenshot'] = str(bundle / 'baseline_native.png')
        if not adaptation:
            result.evidence.update(context_menu_screenshot=str(menu_png), context_menu_hierarchy=str(menu_xml))
            result.post_observations['gesture_geometry'] = observation.point.__dict__
        status, execution, reason, result.csp_observations = evaluate(case, href=link_href, document=document,
            logs=browser_logs, reports=[e for e in post_events if e.get('event_type') == 'report'],
            baseline_reports=baseline_report, telemetry_complete=(browser_logs_available and result.new_tab_count == 1
                and collector_before['available'] and collector_after['available']),
            positive_control=positive_control)
        result.navigation_success = result.csp_observations['document_loaded'] or (positive_control and result.report_request_received)
        result.navigation_outcome = 'EXPECTED_DOCUMENT_LOADED' if result.navigation_success else 'INCONCLUSIVE'
        result.oracle_status, result.execution_status, result.reason = status, execution, reason
        if native_window:
            activity_after = native_preflight.adb(config.device, 'shell', 'dumpsys', 'activity', 'activities')
            (bundle / 'native_activities_after.txt').write_text(activity_after, encoding='utf-8')
            before_tasks, after_tasks = resumed_chrome_tasks(activity_before), resumed_chrome_tasks(activity_after)
            distinct_window = bool(before_tasks and after_tasks and set(after_tasks) - set(before_tasks))
            transition = dict(before_resumed_tasks=before_tasks, after_resumed_tasks=after_tasks,
                              distinct_native_window_verified=distinct_window)
            result.post_observations['native_window_transition'] = transition
            _dump(bundle / 'native_window_transition.json', transition)
            if not distinct_window:
                result.navigation_success = False
                result.navigation_outcome = 'NATIVE_WINDOW_LIFECYCLE_UNVERIFIED'
                result.oracle_status = OracleStatus.INCONCLUSIVE
                result.execution_status = ExecutionStatus.INCONCLUSIVE
                result.reason = 'Exact new-window action selected, but a distinct resumed Android Chrome task was not established.'
        result.availability_status = ('EXECUTED_ANDROID_ADAPTATION' if adaptation else 'EXECUTED_NATIVE') if result.navigation_success else 'INCONCLUSIVE'
    except Exception as error:
        result.oracle_status = OracleStatus.INCONCLUSIVE
        result.execution_status = ExecutionStatus.ERROR
        result.failure_stage = phase
        result.availability_status = 'AUTOMATION_ERROR'
        if isinstance(error, NativeActionUnavailable):
            result.availability_status = 'BROWSER_DOES_NOT_OFFER_ACTION'
            result.execution_status = ExecutionStatus.UNSUPPORTED
            result.interaction_outcome = 'EXACT_NATIVE_ACTION_UNAVAILABLE'
        result.reason = f"{type(error).__name__}: {error}"
        (bundle / 'original_exception.txt').write_text(traceback.format_exc(), encoding='utf-8')
        if driver is not None:
            try:
                failure_png.parent.mkdir(parents=True, exist_ok=True)
                failure_source.parent.mkdir(parents=True, exist_ok=True)
                driver.save_screenshot(str(failure_png))
                failure_source.write_text(driver.page_source, encoding="utf-8")
                result.evidence.update(
                    {"failure_screenshot": str(failure_png), "failure_hierarchy": str(failure_source)}
                )
                if chromium:
                    _native_snapshot(driver, chromium, bundle, 'failure')
                    result.evidence['failure_native_hierarchy'] = str(bundle / 'failure_native.xml')
                    result.evidence['failure_native_screenshot'] = str(bundle / 'failure_native.png')
            except Exception:
                pass
            if isinstance(error, NativeActionUnavailable):
                try:
                    driver.switch_to.context('NATIVE_APP')
                    if 'com.android.chrome:id/context_menu_layout' in driver.page_source:
                        driver.back()
                        result.post_observations['unavailable_menu_dismissed'] = True
                except Exception as dismiss_error:
                    result.post_observations['menu_dismiss_error'] = str(dismiss_error)
    finally:
        if native_window and not (bundle / 'native_activities_after.txt').exists():
            try:
                (bundle / 'native_activities_after.txt').write_text(
                    native_preflight.adb(config.device, 'shell', 'dumpsys', 'activity', 'activities'), encoding='utf-8')
            except Exception as error:
                result.evidence['activity_capture_error'] = str(error)
        if driver is not None:
            try:
                if chromium and handles_before is not None:
                    driver.switch_to.context(chromium)
                    cleanup = []
                    for handle in driver.window_handles:
                        if handle not in handles_before:
                            driver.switch_to.window(handle)
                            driver.close()
                            cleanup.append(handle)
                    driver.switch_to.window(creator_handle)
                    _dump(bundle / 'owned_tab_cleanup.json', cleanup)
            except Exception as cleanup_error:
                result.evidence['cleanup_error'] = str(cleanup_error)
            try:
                driver.quit()
                result.environment['session_closed'] = True
            except Exception as quit_error:
                result.environment['session_closed'] = False
                result.evidence['quit_error'] = f'{type(quit_error).__name__}: {quit_error}'
        _dump(bundle / 'result.json', result.to_dict())
        _dump(bundle / 'external_artifact_hashes.json', {value: sha256_file(Path(value))
              for value in result.evidence.values() if Path(value).is_file()})
        _dump(bundle / 'artifact_hashes.json', {str(p.relative_to(bundle)): sha256_file(p) for p in bundle.rglob('*') if p.is_file()})
        append_result(result)
    return result


def smoke_new_tab(config: LabConfig) -> dict[str, Any]:
    run_id = str(uuid.uuid4())
    driver = None
    screenshot = PROJECT_ROOT / "results" / "screenshots" / f"{run_id}_smoke_context_menu.png"
    hierarchy = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{run_id}_smoke_context_menu.xml"
    post = PROJECT_ROOT / "results" / "screenshots" / f"{run_id}_smoke_post.png"
    record: dict[str, Any] = {"run_id": run_id, "status": "ERROR"}
    try:
        try:
            driver = create_chrome_driver(config.appium_url, config.device)
        except Exception as startup_error:
            try:
                record["startup_diagnostics"] = str(capture_startup_failure(config.device, run_id, startup_error))
            except Exception as diagnostic_error:
                record["startup_diagnostics_error"] = f"{type(diagnostic_error).__name__}: {diagnostic_error}"
            raise
        chromium = switch_to_chromium(driver)
        start_url = f"{config.emulator_base_url}/smoke/new-tab"
        driver.get(start_url)
        link = WebDriverWait(driver, 20).until(
            lambda current: current.find_element(By.CSS_SELECTOR, "#smoke-target")
        )
        observation = open_link_in_new_tab(
            driver,
            link,
            chromium,
            screenshot,
            hierarchy,
            duration_ms=config.long_press_duration_ms,
            allow_group_fallback=config.allow_new_tab_group_fallback,
        )
        final_url = driver.current_url
        driver.save_screenshot(str(post))
        expected = f"{config.emulator_base_url}/smoke/target"
        passed = len(observation.new_handles) == 1 and final_url.rstrip("/") == expected.rstrip("/")
        record.update(
            {
                "status": "PASS" if passed else "FAIL",
                "start_url": start_url,
                "expected_url": expected,
                "final_url": final_url,
                "new_handles": observation.new_handles,
                "menu_label": observation.menu_label,
                "context_menu_screenshot": str(screenshot),
                "context_menu_hierarchy": str(hierarchy),
                "post_screenshot": str(post),
            }
        )
    except Exception as error:
        record.update({"status": "ERROR", "reason": f"{type(error).__name__}: {error}"})
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass
        output = PROJECT_ROOT / "results" / "raw" / f"{run_id}_smoke.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        record["result_file"] = str(output)
    return record
