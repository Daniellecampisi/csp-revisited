from __future__ import annotations

import json
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

from .config import PROJECT_ROOT, LabConfig
from .context_menu import open_link_in_new_tab
from .contexts import switch_to_chromium
from .corpus import EXPECTED_COMMIT, ORIGINAL_ROOT
from .driver_factory import create_chrome_driver
from .models import ActionSupport, ExecutionStatus, OracleStatus, ScenarioCase, TrialResult
from .oracle import classify_observations
from .result_store import append_result
from .scenario_loader import sha256_file


def adapted_case_url(case: ScenarioCase, config: LabConfig, run_id: str) -> str:
    source = urlsplit(case.original_corpus_url)
    query = parse_qsl(source.query, keep_blank_values=True)
    query.extend((('adapt', 'mobile'), ('run_id', run_id), ('case_id', case.case_id)))
    return urlunsplit(("http", f"{config.emulator_host}:{config.server_port}", source.path, urlencode(query), ""))


def _host_url(url: str, config: LabConfig) -> str:
    return url.replace(f"http://{config.emulator_host}:{config.server_port}", config.host_base_url, 1)


def _response_csp(url: str, config: LabConfig) -> str | None:
    request = urllib.request.Request(_host_url(url, config), method="GET")
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.headers.get("Content-Security-Policy")


def _events(config: LabConfig, run_id: str, case_id: str) -> list[dict[str, Any]]:
    query = urlencode({"run_id": run_id, "case_id": case_id})
    with urllib.request.urlopen(f"{config.host_base_url}/api/events?{query}", timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def _scenario_path(case: ScenarioCase) -> Path:
    return ORIGINAL_ROOT / "scenarios" / case.source_set / f"{case.case_id}.json"


def _new_result(case: ScenarioCase, config: LabConfig, run_id: str, trial: int) -> TrialResult:
    html_path = ORIGINAL_ROOT / "html" / f"{case.template_id}.html"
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
    )


def run_case(case: ScenarioCase, config: LabConfig, trial: int = 1, run_id: str | None = None) -> TrialResult:
    selected_run_id = run_id or str(uuid.uuid4())
    result = _new_result(case, config, selected_run_id, trial)
    action = case.primary_action
    if action.support is not ActionSupport.IMPLEMENTED or action.android_mapping != "android_chrome_native_long_press_open_in_new_tab":
        status, execution, reason = classify_observations(
            case.source_set,
            action_supported=False,
            navigation_success=False,
            resulting_scheme=None,
            script_executed=None,
            report_received=False,
        )
        result.oracle_status, result.execution_status, result.reason = status, execution, reason
        append_result(result)
        return result

    driver = None
    artifact_key = f"{selected_run_id}_{case.case_id}_trial{trial}"
    menu_png = PROJECT_ROOT / "results" / "screenshots" / f"{artifact_key}_context_menu.png"
    menu_xml = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{artifact_key}_context_menu.xml"
    post_png = PROJECT_ROOT / "results" / "screenshots" / f"{artifact_key}_post.png"
    post_html = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{artifact_key}_post.html"
    failure_png = PROJECT_ROOT / "results" / "screenshots" / f"{artifact_key}_failure.png"
    failure_source = PROJECT_ROOT / "results" / "ui_hierarchy" / f"{artifact_key}_failure.xml"
    try:
        result.response_csp_header = _response_csp(result.adapted_url, config)
        if result.response_csp_header != case.csp:
            raise RuntimeError(
                f"Server CSP header mismatch: expected {case.csp!r}, observed {result.response_csp_header!r}"
            )

        driver = create_chrome_driver(config.appium_url, config.device)
        capabilities = driver.capabilities or {}
        result.environment = {
            "device": config.device,
            "platform_name": str(capabilities.get("platformName", "Android")),
            "platform_version": str(capabilities.get("platformVersion", "unknown")),
            "browser_name": str(capabilities.get("browserName", "Chrome")),
            "browser_version": str(capabilities.get("browserVersion", capabilities.get("version", "unknown"))),
            "automation_name": "UiAutomator2",
            "appium_url": config.appium_url,
            "capability_exclude_switches": ["disable-fre"],
        }
        chromium = switch_to_chromium(driver)
        driver.get(result.adapted_url)
        link = WebDriverWait(driver, 20).until(lambda current: current.find_element(By.CSS_SELECTOR, action.selector))
        link_href = link.get_attribute("href")
        result.precondition_satisfied = bool(link.is_displayed() and link.is_enabled() and link_href)
        result.baseline_observations = {
            "initial_url": driver.current_url,
            "link_href": link_href,
            "response_csp_header": result.response_csp_header,
            "window_handles": list(driver.window_handles),
        }
        if not result.precondition_satisfied:
            raise RuntimeError("Target link was not visible, enabled, and populated")

        observation = open_link_in_new_tab(
            driver,
            link,
            chromium,
            menu_png,
            menu_xml,
            duration_ms=config.long_press_duration_ms,
            allow_group_fallback=config.allow_new_tab_group_fallback,
        )
        result.new_tab_count = len(observation.new_handles)
        result.navigation_success = result.new_tab_count > 0
        time.sleep(2.0)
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
        try:
            browser_logs = driver.get_log("browser")
        except Exception:
            browser_logs = []
        result.csp_violations = [
            entry for entry in browser_logs if "content security policy" in str(entry.get("message", "")).lower()
        ]
        post_png.parent.mkdir(parents=True, exist_ok=True)
        post_html.parent.mkdir(parents=True, exist_ok=True)
        driver.save_screenshot(str(post_png))
        post_html.write_text(driver.page_source, encoding="utf-8")
        server_events = _events(config, selected_run_id, case.case_id)
        result.report_request_received = any(event.get("event_type") == "report" for event in server_events)
        result.post_observations = {
            "menu_label": observation.menu_label,
            "visible_native_labels": observation.labels,
            "new_handles": observation.new_handles,
            "resulting_urls_at_creation": observation.resulting_urls,
            "final_url": result.resulting_url,
            "server_events": server_events,
            "browser_log_count": len(browser_logs),
        }
        result.evidence = {
            "context_menu_screenshot": str(menu_png),
            "context_menu_hierarchy": str(menu_xml),
            "post_screenshot": str(post_png),
            "post_dom": str(post_html),
        }
        status, execution, reason = classify_observations(
            case.source_set,
            action_supported=True,
            navigation_success=result.navigation_success,
            resulting_scheme=result.resulting_scheme,
            script_executed=result.script_executed,
            report_received=result.report_request_received,
        )
        result.oracle_status, result.execution_status, result.reason = status, execution, reason
    except Exception as error:
        result.oracle_status = OracleStatus.ERROR
        result.execution_status = ExecutionStatus.ERROR
        result.reason = f"{type(error).__name__}: {error}"
        if driver is not None:
            try:
                failure_png.parent.mkdir(parents=True, exist_ok=True)
                failure_source.parent.mkdir(parents=True, exist_ok=True)
                driver.save_screenshot(str(failure_png))
                failure_source.write_text(driver.page_source, encoding="utf-8")
                result.evidence.update(
                    {"failure_screenshot": str(failure_png), "failure_hierarchy": str(failure_source)}
                )
            except Exception:
                pass
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass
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
        driver = create_chrome_driver(config.appium_url, config.device)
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
