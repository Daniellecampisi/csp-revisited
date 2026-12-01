"""Native Firefox data-link experiments. No fallback interaction or fixture edits."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import time
import traceback
import urllib.request
from urllib.parse import parse_qsl, urlencode, urlsplit, unquote
import uuid
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))
from firefox_bidi import Recorder
from smoke_firefox_android import dump, environment, command
from smoke_firefox_blob import adb, native_snapshot, center, document
from mobile_bui.config import LabConfig, PROJECT_ROOT
from mobile_bui.corpus import ORIGINAL_ROOT
from mobile_bui.firefox_driver import create_firefox_driver, firefox_capabilities
from mobile_bui.runner import _new_result, _host_url, _events
from mobile_bui.scenario_loader import parse_scenario, sha256_file
from mobile_bui.models import OracleStatus, ExecutionStatus
from mobile_bui.result_store import append_result
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait


def data_oracle(*, href, post, contexts, events, reports, baseline_reports,
                marker_available, telemetry_complete):
    """Use real BiDi context attribution, never synthesize Chrome log messages."""
    def walk(nodes):
        for node in nodes:
            yield node
            yield from walk(node.get('children') or [])
    same = unquote(post.get('url', '')) == unquote(href)
    loaded = same and href.startswith('data:') and post.get('ready') == 'complete'
    ids = {n['context'] for n in walk(contexts.get('contexts', []))
           if unquote(n.get('url', '')) == unquote(href)}
    blocks = [e for e in events if e.get('method') == 'log.entryAdded'
              and e.get('params', {}).get('source', {}).get('context') in ids
              and all(t in e.get('params', {}).get('text', '').lower()
                      for t in ('content-security-policy', 'script-src', 'inline', 'blocked', 'violat'))]
    executed = post.get('script_executed') if marker_available else None
    observation = dict(oracle_version='firefox-data-bidi-v1', document_loaded=loaded,
                       exact_destination=same, execution_marker_available=marker_available,
                       script_execution_established=executed, firefox_bidi_blocks=blocks,
                       expected_directive='script-src', collector_received=bool(reports),
                       tracked_request_attempted=False if blocks and loaded else None,
                       request_note='Payload navigates to collector; blocked inline script never reaches that statement.',
                       structured_violation_event='Not instrumented in experimental payload; raw BiDi CSP console diagnostics retained.')
    if not baseline_reports and telemetry_complete and loaded:
        if reports or executed is True:
            return 'CANDIDATE_INCONSISTENCY', 'FAIL', observation
        if blocks:
            return 'CONSISTENT', 'PASS', observation
    return 'INCONCLUSIVE', 'INCONCLUSIVE', observation


def menu_choice(xml, href, requested):
    nodes = list(ET.fromstring(xml).iter())
    # Firefox's generic Android dialog must be positively identified before
    # absence of an action can be classified as browser unavailability.
    ids = {n.get('resource-id') for n in nodes}
    title = [n.get('text') for n in nodes if n.get('resource-id') == 'org.mozilla.firefox:id/titleView']
    labels = [n for n in nodes if n.get('resource-id') == 'org.mozilla.firefox:id/labelView'
              and n.get('package') == 'org.mozilla.firefox' and n.get('text')]
    # --compressed removes nonessential layout ancestors, including parentPanel.
    # Require the exact link title plus Firefox's menu container and menu items.
    recognized = (title == [href] and
                  ('org.mozilla.firefox:id/parentPanel' in ids or
                   ('org.mozilla.firefox:id/recyclerView' in ids and len(labels) >= 2)))
    choices = [n for n in nodes if n.get('text') in requested]
    if not recognized:
        raise RuntimeError('No positively identified Firefox link menu; cannot infer unavailability')
    if len(choices) > 1:
        raise RuntimeError('Ambiguous native menu item')
    return choices[0] if choices else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', choices=['1680_DEPTH1', '1684_DEPTH1', '1688_DEPTH1'], default='1680_DEPTH1')
    args = parser.parse_args(argv)
    config = LabConfig.load()
    case = parse_scenario(ORIGINAL_ROOT / 'scenarios/data' / (args.case + '.json'), 'data', PROJECT_ROOT)
    caps = firefox_capabilities(config.device, bidi=True)
    exe = Path(caps['appium:geckodriverExecutable'])
    digest = sha256_file(exe)
    if digest.upper() != '80D3BF529A2871B6DC05DE5230584EB01E2DC6730F43CAFEE904246F57610C0F':
        raise RuntimeError('Expected verified custom GeckoDriver hash')
    run_id = str(uuid.uuid4())
    bundle = PROJECT_ROOT / 'results/firefox' / ('data_native_' + run_id)
    bundle.mkdir(parents=True, exist_ok=False)
    print('ARTIFACTS ' + str(bundle), flush=True)
    result = _new_result(case, config, run_id, 1)
    result.tested_browser = 'Android Firefox'
    result.interaction_mode = 'native'
    result.android_mapping = 'firefox_adb_long_press_exact_native_menu_action'
    result.evidence['artifact_bundle'] = str(bundle)
    result.adaptation_notes += ['Existing target=_blank retained. Only pre-existing mobile fixture and server tracking transformations used.',
                                'sep_100 adds an execution marker; sep_101 and sep_102 have no marker.']
    dump(bundle / 'scenario.json', case.to_dict())
    dump(bundle / 'requested_capabilities.json', caps)
    driver = recorder = None
    phase = 'preflight'
    try:
        result.environment = environment(config)
        result.environment['selected_geckodriver'] = dict(path=str(exe), sha256=digest,
                                                         version=command(str(exe), '--version'))
        with urllib.request.urlopen(_host_url(result.adapted_url, config), timeout=10) as response:
            served = response.read()
            result.response_csp_header = response.headers.get('Content-Security-Policy')
            assert result.response_csp_header == case.csp
            assert response.headers.get('X-Mobile-BUI-Template-Variant') == 'adapted'
            dump(bundle / 'response_headers.json', dict(response.headers))
        template = PROJECT_ROOT / 'corpus/adapted/html' / (case.template_id + '.html')
        params = dict(parse_qsl(urlsplit(result.adapted_url).query))
        tracking = urlencode({k: params[k] for k in ('run_id', 'case_id', 'bf')})
        expected = re.sub(r'http://10\.0\.2\.2:8765/report/report(?!\?)',
                          lambda m: m.group(0) + '?' + tracking, template.read_text(encoding='utf-8'))
        assert served.decode('utf-8') == expected, 'Unexpected served fixture transformation'
        (bundle / 'served.html').write_bytes(served)
        dump(bundle / 'provenance.json', dict(original_fixture=str(ORIGINAL_ROOT / 'html' / (case.template_id + '.html')),
             original_sha256=result.original_html_sha256, adapted_fixture=str(template),
             adapted_sha256=sha256_file(template), served_sha256=hashlib.sha256(served).hexdigest(),
             exact_csp=case.csp, transformations=result.adaptation_notes, fidelity_flags=result.fidelity_flags))
        phase = 'session_creation'
        driver = create_firefox_driver(config.appium_url, config.device, bidi=True)
        result.result_origin = 'live_device'
        result.environment.update(session_id=driver.session_id, capabilities=driver.capabilities)
        recorder = Recorder(driver)
        driver.set_page_load_timeout(30)
        phase = 'creator_navigation'
        driver.get(result.adapted_url)
        link = WebDriverWait(driver, 20).until(lambda d: d.find_element(By.CSS_SELECTOR, case.primary_action.selector))
        href = link.get_attribute('href')
        assert href.startswith('data:text/html,')
        dump(bundle / 'target_link.json', dict(href=href, target=link.get_attribute('target'),
                                              outer_html=driver.execute_script('return arguments[0].outerHTML', link)))
        (bundle / 'decoded_target_payload.html').write_text(unquote(href.split(',', 1)[1]), encoding='utf-8')
        result.environment['browser_user_agent'] = driver.execute_script('return navigator.userAgent')
        baseline = document(driver)
        handles = list(driver.window_handles)
        before = _events(config, run_id, case.case_id)
        dump(bundle / 'baseline_document.json', baseline)
        dump(bundle / 'collector_before.json', before)
        dump(bundle / 'baseline_bidi.json', list(recorder.drain()))
        recorder.events.clear()
        result.baseline_observations = dict(document=baseline, handles=handles, link_href=href)
        xml = native_snapshot(config.device, bundle, 'baseline')
        anchors = [n for n in ET.fromstring(xml).iter() if n.get('resource-id') == 'a1' and n.get('clickable') == 'true']
        if len(anchors) != 1:
            raise RuntimeError('Need exactly one clickable native a1 target')
        result.precondition_satisfied = True
        phase = 'native_interaction'
        x, y = center(anchors[0])
        result.baseline_observations['gesture'] = dict(x=x, y=y, duration_ms=config.long_press_duration_ms,
                                                       native_node=anchors[0].attrib)
        adb(config.device, 'shell', 'input', 'touchscreen', 'swipe', str(x), str(y), str(x), str(y), str(config.long_press_duration_ms))
        xml = native_snapshot(config.device, bundle, 'context_menu')
        labels = [n.get('text') for n in ET.fromstring(xml).iter() if n.get('text')]
        dump(bundle / 'context_menu_labels.json', labels)
        requested = {'Open link in new tab', 'Open in new tab'}
        choice = menu_choice(xml, href, requested)
        result.post_observations.update(visible_native_labels=labels, handles=list(driver.window_handles),
                                        document=document(driver))
        if choice is None:
            result.execution_status, result.oracle_status = ExecutionStatus.UNSUPPORTED, OracleStatus.UNSUPPORTED
            result.availability_status = 'BROWSER_DOES_NOT_OFFER_ACTION'
            result.interaction_outcome = 'NATIVE_MENU_ACTION_UNAVAILABLE'
            result.reason = 'Identified Firefox link menu lacks the requested action. No navigation forced and no CSP verdict.'
            adb(config.device, 'shell', 'input', 'keyevent', '4')
        else:
            x, y = center(choice)
            adb(config.device, 'shell', 'input', 'tap', str(x), str(y))
            result.post_observations['menu_label'] = choice.get('text')
            result.interaction_outcome = 'NATIVE_MENU_ACTION_SELECTED'
            phase = 'navigation_observation'
            WebDriverWait(driver, 20).until(lambda d: len(d.window_handles) > len(handles))
            new_handles = [h for h in driver.window_handles if h not in handles]
            assert len(new_handles) == 1
            driver.switch_to.window(new_handles[0])
            WebDriverWait(driver, 20).until(lambda d: d.execute_script('return document.readyState') == 'complete')
            time.sleep(2)
            post = document(driver)
            contexts = recorder.call('browsingContext.getTree', {})
            events = recorder.drain()
            after = _events(config, run_id, case.case_id)
            delta = [e for e in after if e['id'] not in {b['id'] for b in before}]
            reports = [e for e in delta if e.get('event_type') == 'report']
            status, execution, observation = data_oracle(href=href, post=post, contexts=contexts, events=events,
                reports=reports, baseline_reports=[e for e in before if e.get('event_type') == 'report'],
                marker_available=case.template_id == 'sep_100', telemetry_complete=True)
            result.oracle_status, result.execution_status = OracleStatus(status), ExecutionStatus(execution)
            result.csp_observations = observation
            result.reason = 'Exact native data navigation evaluated using context-attributed raw BiDi script-src evidence.'
            result.navigation_success = observation['document_loaded']
            result.resulting_url, result.resulting_scheme = post['url'], post['url'].split(':', 1)[0]
            result.new_tab_count = len(new_handles)
            result.script_executed = observation['script_execution_established']
            result.report_request_received = bool(reports)
            result.availability_status = 'EXECUTED_NATIVE'
            result.post_observations.update(document=post, handles=list(driver.window_handles))
            dump(bundle / 'post_document.json', post)
            dump(bundle / 'bidi_contexts.json', contexts)
            dump(bundle / 'collector_window.json', delta)
            native_snapshot(config.device, bundle, 'post')
        dump(bundle / 'collector_after.json', _events(config, run_id, case.case_id))
    except Exception as error:
        result.execution_status, result.oracle_status = ExecutionStatus.ERROR, OracleStatus.ERROR
        result.failure_stage, result.reason = phase, f'{type(error).__name__}: {error}'
        (bundle / 'exception.txt').write_text(traceback.format_exc(), encoding='utf-8')
    finally:
        if recorder:
            try:
                dump(bundle / 'bidi_events.json', recorder.drain())
                recorder.close()
            except Exception as error:
                result.environment['bidi_cleanup_error'] = str(error)
        if driver:
            try:
                driver.quit()
                result.environment['session_closed'] = True
            except Exception as error:
                result.environment.update(session_closed=False, cleanup_error=str(error))
                result.execution_status = ExecutionStatus.ERROR
        dump(bundle / 'result.json', result.to_dict())
        append_result(result, db_path=PROJECT_ROOT / 'results/firefox/trials.sqlite3',
                      jsonl_path=PROJECT_ROOT / 'results/firefox/raw/trials.jsonl')
        print(json.dumps(dict(bundle=str(bundle), execution=result.execution_status.value,
                              oracle=result.oracle_status.value, reason=result.reason)), flush=True)
    return 0 if result.execution_status in {ExecutionStatus.PASS, ExecutionStatus.UNSUPPORTED} else 1


if __name__ == '__main__':
    raise SystemExit(main())
