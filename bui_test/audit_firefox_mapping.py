"""Build a 42-row evidence inventory without changing Chrome artifacts."""
from __future__ import annotations
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))
from mobile_bui.config import PROJECT_ROOT
from mobile_bui.corpus import ORIGINAL_ROOT, validate_corpus
from mobile_bui.scenario_loader import load_scenarios, sha256_file
from mobile_bui.document_oracle import evaluate


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


class Resources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.values = []

    def handle_starttag(self, tag, attrs):
        for key,value in attrs:
            if key in {'src','href'}:
                self.values.append(dict(tag=tag, attribute=key, value=value))


def chrome_records(cases):
    """Deduplicate exports by experiment identity, retain each artifact path."""
    records = {}
    paths = sorted((PROJECT_ROOT / 'results/raw').glob('*.json'))
    paths += sorted((PROJECT_ROOT / 'results/goal3').glob('*/attempt_*.json'))
    for path in paths:
        record = read(path)
        key = (record.get('run_id'), record.get('case_id'), record.get('trial'))
        if key not in records:
            records[key] = dict(record=record, exports=[])
        records[key]['exports'].append(str(path))
    for item in records.values():
        r = item['record']
        item['quality'] = 'historical record; complete browser-side CSP observation not independently established'
        item['strict_csp_observation'] = False
        if r.get('case_id') not in cases:
            item['quality'] = 'excluded: not a source-suite scenario (synthetic record)'
            continue
        if r.get('record_type') == 'POSITIVE_CONTROL':
            item['quality'] = 'positive control; excluded from source-experiment coverage'
            continue
        bundle = Path(r.get('evidence', {}).get('artifact_bundle', 'NONEXISTENT'))
        required = ['document.json', 'browser_logs.json', 'collector_before.json', 'collector_window.json', 'response_headers.json', 'served.html']
        item['required_artifacts_present'] = all((bundle / f).is_file() for f in required)
        if not item['required_artifacts_present']:
            if r.get('execution_status') == 'UNSUPPORTED': item['quality'] = 'required native menu action unavailable; no CSP verdict'
            elif r.get('execution_status') == 'ERROR': item['quality'] = 'failed attempt; no complete CSP observation'
            continue
        post, logs = read(bundle / 'document.json'), read(bundle / 'browser_logs.json')
        before, window = read(bundle / 'collector_before.json'), read(bundle / 'collector_window.json')
        delta = window.get('events', []) if isinstance(window, dict) else window
        reports = [e for e in delta if e.get('event_type') == 'report']
        href = read(bundle / 'target_link.json').get('href', '')
        headers = read(bundle / 'response_headers.json')
        actual_csp = next((v for k,v in headers.items() if k.lower() == 'content-security-policy'), None)
        status, execution, reason, observations = evaluate(cases[r['case_id']], href=href, document=post,
            logs=logs, reports=reports, baseline_reports=[e for e in before if e.get('event_type') == 'report'],
            telemetry_complete=True)
        item.update(reviewed_oracle=status.value, reviewed_reason=reason,
                    reviewed_csp_observations=observations, response_csp_matches=actual_csp == r.get('csp'))
        item['strict_csp_observation'] = (status.value == 'CONSISTENT' and actual_csp == cases[r['case_id']].csp
                                        and r.get('precondition_satisfied') is True)
        mode = r.get('interaction_mode')
        if mode in {'native','native-new-window'}:
            menu = Path(r.get('evidence',{}).get('context_menu_hierarchy','NONEXISTENT'))
            expected_label = 'Open in new window' if mode == 'native-new-window' else 'Open in new tab'
            verified = (menu.is_file() and expected_label in menu.read_text(encoding='utf-8')
                        and r.get('post_observations',{}).get('menu_label') == expected_label
                        and r.get('new_tab_count') == 1)
            if mode == 'native-new-window':
                task = bundle/'native_window_transition.json'
                verified = verified and task.is_file() and read(task).get('distinct_native_window_verified') is True
            item['native_interaction_verified'] = verified
            item['strict_csp_observation'] = item['strict_csp_observation'] and verified
        elif mode == 'android-target-blank':
            item['strict_csp_observation'] = (item['strict_csp_observation'] and
                read(bundle/'target_link.json').get('target') == '_blank' and
                r.get('interaction_outcome') == 'TARGET_BLANK_ANCHOR_CLICKED')
        if item['strict_csp_observation']:
            item['quality'] = 'independently re-evaluated: exact loaded document + attributed CSP block + collector window + exact response policy'
    return list(records.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    destination = args.output or PROJECT_ROOT / 'results/firefox' / ('audit_' + str(uuid.uuid4()))
    destination.mkdir(parents=True, exist_ok=False)
    cases = {c.case_id:c for c in load_scenarios(ORIGINAL_ROOT/'scenarios/blob', ORIGINAL_ROOT/'scenarios/data', PROJECT_ROOT)}
    records = chrome_records(cases)
    current = []
    for path in sorted((PROJECT_ROOT/'results/firefox').glob('data_native_*/result.json')):
        current.append((path, read(path)))
    menu_observations = {}
    for path,record in current:
        review = path.parent/'native_review.json'
        reviewed = read(review) if review.exists() else record
        if reviewed.get('availability_status') == 'BROWSER_DOES_NOT_OFFER_ACTION':
            case = cases[record['case_id']]
            menu_observations[(case.template_id,case.csp,case.primary_action.selector)] = str(review if review.exists() else path)
    blob_case = cases['2479_DEPTH1']
    menu_observations[(blob_case.template_id,blob_case.csp,blob_case.primary_action.selector)] = str(
        PROJECT_ROOT/'results/firefox/blob_4c25eabc-ceff-4b36-81a9-5daf62f15357/native_review.json')
    rows = []
    for case in cases.values():
        evidence = [i for i in records if i['record'].get('case_id') == case.case_id]
        experiments = [i for i in evidence if i['record'].get('record_type') != 'POSITIVE_CONTROL']
        valid = [i for i in experiments if i['strict_csp_observation']]
        executions = [(p,r) for p,r in current if r['case_id'] == case.case_id]
        title = case.primary_action.title
        classification = 'NOT_YET_TESTED'
        basis = 'No direct native Firefox observation of this scenario yet.'
        if 'split window' in title:
            classification = 'INAPPLICABLE'
            basis = 'Imported desktop split-window browser interface; no equivalent Firefox Android scenario is defined. Android OS split screen is a different interaction.'
        elif title == 'Middle click':
            classification = 'INAPPLICABLE'
            basis = 'Desktop mouse middle-click has no same-input operation on this touchscreen emulator. Long-press/new-tab substitution would be ADAPTED.'
        observation_key = (case.template_id,case.csp,case.primary_action.selector)
        if classification == 'NOT_YET_TESTED' and observation_key in menu_observations:
            classification = 'UNSUPPORTED_NATIVE_ACTION'
            basis = ('MATCHED_FIXTURE_MENU_INFERENCE: same template, exact CSP, selector, browser/environment and scheme; '
                     'observed complete menu offers only Copy link, Copy link text and Share link. '
                     'This scenario ID was not individually executed. Source tracking IDs differ. Reference: '+menu_observations[observation_key])
        if case.case_id == '2479_DEPTH1':
            basis = 'DIRECT_MENU_OBSERVATION: '+menu_observations[observation_key]
        for path,r in executions:
            review = path.parent/'native_review.json'
            if review.exists():
                classification,basis='UNSUPPORTED_NATIVE_ACTION','DIRECT_MENU_OBSERVATION; raw parser error preserved: '+str(review)
                continue
            if r.get('availability_status') == 'BROWSER_DOES_NOT_OFFER_ACTION':
                classification, basis = 'UNSUPPORTED_NATIVE_ACTION', str(path)
            elif r.get('availability_status') == 'EXECUTED_NATIVE':
                classification, basis = 'SUPPORTED_NATIVE', str(path)
            elif r.get('execution_status') == 'ERROR':
                classification, basis = 'BLOCKED', str(path) + ': ' + r.get('reason', '')
        original = ORIGINAL_ROOT/'html'/(case.template_id+'.html')
        adapted = PROJECT_ROOT/'corpus/adapted/html'/(case.template_id+'.html')
        body = original.read_text(encoding='utf-8')
        resources = Resources(); resources.feed(body)
        rows.append(dict(scenario_id=case.case_id, source_browser=case.source_browser, source_set=case.source_set,
            source_json=str(ORIGINAL_ROOT/'scenarios'/case.source_set/(case.case_id+'.json')),
            fixture=str(original), fixture_sha256=sha256_file(original), resources=resources.values,
            adapted_fixture=str(adapted) if adapted.exists() else None,
            adapted_sha256=sha256_file(adapted) if adapted.exists() else None,
            selector=case.primary_action.selector, csp_policy=case.csp,
            intended_behavior=('Nonce-authorized Blob script executes; inherited connect-src none blocks its fetch.' if case.source_set=='blob'
                               else 'Inherited nonce-only script-src blocks the data document inline script and its collector navigation.'),
            source_interaction=title, chrome_interaction=sorted({i['record'].get('android_mapping') or 'historical mapping unspecified' for i in experiments}),
            chrome_attempts=len(experiments), chrome_statuses=dict(Counter(i['record'].get('execution_status') for i in experiments)),
            chrome_valid_csp_observations=len(valid), chrome_result=('CONSISTENT with independently verified artifacts' if valid else 'No independently verified complete source CSP observation'),
            chrome_evidence=[dict(paths=i['exports'], quality=i['quality'], mode=i['record'].get('interaction_mode')) for i in evidence],
            firefox_classification=classification, firefox_basis=basis,
            firefox_execution=[str(p) for p,r in executions],
            firefox_adaptations=([str(PROJECT_ROOT/'results/firefox/blob_e8322ba7-4e02-4268-b96d-e3abe7355c32/oracle_review.json'),
                                  str(PROJECT_ROOT/'results/firefox/no_target_fc5dca07-0386-49da-8ab8-68d2fe605b11/result.json')]
                                 if case.case_id=='2479_DEPTH1' else []),
            firefox_implementation='Reuse firefox_driver, Recorder, native_snapshot/ADB a1 bounds, exact menu selection; Firefox-only result indexes. No tap fallback.',
            oracle_evidence=('Exact Blob context and nonce payload, marker/execution, tracked fetch CSP connect-src error, collector before/after.' if case.source_set=='blob' else
                             'Exact loaded data URL/context, raw BiDi inline script-src block, collector before/after; missing marker remains unknown for uninstrumented fixtures.'),
            limitations=('For executed adapted fixtures: local HTTP creator replaces upstream HTTPS; collector rewrites and server run tracking. Existing target=_blank retained. sep_100/134 add execution instrumentation; sep_101/102 do not. '
                         'sep_91..99 have no adapted fixture or executed trial; their original HTTPS report destinations have not been rewritten. No exact upstream HTTPS reproduction.')))
    summary = dict(timestamp_utc=datetime.now(timezone.utc).isoformat(), corpus_validation=validate_corpus(),
        scenarios=len(rows), unique_historical_records=len(records),
        excluded_non_suite=sum(i['record'].get('case_id') not in cases for i in records),
        positive_controls=sum(i['record'].get('record_type')=='POSITIVE_CONTROL' for i in records),
        historical_statuses=dict(Counter(i['record'].get('execution_status') for i in records)),
        strict_chrome_observations=sum(i['strict_csp_observation'] for i in records),
        strict_chrome_by_mode=dict(Counter(i['record'].get('interaction_mode') for i in records if i['strict_csp_observation'])),
        firefox_classifications=dict(Counter(r['firefox_classification'] for r in rows)),
        new_firefox_attempts=len(current), new_firefox_attempted_scenarios=len({r['case_id'] for p,r in current}),
        new_firefox_statuses=dict(Counter(r['execution_status'] for p,r in current)),
        new_firefox_reviewed_unsupported=sum(r.get('availability_status')=='BROWSER_DOES_NOT_OFFER_ACTION' or (p.parent/'native_review.json').exists() for p,r in current),
        new_firefox_consistent=sum(r.get('oracle_status')=='CONSISTENT' and r.get('execution_status')=='PASS' for p,r in current),
        new_firefox_inconsistent=sum(r.get('oracle_status') in {'INCONSISTENT','CANDIDATE_INCONSISTENCY'} for p,r in current),
        new_firefox_inconclusive=sum(r.get('oracle_status')=='INCONCLUSIVE' for p,r in current),
        supported_native_scenarios=sum(r['firefox_classification']=='SUPPORTED_NATIVE' for r in rows),
        structurally_applicable_menu_candidates=sum(r['source_interaction'] not in {'Middle click','Open link in a split window'} for r in rows),
        blocked_scenarios=sum(r['firefox_classification']=='BLOCKED' for r in rows),
        classification_scope='Menu-absence inference is explicitly labeled and limited to identical template/CSP/selector in this Firefox Android environment. Inferred rows are not counted as executed trials. Middle-click and split-window require a different device/input/browser interface.',
        new_firefox_valid_csp_observations=sum(r.get('oracle_status')=='CONSISTENT' and r.get('execution_status')=='PASS' for p,r in current),
        prior_firefox_adaptations=dict(scenarios=['2479_DEPTH1'], valid_observations=2,
            notes='One target-blank observation reviewed CONSISTENT despite raw supplementary-log export ERROR; one controlled no-target tap CONSISTENT. Neither is native menu reproduction.'),
        separate_chrome_isolated_observation='investigation/full_suite_readiness/artifacts/original_20261117T224349749745Z/result.json: separately reviewed blob target-blank adaptation on port 8766, no tracked run ID in payload; not pooled with suite trial counts.',
        count_note='Exports deduplicated by (run_id,case_id,trial). Legacy PASS without complete attributed browser evidence is not counted. Controls excluded. Native action absence never counts as CSP inconclusive or consistent.')
    for name,value in [('matrix.json',rows),('chrome_evidence_audit.json',records),('summary.json',summary)]:
        (destination/name).write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    with (destination/'matrix.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader()
        writer.writerows({k:json.dumps(v,ensure_ascii=False) if isinstance(v,(dict,list)) else v for k,v in r.items()} for r in rows)
    print(str(destination)); print(json.dumps(summary,indent=2))


if __name__=='__main__': main()
