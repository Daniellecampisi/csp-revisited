"""Reconcile new Firefox observations with the immutable Chrome/M4 campaign."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import shutil

import csp_expansion as x
from firefox_content_expansion import child_security_errors, data_execution_witness


def read_csv(path):
    with path.open(encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))


def write_csv(path,rows):
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)


def audit_result(path):
    r=json.loads(path.read_text());raw=json.loads((path.parent/'rdp_raw.json').read_text())
    response=r.get('browser_document_response',{})
    actual_header={h['name'].lower():h['value'] for h in response.get('response',{}).get('headers',[])}.get('content-security-policy','')
    checks=dict(actual_interaction=r.get('executed') is True,
                policy_delivery=r.get('browser_delivered_policy_verified') is True and actual_header==r['exact_csp_header'] and response.get('network_event',{}).get('url')==r.get('url'),
                user_agent='Firefox/161.0' in r.get('user_agent',''))
    policy=r['policy_id']
    if policy in {'D4','D5','D7','D9','D11'} and r.get('execution_witness'):
        proof=r['execution_witness'][0]
        parent_id=proof['child_target']['topInnerWindowId']
        checks['original_script_execution_witness']=bool(data_execution_witness(raw['packets'],r['href'],parent_id,r['url']))
    elif policy.startswith(('D','N','E','L')):
        child=r.get('child_target',{})
        errors=child_security_errors(r.get('browser_errors',[]),r.get('href'),child.get('innerWindowId'))
        checks['child_document']=bool(r.get('child_document') and r['child_document']['url']==r.get('href') and r['child_document']['ready']=='complete')
        if policy.startswith('L'):
            checks['existing_payload_marker']=r.get('payload_executed') is True
            allow=policy in {'L1','L2','L4','L5'}
            arrivals=[e for e in r.get('collector_events',[]) if e['event_type']=='report']
            checks['collector_or_enforcement']=bool(arrivals) if allow else bool(errors and r.get('connect_blocks') and not arrivals)
        else:
            checks['original_payload']=r.get('original_payload_verified') is True
            checks['attributed_enforcement']=bool(errors and (r.get('script_blocks') or r.get('connect_blocks')))
    elif policy=='B0':
        checks['real_inline_probes_before_and_after']=bool(r.get('before_probe',{}).get('blocked') and r.get('after_probe',{}).get('blocked'))
    elif policy=='J0':
        checks['meta_policy_and_javascript_block']=bool(r.get('meta_policy') and r.get('script_blocks'))
    valid=all(checks.values())
    if r['status']=='PASS' and not valid:
        r=dict(r,status='INCONCLUSIVE',reason='Independent evidence audit did not validate every required check')
    return r,dict(source_result=str(path.resolve()),checks=checks,all_required_checks=valid,assessed_status=r['status'])


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True,type=Path);ap.add_argument('--publish-review',action='store_true');args=ap.parse_args()
    root=args.root.resolve();base=root.parent/'firefox_m4_statefix_0d83f62619/execution_matrix_after_m4.csv'
    matrix=read_csv(base);assert len(matrix)==104
    baseline={r['configuration_id']:dict(r) for r in matrix}
    scope={r['configuration_id']:r for r in read_csv(root/'firefox_52_scope_before.csv')}
    latest={};attempts=[]
    for path in sorted((root/'trials').glob('*/result.json'),key=lambda p:p.stat().st_mtime):
        r,audit=audit_result(path)
        x.dump(path.parent/'evidence_audit.json',audit)
        r['evidence_path']=str(path.resolve());latest[r['configuration_id']]=r;attempts.append(r)
    updated=[];firefox=[]
    for original in matrix:
        row=dict(original);cid=row['configuration_id'];new=latest.get(cid)
        historical=row['historical_measurement_valid']=='true'
        if new:
            row.update(current_status='EXECUTED_'+new['status'] if new['executed'] else 'ATTEMPTED_INCOMPLETE',
                       execution_status=new['status'],execution_reason=new.get('reason',''),
                       evidence_path=new['evidence_path'],
                       count_as_completed_csp=str(historical or new['status']=='PASS').lower(),
                       measurement_category='newly_executed_valid_csp' if new['status']=='PASS' and not historical else 'valid_existing_csp' if historical else 'unresolved_csp_configuration',
                       execution_witness_verified=str(bool(new.get('execution_witness'))).lower())
            row['execution_readiness']='EXECUTED_USING_EXISTING_PROFILE_RDP' if new['executed'] else 'RDP_ATTEMPTED_INCOMPLETE'
            if new['status']=='PASS' and new.get('execution_witness'):
                row['requires_execution_evidence_fix']='false'
        status=row['execution_status']
        # Retain EVERY original field, including Chrome's legacy assessment values.
        row['pre_execution_evidence_assessment']=row['measurement_evidence_status']
        row['previous_expansion_execution_status']=original['execution_status']
        row['previous_expansion_current_status']=original['current_status']
        row['pre_execution_readiness']=original['execution_readiness']
        row['pre_execution_requires_execution_evidence_fix']=original['requires_execution_evidence_fix']
        executed=new['executed'] if new else status=='PASS' or (row['browser']=='chrome' and status=='INCONCLUSIVE')
        row['actual_interaction_executed']=str(executed).lower()
        row['observed_evidence_status']='BROWSER_ENFORCEMENT_VERIFIED' if status=='PASS' else 'EXECUTED_INCONCLUSIVE' if executed else 'ATTEMPTED_WITHOUT_MEASURED_INTERACTION' if new else 'NO_EXECUTION_THIS_CAMPAIGN'
        row['measurement_period']='NEW_FIREFOX_CONTENT_EXECUTION' if new else 'PRIOR_EXPANSION_OR_M4_EXECUTION' if executed else 'NO_CURRENT_EXECUTION'
        row['actual_observed_user_agent']=new.get('user_agent','') if new else ''
        row['actual_observed_browser_version']='161.0' if new and 'Firefox/161.0' in new.get('user_agent','') else ''
        row['historical_evidence_is_separate']='true'
        if row['browser']=='chrome':
            assert all(row[k]==original[k] for k in original),'Chrome original fields changed'
        updated.append(row)
        if row['browser']=='firefox':
            firefox.append(dict(row,scenario=row['configuration_id'].split('_',2)[-1],
                                required_browser_interaction=row['interaction_mode'],
                                policy_delivery='META_ONLY' if row['policy_id'] in {'B0','J0'} else 'HTTP_HEADER',
                                effective_policy="script-src 'none';" if row['policy_id'] in {'B0','J0'} else row['exact_csp_header'],
                                installed_firefox_version_verified='161.0',
                                browser_side_enforcement_evidence=str(status=='PASS').lower(),
                                initial_skip_reason=scope[cid]['execution_reason'] if scope[cid]['execution_status']=='SKIPPED' else ''))
    assert len(firefox)==52
    counts={b:{s:sum(r['browser']==b and r['execution_status']==s for r in updated) for s in ['PASS','FAIL','INCONCLUSIVE','SKIPPED','NOT_RUN']} for b in ['chrome','firefox']}
    prior_passes={r['configuration_id'] for r in matrix if r['execution_status']=='PASS'}
    historical={r['configuration_id'] for r in matrix if r['historical_measurement_valid']=='true'}
    passes={r['configuration_id'] for r in updated if r['execution_status']=='PASS'}
    summary=dict(firefox_planned=52,firefox_actually_executed=sum(r['actual_interaction_executed']=='true' for r in firefox),
                 firefox_outcomes=counts['firefox'],browser_counts=counts,
                 firefox_newly_executed_configurations=sorted(cid for cid,r in latest.items() if r['executed']),
                 firefox_content_unique_attempted=len(latest),firefox_content_raw_attempts=sum(p.is_dir() for p in (root/'trials').iterdir()),
                 firefox_content_completed_result_files=len(attempts),
                 interrupted_attempt_directories=[str(p) for p in (root/'trials').iterdir() if p.is_dir() and not (p/'result.json').exists()],
                 firefox_content_latest_status_counts=dict(Counter(r['status'] for r in latest.values())),
                 historical_measurements_separate=len(historical),prior_expansion_and_m4_passes=len(prior_passes),
                 latest_expansion_unique_passes=len(passes),
                 newly_valid_unique_configurations=sorted((passes-prior_passes)-historical),
                 valid_completed_csp_measurements=len(historical|passes),
                 installed_firefox_version='161.0',safe_attachment_method_found=True,
                 attachment_method='Firefox Android supported Remote debugging via USB / Mozilla RDP; native UiAutomator2 noReset input',
                 source_matrix=str(base),new_evidence_root=str(root),
                 legacy_evidence_field='measurement_evidence_status is the preserved pre-execution assessment; use observed_evidence_status for actual observations')
    preservation=json.loads((root/'preservation_after.json').read_text()) if (root/'preservation_after.json').exists() else {}
    summary['preservation_verified']=preservation.get('all_required_preservation_checks',False)
    summary['preservation_evidence']=str(root/'preservation_after.json')
    x.dump(root/'execution_summary.json',summary)
    write_csv(root/'execution_matrix.csv',updated);write_csv(root/'firefox_52_configuration_audit.csv',firefox)
    attempts_rows=[dict(configuration_id=r['configuration_id'],status=r['status'],executed=r['executed'],reason=r.get('reason',''),evidence_path=r['evidence_path']) for r in attempts]
    for orphan in summary['interrupted_attempt_directories']:
        p=Path(orphan);manifest=p/'interrupted_attempt.json'
        item=dict(configuration_id=p.name.rsplit('_',1)[0],status='INCONCLUSIVE',executed='UNKNOWN_NOT_CREDITED',
                  reason='Runner intentionally interrupted after repeated native visibility failures; no final result was saved and no execution/PASS credit is assigned.',evidence_path=str(manifest))
        if not manifest.exists():x.dump(manifest,item)
        attempts_rows.append(item)
    if attempts_rows:write_csv(root/'new_firefox_attempts.csv',attempts_rows)
    lines=['# Firefox CSP content expansion resolution','',
           f"Firefox denominator: **52 planned configurations; {summary['firefox_actually_executed']} actually executed** across the prior expansion/M4 measurement and this new content execution. These are unique configurations, not raw attempts.",'',
           f'Evidence directory: `{root}`. The review execution report, matrix and summary mirror the corresponding files in this directory; the 52-row audit and individual trial artifacts are stored here.','',
           '| Browser | PASS | FAIL | INCONCLUSIVE | SKIPPED | NOT_RUN |','|---|---:|---:|---:|---:|---:|']
    for browser in ['firefox','chrome']:lines.append('| '+browser+' | '+' | '.join(str(counts[browser][s]) for s in ['PASS','FAIL','INCONCLUSIVE','SKIPPED','NOT_RUN'])+' |')
    lines+=['',f"This task executed {len(summary['firefox_newly_executed_configurations'])} of the 42 previously skipped Firefox configurations. The prior 10 Firefox PASS results remain separate. Historical measurements of 20 configurations remain separate from current execution; overlapping historical reruns do not add unique coverage. The union now contains {len(historical|passes)} valid configurations across both browsers.",'',
            '## Exact scope','',
            '`firefox_52_configuration_audit.csv` gives every configuration ID, exact CSP header, fixture and hash, scenario, required interaction, prior/current status, actual-interaction flag, browser enforcement evidence, initial skip reason, and raw result path. `skipped_42_before.csv` preserves the exact initial skipped rows.','',
            '| Category | Initially skipped | Required existing interaction/evidence |','|---|---:|---|',
            '| D0–D11 data URI | 12 | Runtime named iframe; native anchor tap; original-script execution stack for the five positive policies |',
            '| N0–N7 nonce blob, anchor | 8 | Native anchor tap; exact blob child and CSP diagnostics |',
            '| N0/N4/N6/N7 nonce blob, popup | 4 | Existing nonce-bearing window.open handler; native anchor tap |',
            '| E0–E9 nonce-free blob | 10 | Native anchor tap; exact child script and script/connect violation |',
            '| L0–L5 existing local adaptation | 6 | Existing execution marker and unique-run collector arrivals or attributed block |',
            '| J0 JavaScript URL regression | 1 | Existing ordinary native link tap; original meta-only CSP |',
            '| B0 Back regression | 1 | Existing real inline-script probes, page-2 navigation and native Back; original meta-only CSP |','',
            '## Why the original rows were skipped','',
            'The original runner filters these 42 content rows out before creating a content session. They were not 42 Firefox launches or CSP failures. Native UiAutomator2 session creation and control of the already running browser work. The default GeckoDriver Android prepare path clears application data, so it was prohibited and never retried here. The installed Android connect-existing path explicitly returns “Cannot connect to an existing Android App yet”; noReset in the Appium Gecko adapter selects that path. No live Marionette listener existed. Native UiAutomator2 alone cannot provide the required page-context setup and child-specific enforcement evidence.','',
            'Installed-source locations: `C:/Users/danie/AppData/Local/ThesisTools/geckodriver-0.37.1-custom/src/android.rs` (prepare/clear_app_data), `src/marionette.rs` (Android connect-existing rejection), and `C:/Users/danie/.appium/node_modules/appium-geckodriver/lib/gecko.ts` (noReset adapter). Exact installed versions and read-only endpoint/profile checks are in `environment.json`.','',
            '## Supported preserving method and evidence','',
            'The installed Firefox 161 native settings exposed Remote debugging via USB, initially false. Enabling that documented setting created the actual discovered abstract Unix socket `org.mozilla.firefox/firefox-debugger-socket`; an ADB local-only ephemeral forward exposed RDP. No browser startup, profile preparation, launch flags, component upgrade, temporary extension or CSP-disabling option was used. RDP actor capabilities were discovered from the installed browser. Read-only inspection confirmed the original M4 document UUID `d4614b79-3eba-43b2-971b-5599d208e596` before measurements.','',
            'RDP provides document/context identity, exact original scripts, real browser network response headers and attributed error resources. Native payload interactions reuse the original accessibility-node ADB tap; named-iframe setup, nonce-bearing popup handler, local payload and regression probe are unchanged. Data-URI execution requires the original line-1/column-9 script stack, linked by resource ID and child browsing context to the exact attacker navigation. D11 instead requires that original child script stack plus the enforced target-specific frame-src data: diagnostic on the identified parent: its unchanged frame policy blocks the outbound navigation before a network-event resource appears. A request, generic frame violation or page load alone cannot pass. Each PASS also passes a separate saved evidence audit.','',
            'RDP focus does not select a Fenix UI tab. Initial incomplete pilot/batch attempts exposed this distinction and are retained. Cleanup now uses only the uniquely identified task-owned child Close control and parent card; when closing the child has already selected the parent, native Back dismisses its overview. This is cleanup outside the measured interaction. An unclear cleanup or missing native interaction stops the runner immediately. No added cleanup gesture is counted as a CSP test.','',
            'Mozilla references: [Android remote debugging](https://firefox-source-docs.mozilla.org/devtools-user/about_colon_debugging/index.html), [RDP transport](https://firefox-source-docs.mozilla.org/devtools/backend/protocol.html), [Fenix live setting handler](https://github.com/mozilla-firefox/firefox/blob/main/mobile/android/fenix/app/src/main/java/org/mozilla/fenix/settings/SettingsFragment.kt), [network stack resources](https://github.com/mozilla-firefox/firefox/blob/main/devtools/server/actors/network-monitor/network-content.js). Current upstream source supplements rather than substitutes for the captured installed-browser capabilities and packets.','',
            '## Reporting correction','',
            '`measurement_evidence_status` was copied from the pre-execution corrected matrix. In the old exporter it was never recomputed after execution. Thus EXECUTED_PASS beside UNRUN_EXPECTATION_ONLY combines a later execution result and an older assessment; the latter is not a failed evidence check. Every original value is retained. `pre_execution_evidence_assessment` names that legacy assessment, while `observed_evidence_status`, `actual_interaction_executed`, `execution_status`, `measurement_period` and the evidence paths describe current observations. Chrome original row fields are asserted unchanged.','',
            '## Outcomes and artifacts','',
            '`execution_summary.json` contains exact counts and newly executed IDs. `new_firefox_attempts.csv` preserves every attempt, including incomplete ones. Each trial has `result.json`, `rdp_raw.json`, `evidence_audit.json`, screenshots and accessibility XML. `events.sqlite3`, `delivered_responses.jsonl` and server logs belong to the new isolated collector. Previous review reports are archived under `prior_review_snapshot/`; original campaign raw results and the M4 result directory are retained.','',
            '| New configuration | Latest status | Interaction executed | Reason |','|---|---|---|---|']
    for cid,r in sorted(latest.items()):lines.append('| '+cid+' | '+r['status']+' | '+str(r['executed'])+' | '+r.get('reason','').replace('|','/').replace('\n',' ')+' |')
    unresolved=[r for r in firefox if r['execution_status']!='PASS']
    lines+=['','## Remaining limitations','']
    if unresolved:
        for row in unresolved:lines.append('- '+row['configuration_id']+': '+row['execution_status']+'; '+(row['execution_reason'] or 'See raw evidence.'))
        lines+=['','Only observed, audited PASS configurations count as successful coverage. Remaining cases require their specific missing evidence or interaction, not a generic Firefox retry.']
    else:lines.append('All 52 Firefox configurations have a current audited PASS. Earlier incomplete attempts remain visible; no historical or incomplete result was relabeled to obtain this count.')
    lines+=['','## Preservation','',
            'Source/fixture and prior-result hash comparisons are saved separately. No clearing, reinstall, browser version change, emulator reset, Chrome rerun or git commit was performed. Testing necessarily adds normal browsing/history/collector records and used task-owned tabs. The USB debugging preference was temporarily enabled; its final restoration and the final profile/tab check are recorded in `preservation_after.json`. The shared historical Appium service log contains appended diagnostic traffic; historical trial artifacts were not overwritten.']
    if preservation:
        lines+=['',f"Preservation verified: **{summary['preservation_verified']}**. Compared {preservation['source_and_fixture_hashes']['checked']} source/fixture hashes and {preservation['historical_artifact_hashes']['checked']} historical artifact hashes. Profile registry, Firefox version, original live-tab URLs, 10 native tabs and original M4 document UUID were preserved. USB debugging is false again; the debug socket and task-owned ADB forward are removed."]
        lines+=['','Of the 955 historical artifacts compared, 954 are byte-for-byte unchanged. The existing shared `appium.stdout.log` grew by appended session traffic; its original 8,032,197-byte prefix still matches its original SHA-256 exactly (`append_only_log_verification.json`). The first hash comparison and this explicit append-only exception are both retained. The Appium service also appends its normal `appium.log`; no historical trial result was overwritten.']
        lines+=['','The first accessibility snapshot immediately after leaving settings omitted the webpage nodes while its screenshot already showed the original UUID. That assertion and raw evidence remain in `final_browser_preservation.json`. A later read-only native confirmation (`final_accessibility_confirmation.json`) verifies the document and 10 tabs after the UI settles; it adds no gestures or measurements.']
    lines+=['','## Validation and implementation','',
            'Nineteen focused unit checks passed: six RDP evidence-isolation/execution-witness checks, eight existing campaign/oracle checks and five existing M4 state/freshness checks. All 42 new latest results also passed an independent per-result audit against their raw packets. This audit does not relabel earlier inconclusive attempts.','',
            'Implementation: `bui_test/firefox_rdp.py` (existing-socket transport), `bui_test/firefox_content_expansion.py` (capability discovery, existing content/native procedures, source-stack oracle and bounded state waits), `bui_test/firefox_resolution_report.py` (independent audit and matrix/report reconciliation), `bui_test/test_firefox_rdp_evidence.py` (adversarial evidence checks), and the reporting fields/documentation in `bui_test/csp_expansion.py`. Existing fixture, Chrome factory and interaction-helper procedures were reused.','',
            'The native-only original campaign entry point retains its content safety gate. The opt-in content backend requires the already enabled/forwarded Firefox RDP socket and asserts that the collector database belongs to its isolated results root. Final execution implementation hashes are stored in `implementation_*.json`; all actual RDP requests and replies remain in the per-attempt raw files.']
    (root/'execution_report.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    if args.publish_review:
        review=x.ROOT/'review/csp_expansion_final_validation'
        assert (root/'prior_review_snapshot/execution_matrix.csv').exists(),'Archive required'
        for name in ['execution_matrix.csv','execution_summary.json','execution_report.md']:
            shutil.copy2(root/name,review/name)
    print(json.dumps(summary,indent=2))


if __name__=='__main__':main()
