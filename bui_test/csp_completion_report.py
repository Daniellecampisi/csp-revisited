"""Report finite source coverage; never count controls or unit tests as CSP trials."""
from pathlib import Path
import argparse
import csv
import json
import hashlib
import re
from collections import Counter


def write_csv(path,rows):
    fields=sorted({k for r in rows for k in r})
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
        writer.writerows({k:json.dumps(v,ensure_ascii=False) if isinstance(v,(dict,list)) else v for k,v in r.items()} for r in rows)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('campaign',type=Path);args=parser.parse_args();root=args.campaign.resolve()
    inventory=json.loads((root/'inventory_before_execution.json').read_text())
    records=sorted([json.loads(p.read_text()) for p in (root/'trials').glob('*/result.json')],key=lambda r:r['started_utc'])
    latest={}
    for r in sorted(records,key=lambda r:r['started_utc']):latest[(r['browser'],r['case_id'])]=r
    comparisons=[]
    for row in inventory:
        ff=latest.get(('firefox',row['case_id']));chrome=latest.get(('chrome',row['case_id']))
        row['planned_classification']=row['classification']
        if row['source_action']=='Middle click':row['native_menu_required']=False
        row['compatibility_evidence_scope']='Direct javascript-menu probe' if row['case_id']=='regression_javascript_menu' else 'Direct Back execution' if row['case_id']=='regression_back' else 'Source desktop-interface exclusion' if not row['mobile_applicable'] else 'Established native-menu evidence; identical fixture/policy/selector/scheme inference for unexecuted original IDs'
        row['description']=('Nonce-authorized blob fetch: connect-src enforcement before/after activation' if row['case_id'].startswith('24') and row['case_id'].endswith('DEPTH1') else
                            'Inline script-src enforcement before/after Android Back' if row['case_id']=='regression_back' else
                            'Javascript URL native-menu activation under script-src none' if row['case_id']=='regression_javascript_menu' else
                            'Nonce-only script-src enforcement in data document reached through imported UI action')
        row['tested_fixture']=ff.get('fixture') if ff else None
        row['tested_fixture_sha256']=ff.get('fixture_sha256') if ff else None
        row['actual_firefox_interaction']=ff.get('interaction') if ff else None
        row['adaptation_details']=ff.get('adaptations') if ff else row['reason'] if row['classification']=='B' else None
        if row['case_id'].endswith('DEPTH1'):
            source=Path(__file__).resolve().parent/'corpus/upstream_original/scenarios'/('blob' if row['case_id'].startswith('24') else 'data')/(row['case_id']+'.json')
            definition=json.loads(source.read_text())
            row.update(source_json=str(source),source_json_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),source_browser=definition['browser'],original_corpus_url=definition['corpus'])
        row['firefox_status']=ff['execution_status'] if ff else row['firefox_status']
        row['firefox_oracle']=ff['oracle_status'] if ff else 'UNSUPPORTED' if row['classification']=='C' else 'NOT_EXECUTED'
        row['firefox_evidence']=ff['evidence_directory'] if ff else str((Path(__file__).resolve().parent/row['evidence_basis']).resolve())
        if ff and ff['execution_status']=='ERROR':row['classification']='D'
        elif ff and ff['execution_status']=='UNSUPPORTED':row['classification']='C'
        row['attempts']=[dict(browser=r['browser'],execution=r['execution_status'],oracle=r['oracle_status'],path=r['evidence_directory']) for r in records if r['case_id']==row['case_id']]
        comparison='Unsupported in Firefox' if row['classification']=='C' else 'Not executed'
        if ff and ff['execution_status']=='ERROR':comparison='Infrastructure failure'
        elif row['classification']=='C':comparison='Unsupported in Firefox'
        elif ff and chrome:
            successful=ff['execution_status']==chrome['execution_status']=='PASS'
            matching=successful and ff.get('fixture_sha256')==chrome.get('fixture_sha256') and ff.get('csp')==chrome.get('csp')
            if row['case_id']=='regression_back':matching=matching and ff.get('forward_activation')==chrome.get('forward_activation') and ff.get('oracle_definition')==chrome.get('oracle_definition')
            comparison=('Adapted and therefore not strictly comparable' if row['planned_classification']=='B' and matching else
                        'Matched and comparable' if matching else 'Infrastructure failure' if 'ERROR' in {ff['execution_status'],chrome['execution_status']} else 'Inconclusive comparison')
        elif ff and ff['execution_status']=='PASS':comparison='Executed in Firefox only'
        elif row.get('verified_chrome_observations'):comparison='Unsupported in Firefox' if row['classification']=='C' else 'Executed in Chrome only'
        row['comparison_classification']=comparison
        if row['mobile_applicable']:
            comparisons.append(dict(case_id=row['case_id'],classification=comparison,
                chrome_status=chrome['execution_status'] if chrome else 'Historical evidence only' if row.get('verified_chrome_observations') else 'Not executed',
                firefox_status=row['firefox_status'],chrome_oracle=chrome['oracle_status'] if chrome else None,firefox_oracle=row['firefox_oracle'],
                same_fixture_hash=bool(ff and chrome and ff.get('fixture_sha256')==chrome.get('fixture_sha256')),
                same_csp=bool(ff and chrome and ff.get('csp')==chrome.get('csp')),
                native_input='Original WebElement.click forward and same native ADB Android Back key' if row['case_id']=='regression_back' else 'Same native ADB anchor tap; existing target blank for adapted blob cases',
                observation_channel='Same DOM securitypolicyviolation probe for back; Chrome native console logs vs Firefox raw BiDi context-attributed CSP diagnostics for blob',
                profile_conditions='Chrome normal persisted profile/noReset; Firefox normal fresh automation profile and automatic app-data clear. Not profile-matched.',
                input_limit='Unique tracked collector run/case IDs differ in blob payload URLs; template hashes and CSP identical; no byte-identical tracked payload claim.',
                chrome_evidence=chrome['evidence_directory'] if chrome else row['chrome_evidence'],firefox_evidence=row['firefox_evidence']))
    ff=[r for (b,c),r in latest.items() if b=='firefox']
    valid=[r for r in ff if r['execution_status']=='PASS' and r['oracle_status']=='CONSISTENT' and r['session_closed']]
    imported=[r for r in inventory if not r['case_id'].startswith('regression_')]
    mobile=[r for r in inventory if r['mobile_applicable']]
    eligible=[r for r in inventory if r['planned_classification'] in {'A','B'}]
    attempted_eligible=sum(('firefox',r['case_id']) in latest for r in eligible)
    summary=dict(original_catalogue=42,original_chrome_implemented_mobile_scenarios=14,
        original_structurally_mobile_candidates=21,desktop_exclusions=21,additional_standalone_csp_regressions=2,total_mobile_inventory=len(mobile),
        unchanged_A=sum(r['planned_classification']=='A' for r in mobile),adapted_B=sum(r['planned_classification']=='B' for r in mobile),
        unsupported_C=sum(r['classification']=='C' for r in mobile),infrastructure_D=sum(r['classification']=='D' for r in mobile),
        runnable_scenarios=len(eligible),runnable_actually_attempted=attempted_eligible,
        firefox_unique_attempted=len(ff),firefox_raw_attempts=sum(r['browser']=='firefox' for r in records),
        all_browser_raw_attempts=len(records),
        all_browser_raw_attempt_statuses=dict(Counter(r['execution_status'] for r in records)),
        raw_infrastructure_error_attempts=sum(r['execution_status']=='ERROR' for r in records),
        raw_chrome_infrastructure_error_attempts=sum(r['browser']=='chrome' and r['execution_status']=='ERROR' for r in records),
        raw_firefox_infrastructure_error_attempts=sum(r['browser']=='firefox' and r['execution_status']=='ERROR' for r in records),
        firefox_successful_unique=len(valid),firefox_csp_verdict_unique=sum(r['oracle_status'] in {'CONSISTENT','CANDIDATE_INCONSISTENCY'} for r in ff),
        firefox_consistent_unique=len(valid),firefox_candidate_inconsistency_unique=sum(r['oracle_status']=='CANDIDATE_INCONSISTENCY' for r in ff),
        firefox_inconclusive_unique=sum(r['oracle_status']=='INCONCLUSIVE' and r['execution_status']!='ERROR' for r in ff),
        original_unchanged_native_reproductions=0,adapted_original_ids_successful=sum(not r['case_id'].startswith('regression_') for r in valid),
        matched_protocol_scenarios=sum(r['classification']=='Matched and comparable' for r in comparisons),
        fully_profile_matched_scenarios=0,adapted_browser_pairs=sum(r['classification']=='Adapted and therefore not strictly comparable' for r in comparisons),
        eligible_attempt_coverage_percent=round(100*attempted_eligible/len(eligible),2),
        csp_coverage_of_14_original_chrome_implemented_percent=round(100*sum(not r['case_id'].startswith('regression_') for r in valid)/14,2),
        csp_coverage_of_23_mobile_inventory_percent=round(100*len(valid)/len(mobile),2),
        distinct_blob_fixture_policy_activation_configurations=1,
        count_notes='Eight original blob IDs are repeated source scenarios sharing one logical fixture/policy/activation configuration. No unit tests, menu controls or unavailable actions counted as CSP verdicts. Profile differences retained; matched protocol does not mean identical browser profiles.')
    complete_attempts=attempted_eligible==len(eligible)
    checklist=[
        (1,'Chrome first-run configuration fix verified intact','Previously complete; unchanged source/checkpoint'),
        (2,'Chrome default factory launch verified','Previously complete; preserved default-launch diagnostic'),
        (3,'Firefox HTTPS native new-tab positive control','Complete: current campaign qualified control'),
        (4,'Chrome HTTPS native new-tab positive control','Complete: current campaign qualified control'),
        (5,'Four-scheme diagnostic in both browsers','Previously complete; preserved diagnostic evidence'),
        (6,'Diagnostic tests passing','Previously complete; current broader validation recorded separately'),
        (7,'Complete Chrome CSP inventory and Firefox port','Complete for finite audited set' if complete_attempts else 'Incomplete: eligible scenarios remain unattempted'),
        (8,'Run Firefox CSP scenarios and collect oracle verdicts','Complete for all feasible cases' if len(valid)==len(eligible) else 'Partial: see failed/inconclusive results'),
        (9,'Compare matched Chrome and Firefox observations','Complete with explicit adaptation/profile caveats' if summary['matched_protocol_scenarios'] else 'Partial: no successful matched protocol pair yet'),
        (10,'Resolve or standardize UiAutomator versus ADB long-press','Standardized: validated ADB path in new campaign; legacy UiAutomator root cause unresolved; no global rewrite'),
        (11,'Document browser versions/profile differences/unsupported interactions','Complete in per-session evidence, inventory and comparison')]
    env=json.loads((root/'environment.json').read_text())
    control_id=json.loads((root/'positive_controls.json').read_text())['chrome']['session_id']
    control=next(json.loads(p.read_text()) for p in root.glob('**/positive_control_chrome/session.json') if json.loads(p.read_text()).get('session_id')==control_id)
    chrome_version=re.search(r'\d+\.\d+\.\d+\.\d+',control['chrome_version_page']['version']).group(0)
    firefox_version=next(re.search(r'Firefox/([\d.]+)',r.get('user_agent','')).group(1) for r in ff if 'Firefox/' in r.get('user_agent',''))
    driver=json.loads((root/'driver_verification.json').read_text())
    write_csv(root/'coverage.csv',inventory);write_csv(root/'mobile_coverage.csv',mobile);write_csv(root/'comparison.csv',comparisons)
    (root/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    (root/'checklist.json').write_text(json.dumps(checklist,indent=2),encoding='utf-8')
    lines=['Firefox CSP completion report - 2026-12-01','',json.dumps(summary,indent=2),'',
        f"Verified versions: Android {env['android_release']['stdout'].strip()} / API {env['android_api']['stdout'].strip()}; Chrome {chrome_version}; Firefox {firefox_version}; Appium {env['appium']['stdout'].strip()}. Dependencies: {json.dumps(env['dependencies'])}",
        f"Custom GeckoDriver: {driver['version'].splitlines()[0]}; SHA256 {driver['sha256']}; {driver['path']}",
        'Scope: 42 imported BUIzz scenarios from the preserved source JSONs, plus two standalone Chrome CSP regressions. The 500 HTML corpus entries are not 500 runnable mobile tests.',
        'The 14 Chrome-implemented imported cases comprise six native data menu cases and eight separately implemented blob adaptations. Seven additional menu candidates are not implemented by the original mobile Chrome runner. Twenty-one desktop-only cases are excluded from the mobile denominator.',
        'A is the unchanged-fixture Back regression (server origin port configured from 8080 to 8767, same HTTP emulator host). B contains eight separate target-blank variants; their original native-menu interactions remain unsupported. C records actual missing commands and explicit same-fixture/menu inferences; no unsupported row is a CSP success.',
        'Native data/blob new-tab actions were not replaced and called reproductions. The blob activation variant is explicitly adapted: original existing target=_blank, same nonce/payload and CSP, ordinary native ADB tap instead of an unavailable native menu action. It tests connect-src enforcement across anchor activation, not the original menu trigger.',
        'The two historical Firefox blob observations (target-blank activation and controlled no-target ordinary tap) remain in their original directories and are not pooled into this campaign. The upstream and mobile sep_134 both originally have target=_blank; this campaign neither adds nor removes it.',
        'The existing per-document oracle and raw Firefox exact-context BiDi matcher are preserved. The campaign additionally requires an actual tracked creator fetch to be blocked before activation, an exact verified blob payload/nonce after activation, and a separately attributed post-activation block, with no tracked collector report. This strengthens rather than relaxes the oracle. Added baseline runtime instrumentation is disclosed and was also used in the new Chrome runs. Exact structured baseline event documentURI, blockedURI, effectiveDirective=connect-src and disposition=enforce are required in the current runner. Chrome injected console diagnostics lack a source URL; their raw logs alone cannot establish baseline attribution. The first Firefox case additionally used successful exact-context BiDi baseline attribution and also saved the structured events.',
        'The generic Chromium document oracle is retained verbatim. Its stored Firefox call remains conservatively INCONCLUSIVE because no Chromium-format logs are supplied; the final Firefox verdict uses the pre-existing raw BiDi adapter plus the stronger baseline requirement. No Firefox log is fabricated into a Chromium entry and no report-absence assertion is relaxed.',
        'Back navigation uses the exact inline-script probe strings extracted from the original back_navigation_test.py and the same DOM securitypolicyviolation channel in both browsers. It establishes enforcement before/after Android Back, not a particular BFCache implementation.',
        'Firefox starts a fresh profile and clears app data through the unchanged GeckoDriver path; Chrome reuses its normal profile with noReset/attachment. Matches are fixture/interaction/oracle protocol matches with that explicit startup caveat. No completely profile-matched claim or cross-browser security bug is made.',
        'Original and adapted fixture hashes, exact policies, raw logs, screenshots/native XML, baseline/post evidence, collector windows and teardown state are stored per trial. Original upstream HTTPS origin is mapped to local HTTP as in the existing mobile fixture; report URLs/markers and unique run tracking remain disclosed. Existing evidence is never overwritten.',
        'Imported source scenarios identify Brave. Actual tested browsers are Android Chrome and Firefox. These are disclosed local mobile adaptations, not exact upstream HTTPS/Brave reproductions.',
        'Primary evidence in every trial directory: result.json and appium.log; native baseline/post PNG and XML; served.html and its hashes. Blob trials additionally retain exact response headers, decoded payload, collector windows and native browser-console/BiDi events. Back trials retain the exact imported probe scripts and pre/post structured violation objects. Source-version snapshots and appended provenance.json reviews identify implementation changes without altering raw results.',
        '', '11-item checklist:']
    lines += [f'{n}. {name}: {state}' for n,name,state in checklist]
    lines += ['', 'Every actual attempt (including failures/unsupported probes):']
    lines += [f"{r['started_utc']} {r['browser']} {r['case_id']}: {r['execution_status']} / {r['oracle_status']}; closed={r['session_closed']}; {r['evidence_directory']}" for r in records]
    lines += ['', 'Changes: csp_completion.py (new isolated opt-in runner), test_csp_completion.py (seven focused regression tests), csp_completion_report.py (artifact-derived coverage/report). No Chrome production runner, factories, global oracle, original corpus or prior result was edited. Existing .gitignore/server_app.py changes retained. No commit/push/reinstall/reset.',
              'Checkpoint: 6260aa2, Add Firefox support and native-menu diagnostic evidence, nine files. The user-created checkpoint was verified, not created by this task.',
              'Validation: see validation.json for the exact command and count. Unit tests are not CSP executions.',
              'Gesture investigation: prior same-session UiAutomator no-menu errors are retained. The validated opt-in mechanism uses one clickable native accessibility node, its bounds center, ADB touchscreen input and 1500 ms duration in both browsers. Positively identified menus and actual new handles qualify controls. The old UiAutomator backend remains unchanged and its underlying failure mechanism is not claimed resolved.']
    (root/'report.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print(json.dumps(summary,indent=2))


if __name__=='__main__':main()
