"""New versioned report only; historical completion artifacts are immutable inputs."""
from pathlib import Path
import csv
from collections import Counter
import hashlib
import json
import re
import sys
from browser_policy_audit import main as audit,write_csv,config_key

def main(root):
    root=Path(root);audit(root);project=Path(__file__).resolve().parent
    inventory=list(csv.DictReader((root/'source_inventory.csv').open(encoding='utf-8-sig')))
    runs=[]
    for p in [*root.glob('chrome_*/result.json'),*root.glob('firefox_*/result.json')]:
        d=json.loads(p.read_text());d['directory']=str(p.parent);runs.append(d)
    trials=[]
    for d in runs:
        for t in d.get('trials',[]):
            trials.append(dict(t,browser=d['browser'],phase=d['phase'],directory=str(Path(d['directory'])/(t['fixture']+'_'+t['method']))))
    def get(browser,fixture,method,oracle=None):
        options=[t for t in trials if t['browser']==browser and t['fixture']==fixture and t['method']==method and t['status']=='OBSERVED' and (oracle is None or t['oracle_status']==oracle)]
        if not options:raise RuntimeError(f'Missing actual evidence: {browser}/{fixture}/{method}/{oracle}')
        # Prefer a real verdict over earlier inconclusive captures; otherwise latest artifact mtime.
        return max(options,key=lambda t:(t['oracle_status']=='CONSISTENT',Path(t['directory'],'result.json').stat().st_mtime))
    paired=[]
    for fixture,method in [('blob','anchor'),('blob','popup'),('javascript','ordinary'),('data3','frame'),('data8','frame'),('blob3','anchor')]:
        c=get('chrome',fixture,method,'CONSISTENT');f=get('firefox',fixture,method,'CONSISTENT')
        assert c['fixture_sha256']==f['fixture_sha256'] and c['policy']==f['policy']
        if fixture=='javascript':assert c.get('policy_delivery')==f.get('policy_delivery')=='meta' and c.get('response_csp_header') is None and f.get('response_csp_header') is None
        if fixture=='blob':assert c['payload_verified'] and f['payload_verified']
        document=lambda v:v.get('loaded_document') or next(x['document'] for x in v['before']['documents'] if x.get('document',{}).get('url')==v['url'])
        cd,fd=document(c),document(f)
        assert cd['outerHeight']>800 and fd['outerHeight']>800,'Final paired selection must use restored full-screen runs'
        paired.append(dict(configuration=fixture+'_'+method,fixture_sha256=c['fixture_sha256'],csp=c['policy'],chrome_evidence=c['directory'],firefox_evidence=f['directory'],chrome_oracle='CONSISTENT',firefox_oracle='CONSISTENT',interaction=method,profile_matched=False,both_full_screen=True,chrome_dimensions=json.dumps({k:cd[k] for k in ['innerWidth','innerHeight','outerWidth','outerHeight']}),firefox_dimensions=json.dumps({k:fd[k] for k in ['innerWidth','innerHeight','outerWidth','outerHeight']})))
    write_csv(root/'paired_configurations.csv',paired)
    window=get('chrome','https','window')
    task_ids=lambda text:sorted(set(re.findall(r'ActivityRecord\{[^\n}]*com\.android\.chrome/[^\n}]* t(\d+)',text)))
    before=task_ids(window['activities_before']);after=task_ids(window['activities_after']);new=sorted(set(after)-set(before));assert new
    window_tokens=lambda text:[line.strip() for line in text.splitlines() if 'Window #' in line and 'com.android.chrome' in line]
    w=dict(device='Pixel 6 phone profile, 1080x2400 at 420 dpi; smallest width 411 dp',reported_android_model='sdk_gphone64_x86_64',avd_name='Pixel_6_API35',
        chrome_version='156.0.8078.79',selected_action=window['selected_label'],before_tasks=before,after_tasks=after,new_tasks=new,
        before_windows=window_tokens(window['windows_before']),after_windows=window_tokens(window['windows_after']),
        evidence=window['directory'],verdict='Genuine separate Chrome Android window verified, not a CSP result.',
        limitation='Positive control used HTTPS; native blob new-window action is absent. Android windows are not desktop OS windows.')
    (root/'windows_summary.json').write_text(json.dumps(w,indent=2))
    window_cases=[]
    specifications=[]
    for case in ['2482_DEPTH1','2486_DEPTH1','2491_DEPTH1','2496_DEPTH1']:
        spec=next(x for x in inventory if x['scenario_id']==case);source=Path(spec['source_json']);raw=json.loads(source.read_text())
        specifications.append(dict(case_id=case,fixture_sha256=spec['fixture_sha256'],csp=spec['exact_csp'],source_json_sha256=sha256(source),actions=raw['useraction']))
    assert len({json.dumps([x['fixture_sha256'],x['csp'],x['actions']],sort_keys=True) for x in specifications})==1
    (root/'native_blob_configuration_equivalence.json').write_text(json.dumps(specifications,indent=2))
    for browser in ['chrome','firefox']:
        menu=get(browser,'blob','menu');assert not menu['requested_action_available'] and menu['native_menu_identified']
        for case in ['2482_DEPTH1','2486_DEPTH1','2491_DEPTH1','2496_DEPTH1']:
            window_cases.append(dict(case_id=case,browser=browser,original_action='Open link in new window',native_status='UNSUPPORTED_NATIVE_ACTION',csp_oracle='UNSUPPORTED',
                reason='Identified blob-link menu lacks native new-window command; no substitute counted as native.',evidence=menu['directory'],scope='One directly probed shared original fixture/policy/selector configuration maps these four source aliases.'))
    write_csv(root/'native_blob_windows.csv',window_cases)
    cm=get('chrome','javascript','menu');fm=get('firefox','javascript','menu');control=get('chrome','javascript','permissive_menu')
    assert cm.get('policy_delivery')==fm.get('policy_delivery')=='meta','Original regression must be tested with meta-only CSP'
    assert cm['requested_action_available'] and any(x.get('document',{}).get('url')=='about:blank#blocked' for x in cm['after']['documents'])
    fcontrol=get('firefox','javascript','permissive_menu')
    assert control['oracle_status']=='CONTROL_NAVIGATION_BLOCKED' and not fm['requested_action_available'] and not fcontrol['requested_action_available']
    retired=dict(scenario_id='regression_javascript_menu',decision='RETIRED_FROM_COMPARABLE_CSP_MATRIX',
        chrome='Native new-tab command exists, but strict and permissive menu routes produce about:blank#blocked. No original JavaScript execution or CSP verdict.',
        firefox='Required native new-tab command absent for javascript: link; unsupported.',
        legacy_assertion='EXPECT_ALERT=True is a bypass-seeking assertion; it is not converted into an ordinary-click pass.',
        chrome_evidence=cm['directory'],chrome_permissive_menu_evidence=control['directory'],firefox_evidence=fm['directory'],firefox_permissive_menu_evidence=fcontrol['directory'])
    write_csv(root/'retired_interactions.csv',[retired])
    for browser in ['chrome','firefox']:get(browser,'javascript','permissive','CONTROL_PASS_NATIVE')
    old=project/'results/firefox/completion_096c297e-a8ed-4a92-ba6e-0c51f8f2e0fa'
    comparisons=[]
    for row in csv.DictReader((old/'comparison.csv').open(encoding='utf-8-sig')):
        if row['chrome_oracle']!='CONSISTENT' or row['firefox_oracle']!='CONSISTENT':continue
        comparisons.append(dict(case_id=row['case_id'],interaction='native Back' if row['case_id']=='regression_back' else 'adapted target=_blank ADB anchor',classification='prior reviewed matched protocol' if row['case_id']=='regression_back' else 'adapted-valid',
            chrome_oracle=row['chrome_oracle'],firefox_oracle=row['firefox_oracle'],chrome_evidence=row['chrome_evidence'],firefox_evidence=row['firefox_evidence'],
            native_original_reproduction=row['case_id']=='regression_back',profile_matched=False,note='Prior reviewed campaign retained; eight blob IDs share one logical configuration. Tracking payloads and startup profiles differ.'))
    for case in ['2482_DEPTH1','2486_DEPTH1','2491_DEPTH1','2496_DEPTH1']:
        for p in paired[:2]:comparisons.append(dict(case_id=case,interaction=p['configuration'],classification='adapted-valid for new-top-level blob CSP inheritance',chrome_oracle=p['chrome_oracle'],firefox_oracle=p['firefox_oracle'],chrome_evidence=p['chrome_evidence'],firefox_evidence=p['firefox_evidence'],native_original_reproduction=False,profile_matched=False,note='Four alias IDs share two directly executed interaction variants; actual native new-window semantics remain unsupported.'))
    for row in window_cases:
        if row['browser']=='chrome':
            f=next(x for x in window_cases if x['case_id']==row['case_id'] and x['browser']=='firefox')
            comparisons.append(dict(case_id=row['case_id'],interaction='original native blob new-window menu',classification='unsupported',chrome_oracle='UNSUPPORTED',firefox_oracle='UNSUPPORTED',chrome_evidence=row['evidence'],firefox_evidence=f['evidence'],native_original_reproduction=False,profile_matched=False,note=row['reason']))
    legacy=[]
    for p in (project/'results/raw').glob('*.json'):
        d=json.loads(p.read_text())
        if d.get('result_origin')=='live_device' and d.get('record_type')!='POSITIVE_CONTROL' and d.get('oracle_status')=='CONSISTENT':legacy.append((p,d))
    alt=project/'results/firefox/alternatives_331a13a9-bc13-450b-8cfe-bc99ad65a419'
    for template,ids in [('100',['1680','1682','1683']),('101',['1684','1686','1687']),('102',['1688','1690','1691'])]:
        ff=next(p.parent/'menu' for p in alt.glob('data_'+template+'*/result.json') if 'menu' in json.loads(p.read_text())['methods'])
        for case in ids:
            matches=[(p,d) for p,d in legacy if d['case_id']==case+'_DEPTH1'];c=max(matches,key=lambda t:t[1].get('timestamp_utc','')) if matches else None
            comparisons.append(dict(case_id=case+'_DEPTH1',interaction='original native data menu action',classification='Firefox unsupported; historical Chrome result retained where available',chrome_oracle='CONSISTENT' if c else 'UNSUPPORTED',firefox_oracle='UNSUPPORTED',chrome_evidence=str(c[0]) if c else '',firefox_evidence=str(ff),native_original_reproduction=False,profile_matched=False,note='Chrome historical local adapted fixture. Historical new-window identity was not independently recorded as Android task/window tokens; current HTTPS control cannot retroactively supply it.'))
    for p in paired[2:]:comparisons.append(dict(case_id='supplemental_'+p['configuration'],interaction=p['interaction'],classification='supplemental; not original BUI reproduction',chrome_oracle=p['chrome_oracle'],firefox_oracle=p['firefox_oracle'],chrome_evidence=p['chrome_evidence'],firefox_evidence=p['firefox_evidence'],native_original_reproduction=False,profile_matched=False,note='Exact source fixture and source policy matched; additional scenario not added to original-ID coverage denominator.'))
    assert not any(x['case_id']=='regression_javascript_menu' for x in comparisons)
    write_csv(root/'comparison.csv',comparisons)
    retained={x['scenario_id'] for x in inventory if x['source_action'] in {'Open link in new tab','Open link in new window','Open link in incognito window'}}|{'regression_back'}
    assert len(retained)==22
    qualified_ids={b:{x['case_id'] for x in comparisons if x['case_id'] in retained and x[b+'_oracle']=='CONSISTENT'} for b in ['chrome','firefox']}
    guard=json.loads((root/'preservation_before.json').read_text());bad=[p for p,h in guard.items() if hashlib.sha256(Path(p).read_bytes()).hexdigest()!=h];assert not bad,bad
    (root/'preservation_after.json').write_text(json.dumps(dict(files_verified=len(guard),changed=bad),indent=2))
    assert all(d['session_closed'] for d in runs if d['status']!='ERROR')
    coverage=json.loads((root/'policy_coverage_summary.json').read_text());unit=json.loads((root/'unit_validation.json').read_text())
    stats=dict(sessions_attempted=len(runs),sessions_closed=sum(d['session_closed'] for d in runs),session_startup_errors=sum(d['status']=='ERROR' for d in runs),
        interaction_attempts=len(trials),statuses=dict(Counter(t['status'] for t in trials)),oracle_statuses=dict(Counter(t['oracle_status'] for t in trials)),
        current_paired_valid_configurations=len(paired),current_paired_csp_observations=2*len(paired),selected_comparable_configurations_including_prior_back=len(paired)+1,comparison_rows=len(comparisons),
        original_catalogue=42,source_configuration_count=coverage['distinct_imported_fixture_policy_source_action_configs'],prior_mobile_candidates=23,retired_original_regressions=1,
        retained_mobile_candidate_ids=22,original_imported_bui_reproductions_firefox=0,adapted_blob_alias_ids=12,unchanged_standalone_back_regression=1,
        original_or_adapted_security_result_ids=len(qualified_ids['firefox']),alias_id_security_coverage_percent=round(len(qualified_ids['firefox'])/len(retained)*100,2),
        chrome_original_or_adapted_security_result_ids=len(qualified_ids['chrome']),chrome_alias_id_security_coverage_percent=round(len(qualified_ids['chrome'])/len(retained)*100,2),
        note='Alias-ID percentages describe security-property results in retained local mobile inventory, not independent configurations or unchanged native reproductions. Supplemental cases do not increase these numerators.',
        unit_tests=unit['tests'],full_mobile_suite_rerun=False,old_completion_reports_updated=False)
    (root/'summary.json').write_text(json.dumps(stats,indent=2))
    research='''Firefox desktop versus Android: four separate questions
The BUIzz paper evaluated Windows Chrome 138 and Firefox 139, lists desktop new-tab/window interactions, and reports Firefox CSP enforcement plus top-level local-scheme restrictions in section 5.3. Menu availability does not establish that a data document loaded. Paper scope: 500 HTML files x 21 XSS headers; 5 sandbox pages; 9 framing-control pages; 80,651 total CSP scenarios for each Chrome and Firefox.
Paper: https://websec-lab.github.io/papers/usenixsecurity26-jung.pdf
Version-relevant source is pinned to FIREFOX_161_0_RELEASE, commit 9c70d5d48c866afc2e581d6b7ff6de98a1371d99; downloaded source hashes and tag API response are in research/. Installed Android Firefox is 161.0. This is release-source correspondence, not an independently reproduced APK build.
1. Desktop frontend: ContextMenuChild._isLinkSaveable excludes mailto/tel/javascript/news/snews, but does not exclude data/blob. nsContextMenu.initOpenItems uses that eligibility for new tab/window. Its link-opening parameters preserve the source principal and policy container. Therefore a native menu action need not acquire the address bar's privileged navigation initiator. This is source-derived eligibility, not a live desktop observation.
2. Android frontend: ContextMenuCandidate.createOpenInNewTabCandidate requires isHttpLink, whose helper checks an http prefix. Private-tab eligibility also requires this helper. This frontend rule excludes data/blob/javascript before tab navigation is attempted, matching the native Android evidence.
3. Common Gecko security: nsContentSecurityManager.AllowTopLevelNavigationToDataURI checks top-level document requests, URI type and triggering principal. HTML data navigation from content/null principals is blocked; explicit URL-bar/system-principal nonredirect navigation has an exception. The release's security.data_uri.block_toplevel_data_uri_navigations preference defaults true. No Android-only branch in this check establishes a different CSP rule. Frame loading and top-level loading are different paths.
4. CSP: a navigation blocked before document execution does not supply a post-navigation CSP verdict. Loaded data iframes retain CSP despite opaque origin; parser-inline blocking is observed. Loaded blobs retain CSP, with original nonce-script fetches blocked by connect-src. Address-bar data loading from the earlier investigation lacks the creator CSP and is not an equivalent webpage/menu experiment.
Primary source links (immutable commit):
https://github.com/mozilla-firefox/firefox/blob/9c70d5d48c866afc2e581d6b7ff6de98a1371d99/mobile/android/android-components/components/feature/contextmenu/src/main/java/mozilla/components/feature/contextmenu/ContextMenuCandidate.kt
https://github.com/mozilla-firefox/firefox/blob/9c70d5d48c866afc2e581d6b7ff6de98a1371d99/browser/actors/ContextMenuChild.sys.mjs
https://github.com/mozilla-firefox/firefox/blob/9c70d5d48c866afc2e581d6b7ff6de98a1371d99/browser/base/content/nsContextMenu.sys.mjs
https://github.com/mozilla-firefox/firefox/blob/9c70d5d48c866afc2e581d6b7ff6de98a1371d99/dom/security/nsContentSecurityManager.cpp
Desktop experiment: not executed. No desktop Firefox executable was found in the standard system/user installation paths, and no existing desktop automation packages were present. No desktop browser/system installation was performed. This source comparison must not be described as an experimental desktop-versus-Android reproduction.
'''
    (root/'firefox_desktop_android.txt').write_text(research,encoding='utf-8')
    report=f'''Final targeted Chrome/Firefox comparison — 2026-12-01, version 1
Status: results and isolated code are ready for review. Earlier reports/evidence remain unchanged. No commit/push; full mobile suite not rerun.

Windows: active AVD Pixel_6_API35 uses a Pixel 6 hardware profile, while Android reports model sdk_gphone64_x86_64. It is a PHONE configuration (1080x2400, 420 dpi, sw411dp, Android 15). Chrome 156.0.8078.79 exposed Open in new window on HTTPS and created an independently identified native Chrome window: tasks {before} -> {after}; new task(s) {new}, distinct Android application-window token. This was not a tab substitute. The captured normal-phone main menu offered neither New window nor Manage windows. Do not infer lack of phone window support from Google's tablet-focused documentation.
Google documentation: https://support.google.com/chrome/answer/2391819?co=GENIE.Platform%3DAndroid&hl=en
Blob native-window result: identified Chrome and Firefox blob menus lack the required new-window command. All four IDs 2482/2486/2491/2496 remain unsupported as native new-window experiments. A genuine HTTPS window cannot supply a blob CSP verdict. See native_blob_windows.csv and windows_summary.json.
Tablet: existing AVDs were phone profiles. A separate workspace-owned tablet AVD was safely created from the installed Android 15 image, but failed to complete boot (activity/package services unavailable). Its boot/config/logcat evidence is retained, and only that new emulator was stopped. The existing phone AVD was not reset/replaced. A usable tablet experiment was not completed; it was unnecessary to demonstrate this phone's actual separate-window support.

Paired adaptations: both browsers yielded CONSISTENT for original sep_134 target=_blank ADB anchor and synchronous real-user window.open with identical popup features, source HTML and CSP. Exact nonce payload verified; its fetch produced an attributed connect-src block, with positive creator enforcement. Both adaptations created a tab and no additional Android Chrome/Firefox task/window. Popup requests are not native separate-window actions; opener differences are recorded. Four new-window source IDs map to the same fixture/policy/action configuration, not four independent new results.

JavaScript decision: retire regression_javascript_menu from the comparable CSP matrix; preserve its fixture, legacy EXPECT_ALERT=True and all evidence. Chrome's menu command exists, but strict and permissive menu routes both yield about:blank#blocked. Firefox does not offer the command. No original menu CSP verdict is manufactured. Ordinary native activation is a separate supplemental scenario: both browsers block it with actual CSP diagnostics, and both permissive ordinary-click controls display the exact alert. Native XML/screenshots establish allowed execution without relying on Firefox's unreliable WebDriver alert endpoint. See retired_interactions.csv.

Policy expansion: three matched source-backed configurations passed in both browsers: sep_100 + source header 3 in a named iframe; sep_100 + source header 8 in a named iframe; sep_136 + header 3 through original target=_blank anchor. These add script-src-elem nonce enforcement and precedence over permissive script-src, and nonce-free blob-script blocking. They are supplemental/adapted cases; no original data top-level BUI coverage is gained. Provenance points to exact URLs in original need-mouse lists, with unchanged fixture bytes and exact CSP headers. No invented policies.
Parser controls: strict-dynamic runtime-appended-script behavior is not used to infer absence of CSP. Supplemental verdicts require exact original payload, an attributed original parser-script CSP block before probes, and nonce/no-nonce parser-inserted controls before and after activation. Early captures using unsuitable dynamic controls remain INCONCLUSIVE. The original connect-src oracle and global oracle are unchanged.

Coverage and denominators:
42 imported IDs correspond to {coverage['distinct_imported_fixture_policy_source_action_configs']} distinct original fixture/policy/source-action configurations, not 42 independent configurations. Manifest entries remain 608, including 500 HTML source files; neither count is an executed-test count.
Retiring one JavaScript menu regression leaves 22 local mobile candidate IDs. Firefox: twelve blob aliases have adapted security-property results, plus one unchanged standalone Back regression: {stats['original_or_adapted_security_result_ids']}/22 = {stats['alias_id_security_coverage_percent']}%. Chrome: those aliases/Back plus six historical data-menu CSP observations yield {stats['chrome_original_or_adapted_security_result_ids']}/22 = {stats['chrome_alias_id_security_coverage_percent']}%. These are alias-ID security-property counts, NOT independent configurations or unchanged BUI reproduction coverage; nine original data interactions remain unsupported in Firefox. Historical Chrome data-window identity was not separately verified at execution time. Supplemental scenarios are outside that denominator.
Current final selection: {len(paired)} directly matched successful CSP configurations, {2*len(paired)} browser CSP observations; adding the prior Back pair gives {len(paired)+1} comparable logical configurations. The complete scoped evidence also includes {coverage['matched_fixture_policy_activation_configs']} matched fixture/policy/delivery/activation configurations, including an earlier JavaScript header-plus-meta diagnostic variant that is not in the final comparable selection. See concrete-variant counts for tracking/marker differences. No completely profile-matched claim: Chrome reused a normal persisted profile; Firefox used its factory's fresh automation profile.
{coverage['distinct_executed_policy_strings']} distinct enforcement policy strings appear across scoped evidence, but only {coverage['matching_original_21_policies']}/21 = {coverage['matching_original_21_percent']}% match the original header list. That means selected fixtures under those headers, not the full 500-page cross-product. The imported source scenario JSON's connect-src-none policy and the local standalone script-src-none regression lie outside those 21 header-list strings; neither was invented for this expansion. There is zero CSP sandbox, frame-ancestors, or hash-restriction coverage. iframe loading is not framing-control-policy coverage. unsafe-eval, strict-dynamic transitive trust and unrelated directive presence must not be called exercised without dedicated assertions.
Policy delivery is also recorded: {coverage['distinct_policy_string_and_delivery_configs']} policy-string/delivery combinations were observed. Meta-only and header-plus-meta setups are not collapsed into the same fixture/policy/activation configuration.
The {coverage['corpus_html_file_count']} source HTML files contain {coverage['distinct_corpus_html_hashes']} distinct byte hashes. The nominal 500 x 21 cross-product contains {coverage['nominal_source_fixture_id_header_cells']} filename/header cells, or {coverage['available_source_fixture_header_cells']} distinct fixture-hash/header cells after content deduplication. Only {coverage['source_fixture_header_cells_with_verdict']} such source cells have valid CSP observations ({coverage['selected_source_cell_percent']}% of that deduplicated local grid), through the disclosed adapted/supplemental activations. This is selected-cell coverage, not full policy or original BUI-scenario reproduction.
The paper's 80,651 CSP scenarios per browser were not reproduced. The local imported-ID denominator is not interchangeable with that generated Windows scenario count.

Execution accounting: {json.dumps(stats,sort_keys=True)}
Host validation: {unit['tests']} tests passed. Exact command: {unit['command']}. Environment: PYTHONPATH={unit['environment']['PYTHONPATH']}. These are unit/server/CLI tests, not browser experiments. Initial UiAutomator startup failure, CSS-locator repair, incorrect-current-tab log collection, and unsuitable dynamic controls are preserved as errors/inconclusive attempts, never successes. One synthetic unit-result record and unvalidated pre-browser historical records are excluded from live CSP coverage; permissive controls are excluded from enforcement counts.
Delayed Firefox tab creation was handled with bounded additional-handle and exact-ready-document waits, followed by targeted retries only. The genuine-window control left Chrome split-screen; the owned empty test window was closed with native Android Back, preserving the original window/tabs. Final paired CSP selections use the subsequent full-screen Chrome observations; earlier split-screen captures remain separate evidence. Actual per-browser dimensions are recorded in paired_configurations.csv. Chrome's persisted normal profile and Firefox's fresh automation profile remain an explicit startup difference.
Fixture-fidelity correction: the temporary server initially added a duplicate CSP response header to the original meta-only JavaScript fixture. Those earlier header-plus-meta observations are retained and labeled separately. Final strict native-menu and ordinary-click JavaScript observations in BOTH browsers serve the exact original HTML with NO CSP response header, matching the original policy delivery. Earlier permissive copies were already meta-only. No legacy fixture or global oracle was changed.

Evidence: comparison.csv (updated aligned results, retired JavaScript menu excluded); paired_configurations.csv; policy_coverage.csv (per-observation exact policy/hash/directive/activation/classification); source_inventory.csv; available_policies.csv; firefox_desktop_android.txt; unit_validation.json; preservation_after.json. Per-session folders retain screenshots, native UI XML, raw logs, capabilities, exact served bytes, response headers, Android activity/window dumps, parser controls and executed runner source snapshots.
Scope caveats: original HTTPS creator origins are mapped to the existing emulator-host HTTP pattern; exact report URL is preserved in these new fixtures. Profiles differ as above. Current logs are real Chrome console versus real Firefox BiDi, with no log-format fabrication. Raw unsupported actions and controls supply no CSP-success verdict. Source/policy matrices distinguish repeated aliases and unsupported evidence from genuine configurations. The global oracle, browser factories, original fixtures, existing custom GeckoDriver and Appium authorization were preserved. {len(guard)} guarded files verified unchanged.
'''
    (root/'report_detailed.txt').write_text(report,encoding='utf-8')
    short=f'''Final focused Chrome/Firefox results — 2026-12-01, version 1
Evidence directory: {root}
Verified test environment: Android 15 / API 35; Chrome 156.0.8078.79; Firefox 161.0. Windows is the automation host. Existing custom GeckoDriver 0.37.1 and Appium authorization were preserved.

Chrome windows: the Pixel_6_API35 AVD has a Pixel 6 phone profile; Android reports sdk_gphone64_x86_64, 1080x2400 at 420 dpi, sw411dp. Native HTTPS Open in new window created a separate Chrome Android window: task 225 alongside task 186, with a distinct application-window token. The captured normal-phone main menu had neither New window nor Manage windows. This phone supports genuine browser windows despite tablet-focused documentation. Blob menus in both browsers lack the required native new-window command, so 2482/2486/2491/2496 remain unsupported as original native-window cases. No tab or API popup is counted as a native window.

Final matched CSP selection: 6 configurations x 2 browsers = 12 selected CSP observations, all CONSISTENT. These are original sep_134 target=_blank anchor; the same fixture's synchronous user-activated window.open; sep_100/header 3/iframe; sep_100/header 8/iframe; sep_136/header 3/target=_blank; and the separate ordinary JavaScript-link activation. Nonce payloads, policies, original-interaction CSP diagnostics and applicable parser controls were verified. Three supplemental source-backed configurations add policy diversity. Adding the prior Back pair gives 7 comparable logical configurations. Four blob-window IDs share one executable source configuration; repeated IDs are not independent experiments.

JavaScript menu: retired from comparison.csv and retained in retired_interactions.csv. Chrome offers the action but strict and permissive routes produce about:blank#blocked. Firefox offers no new-tab command for the link. No original-menu CSP verdict is claimed. The separate ordinary-activation test blocks under the original META-ONLY policy in both browsers; permissive ordinary-click controls display the expected alert. Final strict runs add no CSP response header. Earlier duplicate-header diagnostics remain labeled separately.

Coverage | Actual count
Imported scenario IDs / distinct original fixture-policy-action configurations | 42 / 24
Imported HTML files / distinct byte contents | 500 / 482
Distinct enforcement policy strings / policy-string-and-delivery combinations observed | {coverage['distinct_executed_policy_strings']} / {coverage['distinct_policy_string_and_delivery_configs']}
Original header-list strings exercised on selected fixtures | {coverage['matching_original_21_policies']}/21 = {coverage['matching_original_21_percent']}%, in BOTH browsers
Source fixture-hash/header cells with CSP evidence | {coverage['source_fixture_header_cells_with_verdict']}/{coverage['available_source_fixture_header_cells']} = {coverage['selected_source_cell_percent']}%
CSP sandbox / frame-ancestors / hash restrictions exercised | 0 / 0 / 0
Retained mobile alias IDs with original-or-adapted security results, Firefox | {stats['original_or_adapted_security_result_ids']}/22 = {stats['alias_id_security_coverage_percent']}%
Retained mobile alias IDs with original-or-adapted security results, Chrome | {stats['chrome_original_or_adapted_security_result_ids']}/22 = {stats['chrome_alias_id_security_coverage_percent']}%

Those ID percentages include valid adaptations and historical Chrome data observations; they are not unchanged native reproductions or independent configuration counts. Supplemental scenarios do not enlarge that denominator. The manifest's 608 entries are provenance files, not 608 tests. The nominal 500 x 21 grid has 10,500 filename/header cells; byte deduplication yields 10,122 distinct hash/header cells. Testing selected cells does not reproduce the paper's 80,651 generated CSP scenarios per browser. Iframe loading is not frame-ancestors coverage. Directive presence is not evidence that every keyword or mechanism was exercised.

Firefox desktop versus Android: release 161 source is pinned to commit 9c70d5d48c866afc2e581d6b7ff6de98a1371d99. Android's frontend requires HTTP(S) for its built-in new-tab candidate; desktop eligibility differs. Gecko separately restricts webpage-initiated top-level HTML data navigation. A visible desktop command does not imply navigation success or a post-navigation CSP verdict. See firefox_desktop_android.txt for the paper, primary-source links and four-stage explanation. No live desktop comparison was performed: no existing Firefox executable/desktop automation setup was found. The separate tablet AVD failed to finish boot and was stopped; no tablet results are claimed.

Accounting: {stats['interaction_attempts']} focused interaction attempts, including {stats['statuses'].get('ERROR',0)} errors; {stats['session_startup_errors']} additional session-startup failure. There are {stats['oracle_statuses'].get('CONSISTENT',0)} raw CONSISTENT observations including repeats, from which the 12 final matched observations were selected. Original failures, early captures and controls remain preserved. Full mobile suite not rerun. Final selections use full-screen layout; Chrome retains its normal profile while Firefox uses its factory's fresh profile, so there is no fully profile-matched claim. Existing HTTPS origins are locally mapped to HTTP. Historical Chrome data-window identity was not independently recorded and is not supplied retroactively by the new HTTPS window control.

Host validation: {unit['tests']} tests passed, separately from browser experiments.
PYTHONPATH={unit['environment']['PYTHONPATH']}
Command: {unit['command']}
Exact logs and counts: unit_validation.json and its raw_evidence folder.

Review: report_detailed.txt explains capture corrections and all caveats. comparison.csv contains the updated aligned matrix; paired_configurations.csv identifies the six final pairs; policy_coverage.csv records exact policies, delivery, hashes, directives, nonce/hash flags, versions, interactions, classifications and configuration IDs. available_policies.csv and source_inventory.csv preserve the denominators. Native window proof is in windows_summary.json and native_blob_windows.csv. All {len(guard)} guarded files verified unchanged; no original fixtures, global oracle, factories, working driver, earlier report or raw evidence changed. No commit or push. Results and isolated code are ready for review.
'''
    (root/'report.txt').write_text(short,encoding='utf-8')
    for source in [Path(__file__),project/'browser_final.py',project/'browser_policy_audit.py']:(root/source.name).write_bytes(source.read_bytes())
    hashes={str(p.relative_to(root)):sha256(p) for p in root.rglob('*') if p.is_file() and p.name!='artifact_hashes.json'}
    (root/'artifact_hashes.json').write_text(json.dumps(hashes,indent=2));print(root/'report.txt');print(json.dumps(stats,indent=2))

def sha256(p):return hashlib.sha256(p.read_bytes()).hexdigest()
if __name__=='__main__':main(sys.argv[1])
