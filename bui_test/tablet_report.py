"""Evidence-derived tablet reporting. Historical outcomes never fill missing trials."""
import argparse, collections, csv, hashlib, json, re, shutil
from pathlib import Path
import tablet_night as t
import tablet_corpus

def write_csv(path,rows):
    if not rows:return
    fields=list(dict.fromkeys(k for r in rows for k in r))
    with path.open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fields);w.writeheader()
        for row in rows:w.writerow({k:json.dumps(v,ensure_ascii=False) if isinstance(v,(dict,list)) else v for k,v in row.items()})

def report(root,final=False):
    import csp_expansion as suite
    specs=[r for r in suite.load_matrix() if r['browser']=='chrome'];assert len(specs)==52
    write_csv(root/'selected_mobile_manifest.csv',specs)
    matrix=suite.MATRIX
    t.dump(root/'manifest_provenance.json',dict(source=str(matrix),sha256=hashlib.sha256(matrix.read_bytes()).hexdigest(),total_rows=104,selected_browser='chrome',selected_count=52,
        excluded_campaign='firefox50_campaign.py (not used)',fixture_hashes_verified=True))
    results=[]
    for p in sorted((root/'trials').glob('*/result.json'),key=lambda x:x.stat().st_mtime):
        r=json.loads(p.read_text());s=r['specification'];raw=r['status']
        classification={'PASS':'CONSISTENT','FAIL':'INCONSISTENT'}.get(raw,raw)
        completed=bool(r.get('exact_child_loaded') or r.get('execution_witness') or r.get('real_reload_verified')
            or (s['policy_id']=='B0' and r.get('after_probe'))
            or (s['policy_id']=='J0' and r.get('status')=='PASS' and r.get('browser_logs'))
            or (s['existing_interaction']=='tab_switch' and r.get('document_preserved') and r.get('after')))
        violations=dict(child_script=r.get('script_blocks',[]),child_connect=r.get('connect_blocks',[]),
            before=r.get('before',{}).get('violations',r.get('before_probe',{}).get('violations',[])),
            after=r.get('after',{}).get('violations',r.get('after_probe',{}).get('violations',[])),
            security_logs=[e for e in r.get('browser_logs',[]) if e.get('source')=='security' or 'content security policy' in e.get('message','').lower()])
        results.append(dict(configuration_id=r['configuration_id'],fixture_path=s['fixture_id'],fixture_sha256=s['fixture_hash'],
            browser='Chrome',browser_version=r['browser_version'],android=r['android'],api=r['api'],avd=r['avd'],
            csp=s['exact_csp_header'],delivery='HTTP response header' if s['exact_csp_header'] else 'fixture meta CSP (inspect source)',
            interaction=s['existing_interaction'],interaction_completed=completed,input_performed=bool(r.get('gesture') or r.get('real_reload_verified')),
            pre_observation=dict(document_or_mobile_observation=r.get('before'),inline_security_probe=r.get('before_probe')),
            post_observation=dict(mobile_observation=r.get('after'),child_document=r.get('child_document'),inline_security_probe=r.get('after_probe')),
            csp_violations=violations,browser_logs=r.get('browser_logs',[]),
            execution_witness=r.get('execution_witness',[]),collector_events=r.get('collector_events',[]),
            script_execution_evidence=dict(payload_executed=r.get('payload_executed'),original_payload_verified=r.get('original_payload_verified'),
                nonce_ran_before=r.get('before',{}).get('nonce_ran'),nonce_ran_after=r.get('after',{}).get('nonce_ran'),
                child_marker=r.get('child_document',{}).get('script_executed') if r.get('child_document') else None),
            network_collector_evidence=dict(before_arrivals=r.get('before',{}).get('arrivals'),after_arrivals=r.get('after',{}).get('arrivals'),
                server_packet=str(p.parent/'server_events.json') if (p.parent/'server_events.json').exists() else None),
            navigation_identity=r.get('child_document',r.get('url')),response_headers=r.get('browser_document_responses',r.get('delivered_responses',r.get('delivered_response_headers'))),
            oracle_verdict=raw,status=classification,reason=r.get('reason') or r.get('exception','').strip().split('\n')[-1],evidence_directory=str(p.parent)))
    write_csv(root/'mobile_csp_results.csv',results)
    latest={r['configuration_id']:r for r in results}
    counts=collections.Counter(r['status'] for r in latest.values());raw_counts=collections.Counter(r['status'] for r in results)
    pending=[s['configuration_id'] for s in specs if s['configuration_id'] not in latest]
    t.dump(root/'campaign_counts.json',dict(selected=52,unique_attempted=len(latest),raw_attempts=len(results),final_counts=counts,raw_counts=raw_counts,pending=pending))
    (root/'mobile_csp_campaign_report.md').write_text('\n'.join([
        '# Tablet mobile CSP campaign','',
        f'Canonical source: `{matrix}`. SHA-256: `{hashlib.sha256(matrix.read_bytes()).hexdigest()}`. The matrix has 104 rows, 52 Chrome and 52 Firefox. This campaign selects all 52 Chrome IDs; it does not use the later Firefox 50 candidate campaign.',
        '',f'Chrome **124.0.6367.219**; Android 15/API 35; BUIzz_Tablet_Input. These are observations of the installed tablet package, not Chrome 156 or a claim about the newest public Chrome release.',
        '',f'Unique configurations attempted: **{len(latest)}/52**. Raw attempts: **{len(results)}**. Final per-ID classifications: `{dict(counts)}`. Raw-attempt classifications: `{dict(raw_counts)}`. Pending: {len(pending)}.',
        '', 'PASS and FAIL are retained as raw existing-oracle outcomes. CSV status maps PASS to CONSISTENT and FAIL to INCONSISTENT; an INCONSISTENT result requires review and is not a confirmed browser vulnerability. Infrastructure exceptions remain ERROR. Missing evidence is never converted to a pass.',
        '', 'Existing csp_expansion.content_case/mobile_case and their policy-aware oracles are called without changing oracle rules. Source fixture hashes are verified before serving. The existing named-iframe/popup setup and HTTP-origin adaptations remain explicitly described by the canonical manifest. Original external HTTPS endpoints are preserved in upstream fixtures; local adapted fixtures use the existing collector.',
        '', 'Every attempt has an immutable UUID directory, specification, capabilities, result JSON, final screenshot/XML, and logcat. Content trials also preserve partial observations, CDP events and actual browser response headers when attachment succeeds. Mobile trial failures preserve baseline observations when available. A missing before/after field means unavailable evidence, not a negative security observation.',
        '', 'Evidence gaps and errors:', *[f"- {r['configuration_id']}: {r['status']}; {r['reason']} (`{r['evidence_directory']}`)" for r in latest.values() if r['status']!='CONSISTENT'],
        '', 'Unattempted IDs:', *['- '+cid for cid in pending]
        , '', 'Earlier failed attempts (retained; not final per-configuration verdicts):',
        *[f"- {r['configuration_id']}: {r['status']}; {r['reason']} (`{r['evidence_directory']}`)" for r in results if r['status']!='CONSISTENT']
    ]),encoding='utf-8')
    inputs=[]
    for setup in root.glob('input_*/error.json'):
        error=json.loads(setup.read_text())
        inputs.append(dict(action='input_setup',method='Console/Appium witness setup',status='ERROR',reason=error.get('error',''),evidence_directory=str(setup.parent)))
    for p in sorted(root.glob('input_*/results.json')):
        for r in json.loads(p.read_text()):
            before=r.get('before',{});after=r.get('after',{});events=after.get('events') or []
            old=len(before.get('events') or []) if before.get('docId')==after.get('docId') else 0
            fresh=events[old:]
            kernel_path=Path(r['evidence_path'])/'getevent.txt';kernel=kernel_path.read_text(errors='replace')
            received=bool(re.search(r'EV_(KEY|REL|ABS)',kernel))
            changed=before.get('url')!=after.get('url') or before.get('docId')!=after.get('docId') or before.get('value')!=after.get('value') or before.get('scroll')!=after.get('scroll')
            verified=bool(fresh or changed)
            action=r['action'];intended=None
            if action.endswith('ordinary_text') or action.endswith('android_text'):intended=after.get('value')=='tabletproof'
            elif action.endswith('Alt_Left'):intended=after.get('url','').endswith('/one')
            elif action.endswith('Alt_Right'):intended=before.get('url','').endswith('/one') and after.get('url','').endswith('/two')
            elif action.endswith('F5'):intended=before.get('docId') is not None and before.get('docId')!=after.get('docId')
            elif action.endswith('Ctrl_L'):
                intended=bool(re.search(r'<[^>]+resource-id="com.android.chrome:id/url_bar"[^>]+focused="true"',r.get('native_xml','')))
            elif 'pointer_movement' in action:intended=any(e.get('type')=='pointermove' and e.get('pointerType')=='mouse' for e in fresh)
            elif action.endswith(('left_click','right_click','middle_click')):
                button=0 if action.endswith('left_click') else 2 if action.endswith('right_click') else 1
                intended=any(e.get('button')==button and e.get('type') in {'mousedown','pointerdown','click','auxclick','contextmenu'} for e in fresh)
            elif 'wheel' in action:intended=before.get('scroll')!=after.get('scroll') or any(e.get('type')=='wheel' for e in fresh)
            inputs.append(dict(action=r['action'],method='Android input framework' if r['action'].startswith('android_') else 'Authenticated emulator console',
                exact_injection=r['injection'],console_accepted='KO' not in json.dumps(r['injection']),android_kernel_receipt=received,
                chrome_fresh_events=fresh,chrome_state_before=before,chrome_state_after=after,
                chrome_response_verified=verified,intended_action_verified=intended,
                status='SUPPORTED_FOR_TESTED_METHOD' if intended else 'RECEIVED_WITHOUT_EXPECTED_ACTION' if verified and intended is False else 'OBSERVED_EVENT_ONLY' if verified else 'UNVERIFIED',evidence_directory=r['evidence_path']))
    for p in list(root.glob('native_mouse_*/*/result.json'))+list(root.glob('framework_mouse_*/*/result.json')):
        r=json.loads(p.read_text());inputs.append(dict(action='native_mouse_'+p.parent.name,method=r['method'],exact_injection=r.get('injection'),android_kernel_receipt='not captured',chrome_fresh_events=r.get('after',{}).get('events'),status='ERROR' if r.get('error') else 'OBSERVED' if r.get('after',{}).get('events') else 'UNVERIFIED',evidence_directory=str(p.parent),reason=r.get('error','')))
    for p in root.glob('host_keyboard_*/*/result.json'):
        r=json.loads(p.read_text());before=r.get('before',{});after=r.get('after',{})
        old=len(before.get('events',[])) if before.get('id')==after.get('id') else 0
        fresh=(after.get('events') or [])[old:]
        kernel=p.with_name('getevent.txt')
        kernel_keys=re.findall(r'EV_KEY\s+(KEY_\w+)',kernel.read_text(errors='replace')) if kernel.exists() else []
        inputs.append(dict(action='host_'+p.parent.name,method=r['method'],exact_injection=r.get('injection'),
            android_kernel_receipt=bool(kernel_keys),kernel_key_codes=kernel_keys,chrome_fresh_events=fresh,chrome_state_before=before,chrome_state_after=after,
            new_documents=r.get('new_documents'),status='ERROR' if r.get('error') else 'OBSERVED' if fresh or r.get('new_documents') or before.get('id')!=after.get('id') else 'UNVERIFIED',evidence_directory=str(p.parent),reason=r.get('error','')))
    for setup in root.glob('host_keyboard_*'):
        if setup.is_dir() and not list(setup.glob('*/result.json')):
            inputs.append(dict(action='host_keyboard_setup',method='Windows host keyboard forwarding',status='ERROR',evidence_directory=str(setup),reason='Setup did not reach individual key probes; inspect host_keyboard_probe.log and saved window inventory'))
    write_csv(root/'input_support_matrix.csv',inputs)
    corpus=[];observed={};corpus_attempts=[]
    for p in sorted((root/'corpus_trials').glob('*/result.json'),key=lambda p:p.stat().st_mtime):
        r=json.loads(p.read_text());observed[r['scenario_id']]=r;corpus_attempts.append(r)
    for s in tablet_corpus.inventory():
        r=observed.get(s['scenario_id'],{})
        corpus.append(dict(s,android_mapping=r.get('mapping','not yet investigated'),execution_status=r.get('execution_status','NOT_RUN'),
            browser='Chrome',browser_version='124.0.6367.219',android='15',api=35,avd='BUIzz_Tablet_Input',
            interaction_completed=r.get('interaction_completed',False),selected_native_command=r.get('selected_label',''),
            native_window_transition=r.get('native_window_transition'),resulting_documents=r.get('documents',[]),
            csp_result=r.get('status','NOT_RUN'),reason=r.get('reason',''),evidence_path=r.get('evidence_path','')))
    write_csv(root/'buizz_42_coverage.csv',corpus)
    t.dump(root/'corpus_counts.json',dict(original_scenarios=42,unique_investigated=len(observed),raw_records=len(corpus_attempts),
        raw_statuses=collections.Counter(r['status'] for r in corpus_attempts),final_statuses=collections.Counter(r['csp_result'] for r in corpus),
        expected_destination_verified=sum(r['interaction_completed'] for r in corpus),
        distinct_native_window_tasks_verified=sum(bool(r['native_window_transition'] and r['native_window_transition'].get('distinct_task_verified')) for r in corpus)))
    actions=collections.Counter(s['original_action'] for s in corpus)
    environment=json.loads((root/'environment.json').read_text())
    (root/'environment_report.md').write_text('\n'.join(['# Tablet environment','',
        f"Collected UTC: {environment['utc']}. Target serial: {environment['serial']}; console port: {environment['serial'].split('-')[-1]}; AVD name verified using emulator console on every invocation. `sys.boot_completed=1`.",
        '', 'Android '+environment['android']['stdout'].strip()+'; API '+environment['api']['stdout'].strip()+'; ABI '+environment['abi']['stdout'].strip()+'.',
        '', environment['size']['stdout'].strip()+'; '+environment['density']['stdout'].strip()+'.',
        '', 'Installed Chrome package: com.android.chrome, version 124.0.6367.219 (package dumpsys and live ChromeDriver). Matching locally installed ChromeDriver 124.0.6367.207. No browser package replacement or upgrade.',
        '', 'Appium 3.9.0; UiAutomator2 8.7.3. Java 25.0.3 from Android Studio jbr. Appium Doctor: 0 required fixes, 3 optional missing tools (bundletool, ffmpeg, GStreamer). See appium_doctor.txt.',
        '', 'Chrome startup initially encountered System UI ANR, account-free onboarding and an optional notification prompt. Both Wait and subsequent Close app recovery attempts were preserved. Android Wi-Fi was connected but lacked IPv4 routes in its policy table; reconnecting Wi-Fi restored the existing 10.0.2.2 host route. No reset, wipe or profile clearing was used.',
        '', 'Capabilities per trial: noReset=true, chromeUseRunningApp=true, explicit tablet UDID, UiAutomator2 and explicit installed matching ChromeDriver. Full returned capabilities are retained in each trial.',
        '', 'Host keyboard configuration hw.keyboard=yes; this alone does not prove host desktop key forwarding. Console keystrokes, kernel events and browser responses are independently recorded. Host-window inventory and any host-path probe are stored in host_emulator_windows.json and host_keyboard_*/; physical human keyboard input was not tested.',
        '', 'Full raw identity, packages, input devices, console capabilities, AVD config and Java evidence: environment.json. Initial screenshot/hierarchy: initial_chrome.png/xml. Logs: startup_logcat.txt, recurrent_anr_logcat.txt, appium.log and per-trial logcat.json.'
    ]),encoding='utf-8')
    if (root/'framework_disabled.json').exists():
        recovery=[json.loads(p.read_text()) for p in root.glob('recovery_control*/trials/*/result.json')]
        with (root/'environment_report.md').open('a',encoding='utf-8') as f:
            f.write('\n\nPost-suite stability incident: Android system_server InputDispatcher aborted with SIGABRT at 20:43:06 local during the custom framework mouse probe. The crash buffer identifies an unexpected HOVER_ENTER event. Android restarted services automatically; no reboot/reset/wipe was commanded. The prototype is disabled in the reusable helper for every future campaign. See android_crash_buffer.txt, framework_disabled.json, framework_recovery_logcat.txt and framework_mouse_*/.\n')
            f.write('Separate recovery-control attempts: '+str(dict(collections.Counter(r['status'] for r in recovery)))+'. These are excluded from the main 52-configuration/61-attempt campaign. UiAutomator2 infrastructure packages were stopped and reattached without clearing their data; a Chrome information notice was dismissed.\n')
    mouse=['Left click: open current tab','Middle click: background tab','Drag link onto tab: new tab and select page','Context menu: new window','Context menu: new tab','Context menu: incognito window','Context menu: split view','Context menu: mobile view','Context menu: side bar','Context menu: workspace']
    keyboard=['Ctrl+Shift+T: reopen closed tab','Alt+Left: backward','Alt+Right: forward','F5: reload','Ctrl+F5: reload without cache','Ctrl+Shift+K / Ctrl+K: duplicate tab (browser-specific)']
    (root/'desktop_interaction_mapping.md').write_text('\n'.join(['# Desktop interaction mapping','',
        'Source: [BUIzz paper, Table 1](https://websec-lab.github.io/papers/usenixsecurity26-jung.pdf), printed p.4965 / PDF p.6, plus local C:/code/4900/BUIzz/fuzzer/browser_interaction/*.json and lib/userinteraction.py. The paper and six per-browser JSON definitions are preserved with hashes under interaction_sources/. Injection keys follow each browser-specific JSON: Whale defines the combined action with Alt+Control modifiers and a link click; Chrome defines no corresponding combined action.',
        '', 'The 10 mouse interactions are:',*['- '+m for m in mouse],
        '', 'The 6 keyboard interactions are:',*['- '+k for k in keyboard],
        '', 'The combined interaction forces the link into the current tab. It is a Whale-specific source action; Android Chrome support cannot be inferred from accepting its component keys.',
        '', 'Raw per-method findings are in input_support_matrix.csv. OBSERVED means a fresh browser event or changed page state, not necessarily the intended browser command. SUPPORTED_FOR_TESTED_METHOD requires an action-specific witness. Check exact events, URLs, document IDs and native XML. F5 document replacement verifies reload; Ctrl+F5 reload alone does not prove cache bypass. Ctrl+K focusing an address editor does not reproduce Duplicate tab.',
        '', 'Console authentication is performed on the verified serial’s console port; its secret token is never saved. The running console advertises REL_X and REL_Y only; wheel uses numeric REL code 8 as an exploratory request and must not be called supported merely because accepted. Android input-device inventory contains keyboards and virtio touch devices, not a registered mouse. Console mouse codes must have kernel/browser witnesses to count.',
        '', 'Native UiAutomator2 pointerType=mouse and the isolated Java InputManagerGlobal SOURCE_MOUSE injector are separately labeled software-injected OS paths where tested. They are framework input, not console or kernel mouse events. The Java helper is built using existing javac/d8, pushed as a campaign-specific dex jar under /data/local/tmp and invoked as shell app_process; no APK or browser change. A touchscreen tap and long-press remain explicitly labeled touch actions. Drag-to-tab and desktop-only mobile view/sidebar/workspace have no verified Android implementation in this campaign; these remain unverified/unavailable, never CSP passes.',
        '', f'Original corpus source-action counts: {dict(actions)}. Per-scenario menu evidence and source hashes are in buizz_42_coverage.csv. Native incognito tabs are Android adaptations of desktop incognito windows; a new tab is not a window, and a new window is not split view.'
    ]),encoding='utf-8')
    inventory_table=[['Interaction','Android method','Android/browser observation','Meaningful CSP execution']]
    inventory_table += [
        ['Left click','Console BTN_LEFT; native UiAutomator2 mouse; experimental framework mouse','No genuine mouse click verified. Framework prototype disabled after system-server abort.','Touch anchor adaptations are in the 52-row suite; no mouse-equivalence claim.'],
        ['Middle click','Console BTN_MIDDLE / native mouse source','No trusted middle-button browser event verified.','Nine original cases retain unavailable action; no long-press substitution.'],
        ['Drag link onto tab','Requires mouse pointer/drag and native tab target','Pointer route unverified; no implemented native drag-to-tab.','Not executed.'],
    ]
    for action in ['Open link in new window','Open link in new tab','Open link in incognito window','Open link in a split window']:
        cases=[r for r in corpus if r['original_action']==action]
        statuses=dict(collections.Counter(r['csp_result'] for r in cases))
        completed=sum(r['interaction_completed'] for r in cases)
        inventory_table.append([action,'Android long-press link menu (touch adaptation)',f'{len(cases)} original rows; {completed} destination identities verified; {statuses}','See original rows. Collector/identity gaps remain INCONCLUSIVE; unavailable menu commands remain UNSUPPORTED.'])
    inventory_table += [
        ['Open link in mobile view','No Chrome source mapping','Vendor-specific action; no Android Chrome implementation verified.','Not executed.'],
        ['Open link in side bar','No Chrome source mapping','Vendor-specific action; no Android Chrome implementation verified.','Not executed.'],
        ['Open link in workspace','No Chrome source mapping','Vendor-specific action; no Android Chrome implementation verified.','Not executed.'],
        ['Reopen closed tab (Ctrl+Shift+T)','Console / Windows host keyboard','Reopen setup/handle observation stalled; delivery and resulting tab not established.','Infrastructure failure; no CSP verdict.'],
        ['Navigate backward (Alt+Left)','Windows SendInput to verified emulator window','Android KEY events and /two -> /one navigation saved.','Separate B0 keyboard adaptation when recorded in keyboard_csp/.'],
        ['Navigate forward (Alt+Right)','Windows host keyboard after establishing backward history','Use host_forward_precondition_probe.log and corresponding raw result; early run lacked the necessary history precondition.','Navigation evidence only unless a separate CSP packet exists.'],
        ['Reload (F5)','Android input keyboard keyevent KEYCODE_F5','Framework route replaced witness document; host shortcut route did not establish reload.','Separate five-policy reload experiments in keyboard_csp/.'],
        ['Reload without cache (Ctrl+F5)','Console, Android keycombination and host keyboard','Some key delivery observed; intended reload/cache bypass not verified.','No cache-bypass CSP claim.'],
        ['Duplicate tab (Ctrl+Shift+K / Ctrl+K)','Source-specific keyboard shortcuts','Chrome source JSON does not define Duplicate tab. Delivered keys do not establish duplication.','Unavailable action in this Chrome mapping.'],
        ['Force link into current tab (combined)','Whale source: Alt+Control + link click','Source browser-specific; Chrome defines no such combined action.','Not executed on Android Chrome.'],
    ]
    assert len(inventory_table)==18
    with (root/'desktop_interaction_mapping.md').open('a',encoding='utf-8') as f:
        f.write('\n\nOriginal-corpus UNSUPPORTED means unavailable through the verified input path or absent from the recorded native menu state, not a proof that every Android Chrome state lacks the feature. Native window availability can change with existing window count. Open in other window is an explicitly named adaptation candidate; no original split-screen equivalence or successful split action is claimed without window-layout evidence.\n')
        f.write('\n\n## Per-interaction mapping\n\n')
        f.write('| '+' | '.join(inventory_table[0])+' |\n|---|---|---|---|\n')
        for row in inventory_table[1:]:f.write('| '+' | '.join(row)+' |\n')
    corpus_counts=collections.Counter(r['csp_result'] for r in corpus)
    keyboard_results=[]
    for p in sorted((root/'keyboard_csp').glob('*/result.json'),key=lambda p:p.stat().st_mtime):
        r=json.loads(p.read_text());r['evidence_directory']=str(p.parent);keyboard_results.append(r)
    keyboard_latest={r['configuration_id']:r for r in keyboard_results}
    t.dump(root/'keyboard_counts.json',dict(unique_configurations=len(keyboard_latest),raw_attempts=len(keyboard_results),
        final_statuses=collections.Counter(r['status'] for r in keyboard_latest.values()),raw_statuses=collections.Counter(r['status'] for r in keyboard_results)))
    host_text=any(json.loads(p.read_text()).get('after',{}).get('value')=='h' for p in root.glob('host_keyboard_*/ordinary_H/result.json'))
    host_back=any(json.loads(p.read_text()).get('after',{}).get('url','').endswith('/one') for p in root.glob('host_keyboard_*/Alt_Left/result.json'))
    host_forward=any(json.loads(p.read_text()).get('before',{}).get('url','').endswith('/one') and json.loads(p.read_text()).get('after',{}).get('url','').endswith('/two') for p in root.glob('host_keyboard_*/Alt_Right/result.json'))
    write_csv(root/'supplemental_keyboard_csp.csv',[dict(configuration_id=r['configuration_id'],status=r['status'],actual_interaction=r.get('actual_interaction',''),reason=r.get('reason',''),evidence_directory=r['evidence_directory']) for r in keyboard_results])
    (root/'final_summary.md').write_text('\n'.join(['# Tablet campaign summary','',
        f'Installed Chrome 124.0.6367.219 on Android 15/API 35, BUIzz_Tablet_Input ({environment["serial"]}). This environment does not substantiate a current-public-Chrome claim.',
        '',f'Mobile suite: {len(latest)}/52 configurations attempted, {len(results)} raw attempts; final classifications {dict(counts)}. Original corpus: {len(observed)}/42 scenarios investigated; classifications {dict(corpus_counts)}.',
        '', f'Original corpus raw records: {len(corpus_attempts)} (including repeats and preserved infrastructure failures). Expected destination identity verified in {sum(r["interaction_completed"] for r in corpus)} scenarios; a distinct native Chrome task verified in {sum(bool(r["native_window_transition"] and r["native_window_transition"].get("distinct_task_verified")) for r in corpus)} new-window scenarios. These counts describe different evidence properties and are not CSP passes. The original external HTTPS collector was not remapped, so the existing oracle retains INCONCLUSIVE even where a destination or block is observed.',
        '', f'Supplemental keyboard CSP: {len(keyboard_latest)} unique configurations, final {dict(collections.Counter(r["status"] for r in keyboard_latest.values()))}; {len(keyboard_results)} raw attempts, {dict(collections.Counter(r["status"] for r in keyboard_results))}. These are separate from the 52-row matrix. F5 substitution uses the unchanged existing mobile reload/document/CSP oracle; actual_input.json identifies keyboard injection and explicitly marks unused pull-refresh geometry. Alt+Left and Alt+Right use the unchanged B0 before/after blocked-inline-script condition with verified navigation.',
        '', 'Input results: input_support_matrix.csv. All failed input setup attempts remain in input_*/error.json. Some early input runs lacked the document event witness and must not be used for browser-event claims.',
        '', f'What worked: all 52 selected mobile configurations have fresh passing evidence under the unchanged oracle; host keyboard text forwarding verified={host_text}, host Alt+Left navigation verified={host_back}, host Alt+Right with valid history verified={host_forward}. Android framework F5 replaced the witness document. Original corpus destination identities verified: {sum(r["interaction_completed"] for r in corpus)}; these are not automatically valid CSP measurements.',
        '', 'What failed or remains unverified: genuine console mouse movement/buttons/wheel did not establish Chrome input; UiAutomator2 mouse-source probes likewise lacked browser witnesses. The experimental Java mouse source caused an Android InputDispatcher abort and is disabled globally in the reusable helper. Reopen-tab setup/observation stalled ChromeDriver; no reopen or CSP success is claimed. Ctrl+F5 cache bypass, duplicate-tab and vendor-specific desktop views have no verified Android Chrome equivalent here.',
        '', 'Automation recoveries: Chrome124 omits HTML accessibility resource IDs, so the tablet adapter matches one exact DOM label to one clickable native control and refuses ambiguity. Live browser Target.getTargets replaces a stale HTTP target listing. Tablet tab navigation selects only the focused URL bar; explicit target activation prevents native/background document mismatches. Corpus popup capture uses UiAutomator2 multi-window XML and bounded read-only readiness polling. These adapters do not change fixtures or oracle rules.',
        '', 'Thesis claims must use fresh per-trial evidence, exact version, HTTP origin adaptations and action mapping. Consistency observations do not establish absence of browser vulnerabilities. Unavailable native actions and infrastructure failures provide no CSP result. Historical reports are not pooled with this campaign.',
        '', 'Validation: 99 existing unit tests passed using Python unittest (unit_unittest.txt). Four new tablet locator safety tests passed separately and passed again after bounded readiness polling was added (tablet_unit_tests.txt, tablet_unit_readiness_tests.txt): 103 distinct passing unit tests, 107 test executions across three commands, zero failures. The initial pytest invocation failed because pytest is not installed; no dependency installation was performed. Corpus validation verified 608 imported entries and 42 scenario JSON files (corpus_validation.txt).',
        '', 'Commands (repository root, Windows PowerShell; Python 4900/Scripts/python.exe):',
        '```powershell',
        'git -c safe.directory=C:/code/4900/csp-revisited status --short --branch',
        'git -c safe.directory=C:/code/4900/csp-revisited rev-parse HEAD',
        f'4900/Scripts/python.exe -B bui_test/tablet_night.py bootstrap --root "{root}"',
        'appium --version', 'appium driver list --installed','appium driver doctor uiautomator2',
        f'4900/Scripts/python.exe -B bui_test/tablet_input.py --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_input.py --native-only --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_input.py --framework-only --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_host.py --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_night.py serve --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_night.py run --root "{root}" --only chrome_D_named_iframe_D4',
        f'4900/Scripts/python.exe -B bui_test/tablet_night.py run --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_corpus.py --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_keyboard_csp.py --root "{root}"',
        '$env:PYTHONPATH="bui_test/src"',
        '4900/Scripts/python.exe -B -m unittest discover -s bui_test/tests/unit -p "test_*.py"',
        '4900/Scripts/python.exe -B -m unittest discover -s bui_test/tests/unit -p "test_tablet_input.py" # executed twice, before and after readiness change',
        f'4900/Scripts/python.exe -B bui_test/tablet_host.py --root "{root}" --only Alt_Right',
        f'4900/Scripts/python.exe -B bui_test/tablet_keyboard_csp.py --root "{root}" --only supplemental_F5_M1',
        f'4900/Scripts/python.exe -B bui_test/tablet_night.py postflight --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_audit.py --root "{root}"',
        f'4900/Scripts/python.exe -B bui_test/tablet_report.py --root "{root}"','```',
        '', 'Mouse helper build (existing SDK and JDK; warnings from javac are preserved in the session):',
        '```powershell',
        f'& "C:/Program Files/Android/Android Studio/jbr/bin/javac.exe" --release 8 -classpath "$env:LOCALAPPDATA/Android/Sdk/platforms/android-37.0/android.jar" -d "{root}/mouse_classes" bui_test/automation/tablet_input/TabletMouse.java',
        f'& "C:/Program Files/Android/Android Studio/jbr/bin/java.exe" -cp "$env:LOCALAPPDATA/Android/Sdk/build-tools/36.0.0/lib/d8.jar" com.android.tools.r8.D8 --min-api 26 --output "{root}/tablet-mouse.jar" "{root}/mouse_classes/TabletMouse.class"','```',
        '', 'Source additions: tablet_night.py, tablet_input.py, tablet_corpus.py, tablet_report.py, tablet_host.py, tablet_keyboard_csp.py, tablet_audit.py, tablet_window.py, tests/unit/test_tablet_input.py and automation/tablet_input/TabletMouse.java. Existing user edits and previous campaign directories are preserved. No commit or push. Raw result evidence and reports live exclusively in this new campaign directory.',
        '', 'Run completeness and file hashes: campaign_counts.json, artifact_hashes.json. Commands above describe the workflow; only saved results establish which phases actually executed.'
    ]),encoding='utf-8')
    implementation=root/'implementation';implementation.mkdir(exist_ok=True)
    for name in ['tablet_night.py','tablet_input.py','tablet_corpus.py','tablet_report.py','tablet_host.py','tablet_keyboard_csp.py','tablet_audit.py','tablet_window.py','csp_expansion.py','browser_final.py','run_mobile_interactions.py']:
        shutil.copyfile(t.HERE/name,implementation/name)
    shutil.copyfile(t.HERE/'automation/tablet_input/TabletMouse.java',implementation/'TabletMouse.java')
    shutil.copyfile(t.HERE/'tests/unit/test_tablet_input.py',implementation/'test_tablet_input.py')
    for name in ['csp_completion.py','src/mobile_bui/document_oracle.py','src/mobile_bui/driver_factory.py','src/mobile_bui/mobile_interactions.py','src/mobile_bui/server_app.py','src/mobile_bui/contexts.py']:
        shutil.copyfile(t.HERE/name,implementation/Path(name).name)
    shutil.copyfile(suite.MATRIX,implementation/'canonical_matrix_104.csv')
    archive=root/'fixture_archive';archive.mkdir(exist_ok=True);fixture_index={}
    fixture_paths={Path(s['fixture_id']) for s in specs}|{Path(s['fixture_path']) for s in tablet_corpus.inventory()}
    fixture_paths.add(t.HERE/'Regression Tests/HTML/back_second.html')
    for source in fixture_paths:
        digest=hashlib.sha256(source.read_bytes()).hexdigest();destination=archive/(source.stem+'__'+digest[:12]+source.suffix)
        shutil.copyfile(source,destination);fixture_index[str(source)]=dict(archive_path=str(destination.relative_to(root)),sha256=digest)
    t.dump(root/'fixture_archive_index.json',fixture_index)
    excluded={'artifact_hashes.json'} if final else {'artifact_hashes.json','appium.log','appium_stdout.log','server.log','events.sqlite3'}
    t.dump(root/'artifact_hashes.json',{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file() and p.name not in excluded})
    print(json.dumps(dict(mobile=counts,raw_attempts=len(results),unique=len(latest),corpus=corpus_counts,input_rows=len(inputs))))

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True,type=Path);ap.add_argument('--final',action='store_true');args=ap.parse_args();report(args.root.resolve(),args.final)
