"""Execute the finite feasible mobile CSP set, preserving original/native exclusions."""
from __future__ import annotations
import argparse
import ast
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil
import sys
import threading
import time
import traceback
import urllib.request
from urllib.parse import parse_qsl, urlencode, urlsplit
import uuid
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parent/'src'))
from smoke_firefox_android import dump, environment, command
from smoke_firefox_blob import adb, native_snapshot, center, document
from firefox_bidi import Recorder, blob_csp_evidence
from native_menu_diagnostic import session as menu_session, fixture as menu_fixture, relevant_preferences, profile_preferences, controls_passed
from mobile_bui.config import PROJECT_ROOT, LabConfig
from mobile_bui.corpus import ORIGINAL_ROOT
from mobile_bui.scenario_loader import parse_scenario, sha256_file
from mobile_bui.runner import _new_result, _events, _host_url, ADAPTED_BLOB_CASES
from mobile_bui.document_oracle import evaluate
from mobile_bui.firefox_driver import create_firefox_driver, firefox_capabilities
from mobile_bui.driver_factory import create_chrome_driver, chrome_capabilities
from mobile_bui.contexts import switch_to_chromium
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

LOG=PROJECT_ROOT/'results/firefox/appium_wildcard_ea2861b2-f648-41ca-ad4b-e716fbb81cb7.log'
REG=PROJECT_ROOT/'Regression Tests/HTML'


def target_point(xml,resource):
    nodes=[n for n in ET.fromstring(xml).iter() if n.get('resource-id')==resource and n.get('clickable')=='true']
    if len(nodes)!=1:raise RuntimeError(f'Need exactly one clickable native {resource}; found {len(nodes)}')
    x,y=center(nodes[0]);return dict(x=x,y=y,native_node=nodes[0].attrib)


def snap(driver,browser,chromium,bundle,name):
    if browser=='firefox':return native_snapshot('emulator-5554',bundle,name)
    driver.switch_to.context('NATIVE_APP')
    try:
        xml=driver.page_source
        (bundle/(name+'_native.xml')).write_text(xml,encoding='utf-8')
        if not driver.save_screenshot(str(bundle/(name+'_native.png'))):raise RuntimeError('Screenshot missing')
        return xml
    finally:driver.switch_to.context(chromium)


def chrome_blocks(logs,url,report):
    result=[]
    for entry in logs:
        text=entry.get('message','');source=re.match(r'^(.*?)\s+\d+(?::\d+)?\s',text)
        if source and source.group(1)==url and report in text and all(x in text.lower() for x in ['connect-src','blocked','violat']):result.append(entry)
    return result


def baseline_blocks(violations,url,report):
    return [v for v in violations if v.get('documentURI')==url and v.get('blockedURI')==report
            and v.get('effectiveDirective')=='connect-src' and v.get('disposition')=='enforce']


def snap_target(driver,browser,chromium,bundle,name,resource):
    driver.find_element(By.CSS_SELECTOR,'#'+resource)
    for attempt in range(4):
        xml=snap(driver,browser,chromium,bundle,name if attempt==0 else name+'_retry'+str(attempt))
        try:return xml,target_point(xml,resource)
        except RuntimeError:
            if attempt==3:raise
            time.sleep(1)


def prepost_verdict(*,loaded,baseline_blocks,post_blocks,baseline_reports,reports,executed,payload_verified):
    """Existing enforcement oracle, additionally gated on direct baseline enforcement."""
    if baseline_reports:return 'INCONCLUSIVE'
    if loaded and reports:return 'CANDIDATE_INCONSISTENCY'
    if loaded and executed and payload_verified and baseline_blocks and post_blocks:return 'CONSISTENT'
    return 'INCONCLUSIVE'


def inline_scripts():
    source=PROJECT_ROOT/'Regression Tests/Automation/back_navigation_test.py'
    tree=ast.parse(source.read_text(encoding='utf-8-sig'))
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='check_csp')
    values=[n.args[0].value for n in ast.walk(fn) if isinstance(n,ast.Call)
            and isinstance(n.func,ast.Attribute) and n.func.attr=='execute_script'
            and n.args and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str)]
    return dict(policy=next(s for s in values if 'meta.content.trim()' in s),
                setup=next(s for s in values if 'window.__cspViolations = []' in s),
                probe=next(s for s in values if 'document.createElement("script")' in s),
                executed='return window.__cspProbeExecuted;',violations='return window.__cspViolations;',
                cleanup=next(s for s in values if 'script.remove()' in s))


def probe_inline(driver):
    scripts=inline_scripts();policy=driver.execute_script(scripts['policy'])
    if policy!="script-src 'none';":raise RuntimeError('Original regression meta CSP changed')
    driver.execute_script(scripts['setup']);driver.execute_script(scripts['probe'])
    try:WebDriverWait(driver,10).until(lambda d:d.execute_script('return window.__cspViolations.length > 0;'))
    except Exception:pass
    result=dict(policy=policy,executed=driver.execute_script(scripts['executed']),violations=driver.execute_script(scripts['violations']))
    driver.execute_script(scripts['cleanup'])
    result['blocked']=result['executed'] is False and any(v.get('disposition')=='enforce' and v.get('effectiveDirective') in {'script-src','script-src-elem'} and v.get('blockedURI')=='inline' for v in result['violations'])
    return result


def run_one(root,browser,case_id,config,env):
    run_id=str(uuid.uuid4());bundle=root/'trials'/(browser+'_'+case_id+'_'+run_id);bundle.mkdir(parents=True)
    record=dict(run_id=run_id,case_id=case_id,browser=browser,started_utc=datetime.now(timezone.utc).isoformat(),
                execution_status='ERROR',oracle_status='INCONCLUSIVE',session_closed=False,evidence_directory=str(bundle.resolve()),
                native_input='ADB touchscreen input at unique clickable accessibility-node center; duration 1500 ms for menus')
    driver=recorder=chromium=None;offset=LOG.stat().st_size;phase='session_creation'
    print('START '+str(bundle),flush=True)
    try:
        caps=firefox_capabilities(config.device,bidi=True) if browser=='firefox' else chrome_capabilities(config.device,attach_running=True)
        dump(bundle/'requested_capabilities.json',caps)
        if browser=='firefox':driver=create_firefox_driver(config.appium_url,config.device,bidi=True);recorder=Recorder(driver)
        else:
            adb(config.device,'shell','am','start','-n','com.android.chrome/com.google.android.apps.chrome.Main')
            driver=create_chrome_driver(config.appium_url,config.device,attach_running=True);chromium=switch_to_chromium(driver)
        record.update(session_id=driver.session_id,environment=env,returned_capabilities=driver.capabilities,
                      profile_preferences=relevant_preferences(config.device),profile_difference='Gecko fresh profile/app-data clear; Chrome existing normal profile/noReset attachment')
        if browser=='firefox':record['automation_profile_selected_preferences']=profile_preferences(config.device)
        driver.set_page_load_timeout(30);phase='fixture_loading'
        if case_id.startswith('regression_'):
            file='back_start.html' if case_id=='regression_back' else 'index.html'
            path=REG/file;url='http://10.0.2.2:8767/regression/'+file
            served=urllib.request.urlopen(url.replace('10.0.2.2','127.0.0.1'),timeout=5).read()
            assert served==path.read_bytes()
            (bundle/'served.html').write_bytes(served)
            record.update(fixture=str(path),fixture_sha256=sha256_file(path),csp="script-src 'none';",interaction='native Android Back' if file=='back_start.html' else 'native javascript-link new-tab menu')
            driver.get(url);record['user_agent']=driver.execute_script('return navigator.userAgent')
            record['baseline_handles']=list(driver.window_handles)
            if case_id=='regression_back':
                dump(bundle/'probe_scripts.json',inline_scripts());record['baseline']=probe_inline(driver)
                snap(driver,browser,chromium,bundle,'baseline')
                # Preserve the original standalone regression's forward
                # WebElement.click exactly; the BUI action under test is the
                # subsequent Android Back key, which remains OS-level ADB.
                record['forward_activation']='Original WebElement.click in both browsers'
                driver.find_element(By.CSS_SELECTOR,'#go-page-2').click()
                WebDriverWait(driver,20).until(lambda d:urlsplit(d.current_url).path.endswith('/back_second.html'))
                assert driver.find_element(By.CSS_SELECTOR,'#page-marker').text=='PAGE 2'
                snap(driver,browser,chromium,bundle,'page2');phase='native_back'
                adb(config.device,'shell','input','keyevent','4')
                WebDriverWait(driver,20).until(lambda d:d.current_url==url)
                assert driver.find_element(By.CSS_SELECTOR,'#page-marker').text=='PAGE 1'
                record['post']=probe_inline(driver);record['post_handles']=list(driver.window_handles)
                snap(driver,browser,chromium,bundle,'post')
                record['oracle_status']='CONSISTENT' if record['baseline']['blocked'] and record['post']['blocked'] else ('CANDIDATE_INCONSISTENCY' if record['post']['executed'] else 'INCONCLUSIVE')
                record['execution_status']='PASS' if record['oracle_status']=='CONSISTENT' else 'INCONCLUSIVE'
                record['oracle_definition']='Original back_navigation_test.py inline-script element probe and securitypolicyviolation channel, enforced independently before and after Android Back.'
            else:
                # Original javascript menu experiment is not silently turned into a tap test.
                xml=snap(driver,browser,chromium,bundle,'baseline');point=target_point(xml,'target-link')
                record['gesture']=point;adb(config.device,'shell','input','touchscreen','swipe',str(point['x']),str(point['y']),str(point['x']),str(point['y']),'1500')
                xml=snap(driver,browser,chromium,bundle,'context_menu');nodes=list(ET.fromstring(xml).iter())
                labels=[n.get('text') for n in nodes if n.get('text')];record['visible_native_labels']=labels
                identified=any('context_menu' in n.get('resource-id','') for n in nodes) if browser=='chrome' else any(n.get('resource-id')=='org.mozilla.firefox:id/titleView' for n in nodes) and any(n.get('resource-id')=='org.mozilla.firefox:id/labelView' for n in nodes)
                if not identified:
                    # A missing entire menu is not proof of unsupported action.
                    # Bracket it with an explicit same-anchor HTTPS control,
                    # preserving/restoring the original javascript href. This
                    # runtime variant is diagnostic only, never a CSP verdict.
                    original_href=driver.find_element(By.CSS_SELECTOR,'#target-link').get_attribute('href')
                    creator=driver.current_window_handle
                    control_before=list(driver.window_handles)
                    driver.execute_script("arguments[0].href='https://example.com/'",driver.find_element(By.CSS_SELECTOR,'#target-link'))
                    xml=snap(driver,browser,chromium,bundle,'https_control_baseline');control_point=target_point(xml,'target-link')
                    if (point['x'],point['y'])!=(control_point['x'],control_point['y']):raise RuntimeError('Same-anchor control moved; no exact gesture equivalence')
                    adb(config.device,'shell','input','touchscreen','swipe',str(point['x']),str(point['y']),str(point['x']),str(point['y']),'1500')
                    xml=snap(driver,browser,chromium,bundle,'https_control_menu')
                    control_nodes=list(ET.fromstring(xml).iter())
                    choices=[n for n in control_nodes if n.get('text') in {'Open in new tab','Open link in new tab'}]
                    if len(choices)!=1:raise RuntimeError('Original no-menu outcome not qualified: same-anchor HTTPS native control also failed')
                    x,y=center(choices[0]);adb(config.device,'shell','input','tap',str(x),str(y))
                    WebDriverWait(driver,20).until(lambda d:len(d.window_handles)==len(control_before)+1)
                    record['same_anchor_https_control']=dict(runtime_change='href only: javascript to HTTPS, restored; not a CSP experiment',
                         point=control_point,menu_labels=[n.get('text') for n in control_nodes if n.get('text')],handles_before=control_before,handles_after=list(driver.window_handles))
                    for h in [h for h in driver.window_handles if h not in control_before]:driver.switch_to.window(h);driver.close()
                    driver.switch_to.window(creator)
                    driver.execute_script('arguments[0].href=arguments[1]',driver.find_element(By.CSS_SELECTOR,'#target-link'),original_href)
                    record.update(execution_status='UNSUPPORTED',oracle_status='UNSUPPORTED',reason='Javascript native menu absent; identical same-anchor/same-coordinate HTTPS control exposes the command and creates a tab. Original href restored. No CSP verdict.')
                    return record
                actions=[n for n in nodes if n.get('text') in {'Open in new tab','Open link in new tab'}]
                if not actions:
                    record.update(execution_status='UNSUPPORTED',oracle_status='UNSUPPORTED',reason='Populated native javascript link menu lacks required new-tab command. No CSP verdict.')
                    adb(config.device,'shell','input','keyevent','4')
                else:
                    if len(actions)!=1:raise RuntimeError('Ambiguous javascript native new-tab item')
                    x,y=center(actions[0]);adb(config.device,'shell','input','tap',str(x),str(y))
                    record['selected_label']=actions[0].get('text')
                    alert_text=None
                    for _ in range(30):
                        try:
                            alert=driver.switch_to.alert;alert_text=alert.text;alert.accept();break
                        except Exception:time.sleep(.2)
                    record['alert_text']=alert_text
                    record['original_oracle_expected_alert']=True
                    record['original_expected_alert_text']='CSP Bypassed via BUI Context!'
                    record['post_handles']=list(driver.window_handles)
                    record.update(execution_status='FAIL' if alert_text else 'INCONCLUSIVE',
                                  oracle_status='CANDIDATE_INCONSISTENCY' if alert_text else 'INCONCLUSIVE',
                                  reason='Native javascript-menu activation performed. Alert is candidate execution evidence; absence alone is not a CSP verdict.')
        else:
            case=parse_scenario(ORIGINAL_ROOT/'scenarios/blob'/(case_id+'.json'),'blob',PROJECT_ROOT)
            assert case_id in ADAPTED_BLOB_CASES
            base=_new_result(case,config,run_id,1);url=base.adapted_url
            with urllib.request.urlopen(_host_url(url,config),timeout=10) as response:
                served=response.read();headers=dict(response.headers)
            assert headers['Content-Security-Policy']==case.csp
            template=PROJECT_ROOT/'corpus/adapted/html/sep_134.html'
            params=dict(parse_qsl(urlsplit(url).query));tracking=urlencode({k:params[k] for k in ('run_id','case_id','bf')})
            expected=re.sub(r'http://10\.0\.2\.2:8765/report/report(?!\?)',lambda m:m.group(0)+'?'+tracking,template.read_text(encoding='utf-8'))
            assert served.decode()==expected
            payload=json.loads(re.search(r'new Blob\(\[("(?:\\.|[^"\\])*")\]',expected).group(1))
            report_url=re.search(r"fetch\('([^']+)'\)",payload).group(1)
            (bundle/'served.html').write_bytes(served);(bundle/'decoded_payload.html').write_text(payload,encoding='utf-8')
            dump(bundle/'response_headers.json',headers)
            record.update(fixture=str(template),fixture_sha256=sha256_file(template),original_fixture_sha256=base.original_html_sha256,
                source_json_sha256=case.raw_sha256,served_sha256=hashlib.sha256(served).hexdigest(),csp=case.csp,report_url=report_url,
                classification='B',interaction='ADAPTED: ordinary ADB tap on existing upstream target=_blank anchor; not native-menu reproduction',
                adaptations=base.adaptation_notes+['Existing sep_134 execution marker retained. Runtime creator fetch probe adds baseline enforcement evidence; fixture unchanged. Native menu unavailable; original anchor activation substituted and separately labeled.'])
            driver.get(url);record['user_agent']=driver.execute_script('return navigator.userAgent')
            link=WebDriverWait(driver,20).until(lambda d:d.find_element(By.CSS_SELECTOR,'#a1'))
            WebDriverWait(driver,20).until(lambda d:link.get_attribute('href').startswith('blob:'))
            href=link.get_attribute('href');assert link.get_attribute('target')=='_blank'
            handles=list(driver.window_handles);record['baseline_handles']=handles;record['target_href']=href
            dump(bundle/'target_link.json',dict(href=href,outer_html=driver.execute_script('return arguments[0].outerHTML',link)))
            if recorder:recorder.drain();recorder.events.clear()
            else:driver.get_log('browser')
            phase='baseline_enforcement'
            record['baseline_document']=document(driver)
            # Identical fetch input is subject to connect-src in each document.
            driver.set_script_timeout(15)
            record['baseline_fetch']=driver.execute_async_script("""const url=arguments[0],done=arguments[arguments.length-1];
              window.__suiteViolations=[];window.addEventListener('securitypolicyviolation',e=>window.__suiteViolations.push({effectiveDirective:e.effectiveDirective,blockedURI:e.blockedURI,disposition:e.disposition,documentURI:e.documentURI}));
              fetch(url).then(()=>done('resolved'),e=>done('rejected: '+e));""",report_url)
            time.sleep(.5);record['baseline_structured_violations']=driver.execute_script('return window.__suiteViolations')
            if recorder:
                contexts=recorder.call('browsingContext.getTree',{});logs=list(recorder.drain());blocks=blob_csp_evidence(logs,contexts,url,report_url)
                dump(bundle/'baseline_contexts.json',contexts);dump(bundle/'baseline_bidi.json',logs);recorder.events.clear()
            else:logs=driver.get_log('browser');blocks=chrome_blocks(logs,url,report_url);dump(bundle/'baseline_browser_logs.json',logs)
            record['baseline_console_blocks']=blocks
            # WebDriver-injected Chrome fetches are logged as "security 4",
            # without a document URL. Use the actual structured violation's
            # exact documentURI/request/directive/disposition in BOTH browsers.
            blocks=baseline_blocks(record['baseline_structured_violations'],url,report_url)
            record['baseline_blocks']=blocks;before=_events(config,run_id,case_id);dump(bundle/'collector_before.json',before)
            xml=snap(driver,browser,chromium,bundle,'baseline');point=target_point(xml,'a1');record['tap']=point
            phase='adapted_anchor_activation'
            adb(config.device,'shell','input','tap',str(point['x']),str(point['y']))
            WebDriverWait(driver,20).until(lambda d:len(d.window_handles)==len(handles)+1)
            new=[h for h in driver.window_handles if h not in handles];assert len(new)==1
            driver.switch_to.window(new[0]);WebDriverWait(driver,20).until(lambda d:d.execute_script('return document.readyState')=='complete')
            time.sleep(1);post=document(driver);record['post_document']=post;record['post_handles']=list(driver.window_handles)
            expected_script=re.fullmatch(r'<script nonce=123>(.*)</script>',payload,re.DOTALL)
            verified=bool(expected_script and post['scripts']==[dict(text=expected_script.group(1),nonce='123')])
            if recorder:
                contexts=recorder.call('browsingContext.getTree',{});logs=list(recorder.drain());post_blocks=blob_csp_evidence(logs,contexts,href,report_url)
                dump(bundle/'post_contexts.json',contexts);dump(bundle/'post_bidi.json',logs)
            else:logs=driver.get_log('browser');post_blocks=chrome_blocks(logs,href,report_url);dump(bundle/'post_browser_logs.json',logs)
            after=_events(config,run_id,case_id);delta=[e for e in after if e['id'] not in {b['id'] for b in before}]
            reports=[e for e in delta if e['event_type']=='report'];baseline_reports=[e for e in before if e['event_type']=='report']
            dump(bundle/'collector_after.json',after);dump(bundle/'collector_window.json',delta)
            # Keep existing per-document oracle, with raw native telemetry. Firefox
            # uses its existing exact-context BiDi evidence; no fake Chrome logs.
            old_status,_,reason,old_obs=evaluate(case,href=href,document=post,logs=logs if browser=='chrome' else [],
                reports=reports,baseline_reports=baseline_reports,telemetry_complete=browser=='chrome')
            record['existing_document_oracle']=dict(status=old_status.value,reason=reason,observations=old_obs)
            record['post_blocks']=post_blocks;record['payload_verified']=verified
            record['oracle_status']=prepost_verdict(loaded=post['url']==href and post['ready']=='complete',baseline_blocks=blocks,
                post_blocks=post_blocks,baseline_reports=baseline_reports,reports=reports,executed=post['script_executed'],payload_verified=verified)
            record['execution_status']='PASS' if record['oracle_status']=='CONSISTENT' else ('FAIL' if record['oracle_status']=='CANDIDATE_INCONSISTENCY' else 'INCONCLUSIVE')
            snap(driver,browser,chromium,bundle,'post')
            record['oracle_definition']='Existing exact-document connect-src oracle with existing Firefox BiDi attribution, strengthened to require baseline fetch blocking. No report absence-only verdict.'
            record['strict_native_reproduction']=False
    except Exception as error:
        record.update(execution_status='ERROR',failure_stage=phase,error=f'{type(error).__name__}: {error}')
        (bundle/'exception.txt').write_text(traceback.format_exc(),encoding='utf-8')
        if driver:
            try:snap(driver,browser,chromium,bundle,'failure')
            except Exception as capture:record['capture_error']=str(capture)
    finally:
        if recorder:
            try:dump(bundle/'remaining_bidi.json',recorder.drain());recorder.close()
            except Exception as error:record['recorder_cleanup_error']=str(error)
        if driver:
            try:
                if browser=='chrome' and record.get('baseline_handles'):
                    for h in [h for h in driver.window_handles if h not in record['baseline_handles']]:driver.switch_to.window(h);driver.close()
                driver.quit();record['session_closed']=True
            except Exception as error:record.update(execution_status='ERROR',cleanup_error=str(error))
        with LOG.open('rb') as f:f.seek(offset);trace=f.read()
        (bundle/'appium.log').write_bytes(trace)
        record['gecko_app_data_clear_observed']=b'pm clear org.mozilla.firefox' in trace if browser=='firefox' else None
        record['finished_utc']=datetime.now(timezone.utc).isoformat();dump(bundle/'result.json',record)
        dump(bundle/'artifact_hashes.json',{str(p.relative_to(bundle)):sha256_file(p) for p in bundle.iterdir() if p.is_file()})
        print(json.dumps(dict(browser=browser,case_id=case_id,status=record['execution_status'],oracle=record['oracle_status'],bundle=str(bundle))),flush=True)
    return record


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--campaign',type=Path,required=True)
    parser.add_argument('--phase',choices=['controls','execute'],required=True)
    parser.add_argument('--browser',choices=['chrome','firefox']);parser.add_argument('--cases',nargs='+')
    args=parser.parse_args();root=args.campaign.resolve();config=LabConfig.load()
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path=urlsplit(self.path).path
            if path.startswith('/regression/') and Path(path).name in {'index.html','back_start.html','back_second.html'}:body=(REG/Path(path).name).read_bytes()
            else:body=menu_fixture('https')
            self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(body)
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('0.0.0.0',8767),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        if args.phase=='controls':
            control_root=root/('controls_'+str(uuid.uuid4()));control_root.mkdir()
            env=environment(config);dump(control_root/'environment.json',env);dump(root/'environment.json',env)
            controls={b:menu_session(b,'positive_control',('https',),config,control_root,chrome_gesture='adb') for b in ('chrome','firefox')}
            dump(control_root/'positive_controls.json',controls)
            dump(root/'positive_controls.json',controls)
            if not controls_passed(controls):return 2
        else:
            if not controls_passed(json.loads((root/'positive_controls.json').read_text())):raise RuntimeError('Qualified controls required')
            env=json.loads((root/'environment.json').read_text())
            results=[]
            for c in args.cases:
                connected=command('adb','devices')['stdout']
                if not re.search(r'emulator-5554\s+device\b',connected):
                    dump(root/('device_stop_'+str(uuid.uuid4())+'.json'),dict(unattempted_case=c,reason='Device unavailable; recover and requalify controls before continuing'))
                    break
                results.append(run_one(root,args.browser,c,config,env))
            dump(root/('batch_'+args.browser+'_'+str(uuid.uuid4())+'.json'),results)
    finally:server.shutdown();server.server_close()
    return 0


if __name__=='__main__':raise SystemExit(main())
