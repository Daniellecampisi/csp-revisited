"""Two opt-in native Android interactions; no browser-data clearing or corpus edits."""
import argparse,csv,hashlib,json,re,sys,time,traceback,uuid
from datetime import datetime,timezone
from pathlib import Path
from urllib.parse import urlencode,urlsplit
import urllib.request
import xml.etree.ElementTree as ET
sys.path.insert(0,str(Path(__file__).resolve().parent/'src'))
from appium import webdriver
from appium.options.android import UiAutomator2Options
from selenium.webdriver.common.actions.action_builder import ActionBuilder
from selenium.webdriver.common.actions.pointer_input import PointerInput
from mobile_bui.driver_factory import create_chrome_driver,chrome_capabilities
from mobile_bui.mobile_interactions import PAGE,BLOCKED,POLICY,FIXTURE
from mobile_bui.models import TrialResult,OracleStatus,ExecutionStatus
from mobile_bui.result_store import append_result
from smoke_firefox_android import dump,command
from smoke_firefox_blob import center
from mobile_bui.mobile_interactions import baseline_blocks

DEVICE='emulator-5554';HOST='http://127.0.0.1:8765';BASE='http://10.0.2.2:8765'
LOG=Path(__file__).resolve().parent/'results/firefox/appium_wildcard_ea2861b2-f648-41ca-ad4b-e716fbb81cb7.log'
PACKAGES={'chrome':'com.android.chrome','firefox':'org.mozilla.firefox'}

def rows(run,case):
    with urllib.request.urlopen(HOST+'/api/events?'+urlencode(dict(run_id=run,case_id=case)),timeout=5) as r:return json.load(r)
def browser_events(records):
    return [dict(json.loads(r['body_text']),event_id=r['id']) for r in records if r['event_type']=='mobile_event']
def wait(fn,seconds=15):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        value=fn()
        if value:return value
        time.sleep(.5)
    raise TimeoutError('Required page/UI evidence did not arrive within '+str(seconds)+' seconds')
def normalize(p):return ';'.join(' '.join(v.split()) for v in p.replace('report-uri /mobile-experiments/report','report-uri '+BASE+'/mobile-experiments/report').split(';') if v.strip())
def observe(records,url,doc):
    events=[e for e in browser_events(records) if e['documentId']==doc]
    responses=[json.loads(r['body_text']) for r in records if r['event_type']=='mobile_response' and r['method']=='GET' and json.loads(r['body_text']).get('document_id')==doc]
    header=responses[-1]['response_headers'].get('Content-Security-Policy') if responses else None
    blocks=[]
    for e in events:
        uri=urlsplit(e.get('blockedURI',''))
        if (e['type']=='violation' and uri.scheme=='http' and uri.netloc=='10.0.2.2:8765' and uri.path==BLOCKED
            and normalize(e.get('originalPolicy',''))==normalize(POLICY)):
            blocks+=baseline_blocks([e],url,e['blockedURI'])
    return dict(document_id=doc,response_csp_header=header,nonce_ran=any(e['type']=='nonce-start' for e in events),
        browser_header_checks=[e for e in events if e['type']=='header' and e.get('csp')==POLICY],violations=blocks,
        blocked_request_reached_server=any(r['event_type']=='mobile_blocked' for r in records),
        request_resolved=any(e['type']=='request-resolved' for e in events),lifecycle=[e for e in events if e['type'] in {'visibilitychange','pagehide','pageshow'}])
def ready(obs):return obs['response_csp_header']==POLICY and obs['nonce_ran'] and obs['violations'] and obs['browser_header_checks']
def verdict(interaction,before,after):
    if not interaction:return 'INCONCLUSIVE'
    if before['response_csp_header']!=POLICY or after['response_csp_header']!=POLICY:return 'ERROR'
    if any(v['blocked_request_reached_server'] or v['request_resolved'] for v in [before,after]):return 'CANDIDATE_INCONSISTENCY'
    return 'CONSISTENT' if ready(before) and ready(after) else 'INCONCLUSIVE'
def touch(d,x,y,end=None):
    a=ActionBuilder(d,mouse=PointerInput('touch','mobile-finger'),duration=900 if end else 100)
    a.pointer_action.move_to_location(x,y);a.pointer_action.pointer_down();a.pointer_action.pause(.2 if end else .06)
    if end:a.pointer_action.move_to_location(*end);a.pointer_action.pause(.15)
    a.pointer_action.pointer_up();a.perform();time.sleep(.5)
def snap(d,p,name):
    xml=d.page_source;(p/(name+'.xml')).write_text(xml,encoding='utf-8');d.save_screenshot(str(p/(name+'.png')));return xml
def nodes(d):return list(ET.fromstring(d.page_source).iter())
def pick(d,predicate):
    matches=[n for n in nodes(d) if predicate(n)]
    if not matches:raise RuntimeError('Required native UI control not found')
    touch(d,*center(matches[0]));return matches[0].attrib
def text_is(n,value):return n.get('text')==value or n.get('content-desc')==value
def address(d,browser,url):
    ids={'com.android.chrome:id/url_bar','com.android.chrome:id/search_box_text'} if browser=='chrome' else {'ADDRESSBAR_URL_BOX','org.mozilla.firefox:id/mozac_browser_toolbar_url_view'}
    def address_node():
        ns=nodes(d)
        prompts=[n for n in ns if n.get('resource-id')=='com.android.chrome:id/cancel_button' and n.get('text')=='No thanks']
        if prompts:touch(d,*center(prompts[0]));return None
        node=next((n for n in ns if n.get('resource-id') in ids or (browser=='firefox' and any(text_is(n,t) for t in ['Search or enter address','Search the web','Search or enter URL']))),None)
        return center(node) if node is not None else None
    touch(d,*wait(address_node,8))
    edits=d.find_elements('class name','android.widget.EditText');edits=[e for e in edits if e.is_displayed()]
    if len(edits)!=1:raise RuntimeError('Need one native address editor')
    edits[0].clear();edits[0].send_keys(url);d.press_keycode(66)
def tray(d,browser,p,name):
    pick(d,lambda n:n.get('resource-id')=='com.android.chrome:id/tab_switcher_button' if browser=='chrome' else 'TabCounter' in n.get('resource-id','') or n.get('content-desc','').startswith('Non-private Tabs Open'))
    return snap(d,p,name)
def choose_tab(d,title,p,name,*,card_locator=None):
    for attempt in range(3):
        if card_locator is not None:
            tree=ET.fromstring(d.page_source)
            matches=card_locator(tree,title)
            if len(matches)>1:raise RuntimeError('Ambiguous native tab-card containers for '+title)
        else:
            matches=[n for n in nodes(d) if title in (n.get('text','')+' '+n.get('content-desc',''))]
        if matches:
            if card_locator is None:
                matches.sort(key=lambda n:0 if n.get('text')==title else 1)
            else:
                snap(d,p,name+'_candidate')
                dump(p/(name+'_selection.json'),dict(title=title,attempt=attempt,candidate=matches[0].attrib,
                     point=center(matches[0]),children=[n.attrib for n in matches[0].iter()]))
            touch(d,*center(matches[0]));snap(d,p,name);return
        touch(d,540,1800,(540,700))
    raise RuntimeError('Native tab tray does not expose '+title)
def ptr_setting(d,p):
    state=dict(enabled=None,source='Native UI; no setting changed')
    backs=0
    try:
        pick(d,lambda n:text_is(n,'More options'));backs=1;snap(d,p,'firefox_menu')
        pick(d,lambda n:text_is(n,'Settings'));snap(d,p,'firefox_settings')
        for attempt in range(3):
            ns=nodes(d)
            if any(text_is(n,'Customize') or text_is(n,'Customization') or text_is(n,'Gestures') for n in ns):
                pick(d,lambda n:any(text_is(n,s) for s in ['Customize','Customization','Gestures']));backs+=1;break
            touch(d,540,1800,(540,650))
        for attempt in range(3):
            if any('pull to refresh' in (n.get('text','')+' '+n.get('content-desc','')).lower() for n in nodes(d)):break
            touch(d,540,1800,(540,650))
        xml=snap(d,p,'firefox_refresh_setting');tree=ET.fromstring(xml);parents={c:n for n in tree.iter() for c in n}
        labels=[n for n in tree.iter() if 'pull to refresh' in (n.get('text','')+' '+n.get('content-desc','')).lower()]
        for n in labels:
            for _ in range(4):
                checks=[x for x in n.iter() if x.get('checkable')=='true']
                if len(checks)==1:state.update(enabled=checks[0].get('checked')=='true',native_node=checks[0].attrib);break
                n=parents.get(n,n)
            if state['enabled'] is not None:break
    except Exception as e:state['inspection_error']=str(e)
    finally:
        for _ in range(backs):d.press_keycode(4);time.sleep(.3)
    dump(p/'pull_to_refresh_setting.json',state);return state
def session(browser):
    if browser=='chrome':
        command('adb','-s',DEVICE,'shell','am','start','-n','com.android.chrome/com.google.android.apps.chrome.Main')
        d=create_chrome_driver('http://127.0.0.1:4723',DEVICE,attach_running=True);d.switch_to.context('NATIVE_APP');return d
    caps=chrome_capabilities(DEVICE)
    for k in ['browserName','goog:chromeOptions','appium:chromedriverAutodownload']:caps.pop(k,None)
    caps.update({'appium:appPackage':PACKAGES[browser],'appium:appActivity':'org.mozilla.fenix.HomeActivity',
        'appium:autoLaunch':False,'appium:dontStopAppOnReset':True,'appium:shouldTerminateApp':False})
    return webdriver.Remote('http://127.0.0.1:4723',options=UiAutomator2Options().load_capabilities(caps))

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True,type=Path);ap.add_argument('--browser',choices=PACKAGES,required=True);ap.add_argument('--experiments',nargs='+',choices=['pull_refresh','tab_switch'],default=['pull_refresh','tab_switch']);args=ap.parse_args()
    root=args.root.resolve();run=uuid.uuid4().hex;p=root/(args.browser+'_'+run[:8]);p.mkdir();print('DATA '+str(p),flush=True)
    d=None;offset=LOG.stat().st_size;result=dict(browser=args.browser,run_id=run,session_closed=False,attempts=[])
    try:
        d=session(args.browser);d.activate_app(PACKAGES[args.browser]);result.update(session_id=d.session_id,capabilities=d.capabilities)
        snap(d,p,'start');setting=ptr_setting(d,p) if args.browser=='firefox' else {'enabled':None}
        result['pull_to_refresh_setting']=setting
        for experiment in args.experiments:
            url=BASE+PAGE+'?'+urlencode(dict(run_id=run,case_id=experiment))
            address(d,args.browser,url)
            initial=wait(lambda:next((e for e in browser_events(rows(run,experiment)) if e['type']=='nonce-start'),None))
            before=wait(lambda:(o if ready(o:=observe(rows(run,experiment),url,initial['documentId'])) else None))
            for attempt in range(1,3 if experiment=='pull_refresh' else 2):
                q=p/(experiment+'_'+str(attempt));q.mkdir();r=dict(experiment=experiment,attempt=attempt,status='ERROR',url=url,before=before)
                try:
                    baseline=rows(run,experiment);last_id=max(x['id'] for x in baseline);dump(q/'server_before.json',baseline);snap(d,q,'before')
                    if experiment=='pull_refresh' and setting.get('enabled') is False:
                        r.update(status='UNSUPPORTED',reason='Firefox native Pull to refresh setting is disabled; unchanged.');break
                    if experiment=='pull_refresh':
                        views=[n for n in nodes(d) if n.get('class')=='android.webkit.WebView']
                        if not views:raise RuntimeError('No native web-content bounds for pull gesture')
                        x1,y1,x2,y2=map(int,re.findall(r'\d+',views[0].get('bounds')));gesture=dict(start=[(x1+x2)//2,y1+150],end=[(x1+x2)//2,min(y2-150,y1+1300)],duration_ms=900)
                        dump(q/'gesture.json',gesture);touch(d,*gesture['start'],gesture['end'])
                        time.sleep(2)
                        latest=rows(run,experiment);newdocs=[json.loads(e['body_text'])['document_id'] for e in latest if e['event_type']=='mobile_response' and e['method']=='GET' and e['id']>last_id]
                        interaction=bool(newdocs and newdocs[-1]!=before['document_id']);r['real_reload_verified']=interaction
                        if interaction:setting['enabled_observed_by_real_reload']=True
                    else:
                        title='MOBILE tab_switch '+run[:8];second='MOBILE second_tab '+run[:8]
                        tray(d,args.browser,q,'tray_before_new')
                        pick(d,lambda n:any(text_is(n,t) for t in ['New tab','Add tab']) or n.get('resource-id','').endswith(('/new_tab_button','/new_tab_view')))
                        address(d,args.browser,BASE+PAGE+'?'+urlencode(dict(run_id=run,case_id='second_tab')))
                        wait(lambda:browser_events(rows(run,'second_tab')))
                        for label,name in [(title,'original_mid'),(second,'second_selected'),(title,'original_return')]:
                            tray(d,args.browser,q,'tray_'+name);choose_tab(d,label,q,name)
                        interaction=True;r['ui_sequence']='native tray/new-tab, address second page, tray original, tray second, tray original'
                    before_probe=max(e['id'] for e in rows(run,experiment))
                    pick(d,lambda n:n.get('resource-id')=='mobile-probe')
                    probe=wait(lambda:next((e for e in reversed(browser_events(rows(run,experiment))) if e['type']=='probe' and e.get('reason')=='native-probe-button' and e['event_id']>before_probe),None))
                    after=wait(lambda:(o if ready(o:=observe(rows(run,experiment),url,probe['documentId'])) and any(v['event_id']>before_probe for v in o['violations']) else None))
                    r.update(after=after,status=verdict(interaction,before,after),document_preserved=before['document_id']==after['document_id'],
                        lifecycle_after_interaction=[e for e in after['lifecycle'] if e['event_id']>last_id],reason='Native interaction and CSP evidence evaluated separately.')
                    snap(d,q,'after')
                except Exception as e:r.update(status='ERROR',reason=str(e));(q/'error.txt').write_text(traceback.format_exc(),encoding='utf-8')
                finally:
                    evidence=rows(run,experiment);dump(q/'server_events.json',evidence);dump(q/'browser_events.json',browser_events(evidence))
                    try:snap(d,q,'final')
                    except Exception:pass
                    ua=initial.get('userAgent','');r['browser_user_agent']=ua;dump(q/'result.json',r);result['attempts'].append(r)
                    status=r['status'];record=TrialResult(run_id=run,timestamp_utc=datetime.now(timezone.utc).isoformat(),trial=attempt,case_id=experiment,source_set='mobile_interaction',upstream_commit='',original_html_filename=str(FIXTURE),original_html_sha256=hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),original_json_filename='',original_json_sha256='',source_browser='not a BUIzz scenario',tested_browser='Android '+args.browser,original_corpus_url=url,adapted_url=url,csp=POLICY,response_csp_header=before['response_csp_header'],interaction_source_title=experiment,interaction_source_type='native Android touch',android_mapping='Appium native UI / W3C touch',precondition_satisfied=bool(ready(before)),navigation_success=r.get('real_reload_verified',experiment=='tab_switch' and status=='CONSISTENT'),new_tab_count=1 if experiment=='tab_switch' and status=='CONSISTENT' else 0,resulting_url=url,resulting_scheme='http',script_executed=r.get('after',before)['nonce_ran'],report_request_received=r.get('after',before)['blocked_request_reached_server'],csp_violations=r.get('after',before)['violations'],baseline_observations=before,post_observations=r,environment={'user_agent':ua,'session_id':d.session_id},evidence={'directory':str(q)},oracle_status=OracleStatus(status),execution_status=ExecutionStatus.PASS if status=='CONSISTENT' else ExecutionStatus.FAIL if status=='CANDIDATE_INCONSISTENCY' else ExecutionStatus(status),reason=r.get('reason',''),result_origin='live_device',record_type='MOBILE_INTERACTION')
                    append_result(record,root/'results.sqlite3',root/'raw/trials.jsonl');dump(p/'progress.json',result);print(json.dumps(dict(browser=args.browser,experiment=experiment,attempt=attempt,status=status,reason=r.get('reason'))),flush=True)
                if r['status']!='INCONCLUSIVE':break
                before=r.get('after',before)
    except Exception as e:
        result['error']=str(e);(p/'session_error.txt').write_text(traceback.format_exc(),encoding='utf-8')
    finally:
        if d:
            try:snap(d,p,'session_end')
            except Exception:pass
            if args.browser=='chrome':
                try:
                    d.switch_to.context(next(c for c in d.contexts if c.startswith('CHROMIUM')));dump(p/'chrome_console.json',d.get_log('browser'))
                except Exception as e:result['console_error']=str(e)
            try:d.quit();result['session_closed']=True
            except Exception as e:result['cleanup_error']=str(e)
        (p/'android_browser.log').write_text(command('adb','-s',DEVICE,'logcat','-d','-v','threadtime','-t','3000','chromium:V','GeckoConsole:V','*:S')['stdout'],encoding='utf-8')
        with LOG.open('rb') as f:f.seek(offset);(p/'appium.log').write_bytes(f.read())
        dump(p/'result.json',result)
        fields=['browser','experiment','attempt','status','real_reload_verified','document_preserved','before_document_id','after_document_id','response_csp_header','nonce_ran_before','nonce_ran_after','violations_before','violations_after','lifecycle_after_interaction','browser_user_agent','reason','evidence']
        allrows=[]
        for f in root.glob('chrome_*/result.json'):allrows.extend([dict(v,browser='chrome',evidence=str(f.parent/(v['experiment']+'_'+str(v['attempt'])))) for v in json.loads(f.read_text())['attempts']])
        for f in root.glob('firefox_*/result.json'):allrows.extend([dict(v,browser='firefox',evidence=str(f.parent/(v['experiment']+'_'+str(v['attempt'])))) for v in json.loads(f.read_text())['attempts']])
        for row in allrows:
            before=row.get('before',{});after=row.get('after',{})
            row.update(before_document_id=before.get('document_id'),after_document_id=after.get('document_id'),response_csp_header=before.get('response_csp_header'),nonce_ran_before=before.get('nonce_ran'),nonce_ran_after=after.get('nonce_ran'),violations_before=len(before.get('violations',[])),violations_after=len(after.get('violations',[])),lifecycle_after_interaction=json.dumps(row.get('lifecycle_after_interaction',[])))
        with (root/'summary.csv').open('w',newline='',encoding='utf-8-sig') as f:w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(allrows)
        print('FINISHED '+str(p),flush=True)
if __name__=='__main__':main()
