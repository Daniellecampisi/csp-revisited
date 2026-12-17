"""Original 42 scenario inventory and native Android context-menu execution."""
import argparse, collections, hashlib, json, re, time, traceback, uuid
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qs, unquote
import xml.etree.ElementTree as ET
import tablet_night as t
import csp_expansion as suite

def inventory():
    rows=[]
    for path in sorted((t.HERE/'corpus/upstream_original/scenarios').glob('*/*.json')):
        raw=json.loads(path.read_text());source=urlsplit(raw['corpus']);template=source.path.rsplit('/',1)[1]
        html=t.HERE/'corpus/upstream_original/html'/(template+'.html')
        rows.append(dict(scenario_id=path.stem,source_set=path.parent.name,source_browser=raw['browser'],original_action=raw['useraction'][0]['interaction']['title'],
            scenario_path=str(path),scenario_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),fixture_path=str(html),
            fixture_sha256=hashlib.sha256(html.read_bytes()).hexdigest(),template=template,
            policy=parse_qs(source.query)['csp'][0],original_url=raw['corpus'],selector=raw['useraction'][0]['tag']))
    assert len(rows)==42
    return rows

def execute(root,only=None):
    global suite
    suite=t.configure_existing();t.DISCOVERY_ROOT=root
    rows=inventory();t.dump(root/'original_42_inventory.json',rows)
    if only:
        assert set(only)<={r['scenario_id'] for r in rows}
        rows=[r for r in rows if r['scenario_id'] in only]
    from mobile_bui.scenario_loader import parse_scenario
    from mobile_bui.document_oracle import evaluate
    from browser_final import DOC
    mouse_verified=False;mouse_method=None
    for proof in root.glob('framework_mouse_*/middle/result.json'):
        observation=json.loads(proof.read_text())
        events=observation.get('after',{}).get('events',[])
        if any(e.get('type') in {'auxclick','mousedown','pointerdown'} and e.get('button')==1 and e.get('trusted') for e in events):mouse_verified=True;mouse_method='framework'
    if not mouse_verified:
        for proof in root.glob('native_mouse_*/middle/result.json'):
            events=json.loads(proof.read_text()).get('after',{}).get('events',[])
            if any(e.get('type') in {'auxclick','mousedown','pointerdown'} and e.get('button')==1 and e.get('trusted') for e in events):mouse_verified=True;mouse_method='uiautomator'
    # Console mouse proof must establish Chrome receipt before enabling middle click.
    for spec in rows:
        out=root/'corpus_trials'/(spec['scenario_id']+'__'+uuid.uuid4().hex[:8]);out.mkdir(parents=True)
        r=dict(spec,status='INCONCLUSIVE',execution_status='NOT_RUN',mapping='Android long-press context-menu adaptation',evidence_path=str(out))
        b=None;cdp=None;port=None;initial=[]
        try:
            if spec['original_action']=='Middle click' and not mouse_verified:
                r.update(status='UNSUPPORTED',execution_status='BROWSER_ACTION_UNAVAILABLE',mapping='No verified genuine console middle button in Chrome; no long-press substitution')
                continue
            b=t.session();d=b.d;initial=d.window_handles;home=d.current_window_handle
            port=t.adb('forward','tcp:0','localabstract:chrome_devtools_remote').strip()
            url='http://10.0.2.2:8765/render/'+spec['template']+'?'+urlencode(dict(csp=spec['policy'],run_id=uuid.uuid4().hex,case_id=spec['scenario_id']))
            raw,headers=suite.get(url.replace(suite.BASE,suite.HOST));r.update(url=url,response_headers=headers,delivered_sha256=hashlib.sha256(raw).hexdigest())
            assert headers.get('Content-Security-Policy')==spec['policy']
            d.get(url)
            targets=json.loads(suite.get('http://127.0.0.1:'+port+'/json/list')[0]);target=next(x for x in targets if x.get('url')==url and x['type']=='page')
            cdp=suite.CDP(target['webSocketDebuggerUrl']);cdp.call('Accessibility.enable');r['browser_version']=cdp.call('Browser.getVersion')
            cdp.call('Page.reload',{'ignoreCache':True});time.sleep(.7)
            r['accessibility']=cdp.call('Accessibility.getFullAXTree')
            link=d.find_element('css selector',spec['selector']);href=link.get_attribute('href')
            r.update(href=href,before=json.loads(d.execute_script('return '+DOC)),baseline_logs=d.get_log('browser'))
            if spec['original_action']=='Open link in new window':
                r['activity_before']=t.adb('shell','dumpsys','activity','activities')
            if spec['original_action']=='Middle click':
                from tablet_input import framework_mouse,native_mouse
                point=t.tablet_target(b,out,spec['selector'].lstrip('#'))
                r['gesture']=framework_mouse(root,point['x'],point['y'],4) if mouse_method=='framework' else native_mouse(b,point['x'],point['y'],1)
                r['mapping']='Original middle-button action via '+mouse_method+' mouse-source injection; console route remains unverified'
                r['selected_label']='genuine middle button'
                time.sleep(1)
                nodes=[]
            else:
                r['gesture']=b.tap(out,spec['selector'].lstrip('#'),long=True)
                xml=b.snap(out,'context_menu');nodes=list(ET.fromstring(xml).iter())
                for retry in range(4):
                    if any(n.get('text') for n in nodes):break
                    time.sleep(.5);xml=b.snap(out,'context_menu_retry_'+str(retry));nodes=list(ET.fromstring(xml).iter())
                r['menu_labels']=[n.get('text') for n in nodes if n.get('text')]
            labels={
                'Open link in new tab':{'Open in new tab','Open in new tab in group'},
                'Open link in new window':{'Open in new window'},
                'Open link in split window':{'Open in split screen','Open in split view','Open in other window'},
                'Open link in a split window':{'Open in split screen','Open in split view','Open in other window'},
                'Open link in incognito window':{'Open in incognito tab','Open in Incognito tab'},
            }.get(spec['original_action'],set())
            candidates=[n for n in nodes if n.get('text') in labels]
            candidates.sort(key=lambda n:1 if n.get('text')=='Open in new tab in group' else 0)
            if not candidates and spec['original_action']!='Middle click':
                t.adb('shell','input','keyevent','4')
                r.update(status='UNSUPPORTED',execution_status='BROWSER_ACTION_UNAVAILABLE',reason='Exact corresponding native action absent from populated menu')
                known_menu=any('context_menu' in n.get('resource-id','') for n in nodes) or sum(label in r['menu_labels'] for label in ['Copy link address','Copy link text','Share link','Download link'])>=2
                if not known_menu:
                    r.update(status='ERROR',execution_status='INFRASTRUCTURE_FAILURE',reason='No native context menu identified')
                continue
            if candidates:
                choice=candidates[0];r['selected_label']=choice.get('text')
                coords=list(map(int,re.findall(r'\d+',choice.get('bounds'))));t.adb('shell','input','tap',str((coords[0]+coords[2])//2),str((coords[1]+coords[3])//2));time.sleep(1)
            r['handles_after']=d.window_handles;r['documents']=[]
            for handle in d.window_handles:
                if handle not in initial:
                    d.switch_to.window(handle);doc=json.loads(d.execute_script('return '+DOC));r['documents'].append(dict(handle=handle,document=doc))
            logs=d.get_log('browser');r['browser_logs']=logs
            matching=next((x['document'] for x in r['documents'] if unquote(x['document']['url'])==unquote(href)),{})
            case=parse_scenario(Path(spec['scenario_path']),spec['source_set'])
            verdict,execution,reason,observation=evaluate(case,href=href,document=matching,logs=logs,reports=[],baseline_reports=[],telemetry_complete=False)
            # Original external HTTPS collector is not mapped: never assert complete telemetry.
            r.update(status=verdict.value,execution_status='EXECUTED_WITHOUT_SUFFICIENT_CSP_OBSERVATION',oracle_observation=observation,reason=reason,
                interaction_completed=bool(matching),mapping=r['mapping'] if spec['original_action']=='Middle click' else 'Android-specific adaptation: '+r['selected_label'])
            if spec['original_action']=='Open link in new window':
                r['activity_after']=t.adb('shell','dumpsys','activity','activities')
                from mobile_bui.runner import resumed_chrome_tasks
                before_tasks=resumed_chrome_tasks(r['activity_before']);after_tasks=resumed_chrome_tasks(r['activity_after'])
                r['native_window_transition']=dict(before_resumed_tasks=before_tasks,after_resumed_tasks=after_tasks,distinct_task_verified=bool(set(after_tasks)-set(before_tasks)))
                r['reason']=('Distinct Chrome task verified; ' if r['native_window_transition']['distinct_task_verified'] else 'Window identity unverified; ')+reason
            b.snap(out,'after')
        except Exception as e:r.update(status='ERROR',execution_status='INFRASTRUCTURE_FAILURE',reason=str(e),exception=traceback.format_exc())
        finally:
            if cdp:t.dump(out/'cdp_events.json',cdp.events);cdp.close()
            if b:
                try:
                    for handle in b.d.window_handles:
                        if handle not in initial:b.d.switch_to.window(handle);b.d.close()
                    b.d.switch_to.window(home)
                except Exception:pass
                try:b.close()
                except Exception:pass
            if port:t.adb('forward','--remove','tcp:'+port)
            t.dump(out/'result.json',r);print('CORPUS '+spec['scenario_id']+' '+r['status'],flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True,type=Path);ap.add_argument('--only',nargs='*');args=ap.parse_args();t.verify();execute(args.root.resolve(),args.only)
