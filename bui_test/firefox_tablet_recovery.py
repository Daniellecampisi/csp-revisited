"""Visual-gated recovery runner for the remaining original Firefox tablet cases."""
from __future__ import annotations

import hashlib
import json
import csv
import re
import subprocess
import struct
import sys
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen
import xml.etree.ElementTree as ET

import firefox_tablet_remaining as prior

ROOT = prior.tablet.HERE / 'results/firefox_tablet_remaining_recovery_20261214'
GATE = ROOT / 'startup_gate'
ADB = prior.tablet.ADB
SERIAL = 'emulator-5554'

def spec_for(sid):
    return next(s for s in prior.inventory() if s['scenario_id']==sid)

def fixture_url(spec, run_id):
    return 'http://10.0.2.2:8765/render/'+spec['template']+'?'+urlencode(dict(csp=spec['policy'],run_id=run_id,case_id=spec['scenario_id']))

def verify_served(spec, url, folder):
    with urlopen(url.replace('10.0.2.2','127.0.0.1'),timeout=10) as response:
        body=response.read();headers=dict(response.headers)
    if headers.get('Content-Security-Policy')!=spec['policy'] or headers.get('X-Mobile-BUI-Template-Variant')!='upstream-original':
        raise RuntimeError('Original CSP or fixture variant mismatch')
    if body.decode('utf-8')!=Path(spec['fixture_path']).read_text(encoding='utf-8'):
        raise RuntimeError('Served fixture differs from original')
    folder.mkdir(parents=True,exist_ok=True)
    (folder/'served.html').write_bytes(body)
    prior.save(folder/'response.json',dict(headers=headers,served_sha256=hashlib.sha256(body).hexdigest(),original_sha256=spec['fixture_sha256']))

def launch(url, folder):
    command="am start -a android.intent.action.VIEW -d '"+url+"' -p org.mozilla.firefox"
    prior.save(folder/'launch.json',prior.call(ADB,'-s',SERIAL,'shell',command))
    time.sleep(3)

def gate_fixture():
    prior.tablet.verify()
    if prior.tablet.SERIAL!=SERIAL:raise RuntimeError('Wrong emulator serial')
    spec=spec_for('1681_DEPTH1');url=fixture_url(spec,'recovery_startup_gate')
    verify_served(spec,url,GATE)
    prior.save(GATE/'fixture.json',dict(spec=spec,url=url))
    launch(url,GATE)
    xml=prior.snapshot(GATE,'representative_fixture')
    prior.save(GATE/'representative_fixture_labels.json',prior.labels(xml))
    print('FIXTURE_CAPTURED '+str(GATE/'representative_fixture.png'),flush=True)

def gate_reload():
    prior.tablet.verify()
    url=json.loads((GATE/'fixture.json').read_text(encoding='utf-8'))['url']
    command="am start -a android.intent.action.VIEW -d '"+url+"' -p org.mozilla.firefox"
    prior.save(GATE/'launch_reload.json',prior.call(ADB,'-s',SERIAL,'shell',command))
    time.sleep(3)
    xml=prior.snapshot(GATE,'representative_fixture_reload')
    prior.save(GATE/'representative_fixture_reload_labels.json',prior.labels(xml))
    print('FIXTURE_RELOADED '+str(GATE/'representative_fixture_reload.png'),flush=True)

def gate_context():
    prior.tablet.verify()
    target=json.loads((GATE/'target.json').read_text(encoding='utf-8'))
    x,y=target['point']
    prior.save(GATE/'long_press.json',prior.call(ADB,'-s',SERIAL,'shell','input','touchscreen','swipe',str(x),str(y),str(x),str(y),'1500'))
    xml=prior.snapshot(GATE,'representative_context_menu')
    prior.save(GATE/'representative_context_menu_labels.json',prior.labels(xml))
    print('MENU_CAPTURED '+str(GATE/'representative_context_menu.png'),flush=True)

def gate_target():
    prior.tablet.verify()
    xml=prior.snapshot(GATE,'target_before_long_press')
    nodes=list(ET.fromstring(xml).iter())
    target=[n for n in nodes if n.get('resource-id')=='a1' and n.get('content-desc')=='click' and n.get('clickable')=='true' and n.get('package')=='org.mozilla.firefox']
    if len(target)!=1:raise RuntimeError('Expected exactly one clickable Firefox a1 parent with content-desc=click; found '+str(len(target)))
    text_child=[n for n in target[0].iter() if n is not target[0] and n.get('text')=='click' and n.get('clickable')=='false']
    if len(text_child)!=1:raise RuntimeError('Expected non-clickable click text inside a1 parent')
    source=Path(spec_for('1681_DEPTH1')['fixture_path']).read_text(encoding='utf-8')
    class Anchor(HTMLParser):
        def __init__(self):super().__init__();self.links=[];self.current=None
        def handle_starttag(self,tag,attrs):
            if tag=='a':self.current=dict(attrs=dict(attrs),text='')
        def handle_data(self,data):
            if self.current is not None:self.current['text']+=data
        def handle_endtag(self,tag):
            if tag=='a' and self.current is not None:self.links.append(self.current);self.current=None
    parser=Anchor();parser.feed(source)
    links=[x for x in parser.links if x['attrs'].get('id')=='a1' and x['text'].strip()=='click']
    if len(links)!=1 or not links[0]['attrs'].get('href','').startswith('data:'):
        raise RuntimeError('Original HTML does not contain unique #a1 data link with click text')
    png=(GATE/'target_before_long_press.png').read_bytes()
    width,height=struct.unpack('>II',png[16:24])
    x,y=prior.center(target[0])
    if not (0<=x<width and 300<=y<height):raise RuntimeError('Target bounds outside rendered page area')
    prior.save(GATE/'target.json',dict(point=[x,y],node=target[0].attrib,text_child=text_child[0].attrib,
        original_html_anchor=links[0],screenshot_size=[width,height],source_sha256=hashlib.sha256(source.encode('utf-8')).hexdigest()))
    print('TARGET_VERIFIED '+str(GATE/'target_before_long_press.png')+' '+str((x,y)),flush=True)

def gate_audit():
    target=json.loads((GATE/'target.json').read_text(encoding='utf-8'))
    xml=ET.parse(GATE/'representative_context_menu.xml')
    title=[n for n in xml.iter() if n.get('resource-id')=='org.mozilla.firefox:id/titleView' and n.get('package')=='org.mozilla.firefox']
    actions=[n for n in xml.iter() if n.get('resource-id')=='org.mozilla.firefox:id/labelView' and n.get('package')=='org.mozilla.firefox' and n.get('text')]
    expected=target['original_html_anchor']['attrs']['href']
    if len(title)!=1 or title[0].get('text')!=expected or len(actions)<2:
        raise RuntimeError('Native Firefox link menu is absent, unpopulated, or for a different link')
    prior.save(GATE/'menu_entries.json',dict(link_title=title[0].get('text'),
        entries=[dict(text=n.get('text'),bounds=n.get('bounds')) for n in actions],
        title_bounds=title[0].get('bounds'),
        link_node=target['node'],gesture=json.loads((GATE/'long_press.json').read_text(encoding='utf-8'))))
    prior.save(GATE/'status.json',dict(startup_gate_8='PASSED',representative_case='1681_DEPTH1',
        campaign_cases_executed=0,visual_menu_verified=True,
        native_menu_entries=[n.get('text') for n in actions],
        evidence=['target_before_long_press.png','target_before_long_press.xml','target.json','long_press.json',
                  'representative_context_menu.png','representative_context_menu.xml','menu_entries.json']))
    print('GATE_8_PASSED '+', '.join(n.get('text') for n in actions),flush=True)

def stamp():return datetime.now(timezone.utc).isoformat()

def screen_guard(path):
    raw=path.read_bytes()
    if not raw.startswith(b'\x89PNG\r\n\x1a\n') or len(raw)<25000:
        raise RuntimeError('DISPLAY_STOP: screenshot is missing or visually blank-sized; stop campaign')
    width,height=struct.unpack('>II',raw[16:24])
    if (width,height)!=(2560,1600):raise RuntimeError('DISPLAY_STOP: unexpected screenshot dimensions')

def original_anchor(spec):
    class Anchor(HTMLParser):
        def __init__(self):super().__init__();self.links=[];self.current=None
        def handle_starttag(self,tag,attrs):
            if tag=='a':self.current=dict(attrs=dict(attrs),text='')
        def handle_data(self,data):
            if self.current is not None:self.current['text']+=data
        def handle_endtag(self,tag):
            if tag=='a' and self.current is not None:self.links.append(self.current);self.current=None
    parser=Anchor();parser.feed(Path(spec['fixture_path']).read_text(encoding='utf-8'))
    links=[x for x in parser.links if x['attrs'].get('id')=='a1' and x['text'].strip()=='click']
    if len(links)!=1:raise RuntimeError('Original fixture lacks unique #a1 click link')
    return links[0]

def link_node(xml):
    nodes=list(ET.fromstring(xml).iter())
    selected=[n for n in nodes if n.get('resource-id')=='a1' and n.get('content-desc')=='click' and n.get('clickable')=='true' and n.get('package')=='org.mozilla.firefox']
    if len(selected)!=1:raise RuntimeError('Firefox original #a1 clickable parent unavailable: '+str(len(selected)))
    children=[n for n in selected[0].iter() if n is not selected[0] and n.get('text')=='click' and n.get('clickable')=='false']
    if len(children)!=1:raise RuntimeError('Firefox #a1 child text mismatch')
    return selected[0],children[0]

def campaign_environment():
    prior.tablet.verify()
    if prior.tablet.SERIAL!=SERIAL:raise RuntimeError('Wrong serial for recovery campaign')
    package=prior.tablet.adb('shell','dumpsys','package','org.mozilla.firefox')
    if 'versionName=162.0' not in package:raise RuntimeError('Firefox 162.0 not installed')
    prior.save(ROOT/'environment.json',dict(timestamp_utc=stamp(),serial=SERIAL,
        avd=prior.tablet.adb('emu','avd','name').splitlines()[0],
        android=prior.tablet.adb('shell','getprop','ro.build.version.release').strip(),
        api=prior.tablet.adb('shell','getprop','ro.build.version.sdk').strip(),
        abi=prior.tablet.adb('shell','getprop','ro.product.cpu.abilist').strip(),
        firefox_package='org.mozilla.firefox',firefox_dumpsys=package,
        input_devices=prior.tablet.adb('shell','getevent','-lp'),
        startup_gate=str(GATE/'status.json')))

def run_case(sid):
    if sid not in prior.IDS:raise RuntimeError('Not one of the requested 31 IDs')
    prior.tablet.verify()
    spec=spec_for(sid);anchor=original_anchor(spec)
    out=ROOT/'cases'/sid
    out.mkdir(parents=True,exist_ok=False)
    result=dict(spec,start_utc=stamp(),classification='INCONCLUSIVE',csp_status='NOT_RUN',csp_evidence_usable=False,
                stage='fixture',evidence_dir=str(out.relative_to(ROOT)))
    try:
        url=fixture_url(spec,'recovery_'+sid+'_'+str(int(time.time())))
        result['fixture_url']=url
        verify_served(spec,url,out)
        launch(url,out)
        result['stage']='page_capture'
        before=prior.snapshot(out,'before')
        screen_guard(out/'before.png')
        if 'Firefox crashed. Send a report?' in prior.labels(before):raise RuntimeError('FIREFOX_STOP: native crash report dialog')
        parent,child=link_node(before)
        result['target']=dict(parent=parent.attrib,child=child.attrib,original_anchor=anchor,point=prior.center(parent))
        x,y=result['target']['point']
        if not (0<=x<2560 and 300<=y<1600):raise RuntimeError('Target bounds outside visible page')
        result['stage']='interaction'
        if spec['original_action']=='Middle click':
            from tablet_input import Console
            with (out/'getevent.txt').open('wb') as stream:
                proc=subprocess.Popen([ADB,'-s',SERIAL,'shell','getevent','-lt'],stdout=stream,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
                console=None
                try:
                    time.sleep(.25);console=Console();result['middle_injection']=console.button('BTN_MIDDLE');time.sleep(.5)
                finally:
                    if console:console.close()
                    proc.terminate();proc.wait(timeout=5)
            after=prior.snapshot(out,'after_middle')
            screen_guard(out/'after_middle.png')
            if 'Firefox crashed. Send a report?' in prior.labels(after):raise RuntimeError('FIREFOX_STOP: native crash report dialog')
            kernel=(out/'getevent.txt').read_text(encoding='utf-8',errors='replace')
            result['kernel_middle_received']='BTN_MIDDLE' in kernel
            if any('OK' not in x['response'] for x in result['middle_injection']):
                result.update(classification='INFRASTRUCTURE_ERROR',reason='Emulator console rejected genuine middle-button command')
            elif result['kernel_middle_received']:
                result.update(classification='INCONCLUSIVE',reason='Kernel middle-button event observed; Firefox receipt and target activation unverified')
            else:
                result.update(classification='INPUT_UNAVAILABLE',reason='Genuine BTN_MIDDLE sent; no kernel or Firefox middle-button delivery verified; no touch substitute')
            cleanup_xml=after
        else:
            result['long_press']=prior.call(ADB,'-s',SERIAL,'shell','input','touchscreen','swipe',str(x),str(y),str(x),str(y),'1500')
            menu=prior.snapshot(out,'context_menu')
            screen_guard(out/'context_menu.png')
            if 'Firefox crashed. Send a report?' in prior.labels(menu):raise RuntimeError('FIREFOX_STOP: native crash report dialog')
            nodes=list(ET.fromstring(menu).iter())
            titles=[n for n in nodes if n.get('resource-id')=='org.mozilla.firefox:id/titleView' and n.get('package')=='org.mozilla.firefox']
            actions=[n for n in nodes if n.get('resource-id')=='org.mozilla.firefox:id/labelView' and n.get('package')=='org.mozilla.firefox' and n.get('text')]
            result['menu']=dict(title=[n.get('text') for n in titles],entries=[n.get('text') for n in actions],
                nodes=[n.attrib for n in actions])
            title=titles[0].get('text','') if len(titles)==1 else ''
            title_matches=(title==anchor['attrs']['href']) if spec['source_set']=='data' else bool(re.fullmatch(r'blob:http://10\.0\.2\.2:8765/[0-9a-f-]+',title))
            if len(titles)!=1 or not title_matches or len(actions)<2:
                raise RuntimeError('Correct populated Firefox native link menu not verified')
            exact={
                'Open link in a split window':{'Open in split window','Open link in split window'},
                'Open link in new window':{'Open in new window','Open link in new window'},
                'Open link in incognito window':{'Open in incognito window','Open in private window','Open link in private window'},
            }[spec['original_action']]
            choices=[n for n in actions if n.get('text') in exact]
            if choices:
                result.update(classification='INCONCLUSIVE',reason='Original action offered; requires separate native execution and CSP observation',offered_actions=[n.get('text') for n in choices])
            else:
                result.update(classification='ACTION_NOT_OFFERED',reason='Visibly populated native Firefox menu lacks the original browser action')
            prior.tablet.adb('shell','input','keyevent','4')
            cleanup_xml=prior.snapshot(out,'after_menu_dismissal')
            screen_guard(out/'after_menu_dismissal.png')
        # Close only this campaign-created tab after its evidence is saved, keeping
        # Firefox's tab count bounded without touching pre-existing tabs.
        cleanup_nodes=list(ET.fromstring(cleanup_xml).iter())
        address=[n for n in cleanup_nodes if n.get('resource-id')=='ADDRESSBAR_URL_BOX' and sid in n.get('content-desc','')]
        close=[n for n in cleanup_nodes if n.get('content-desc','').startswith('Close tab ') and n.get('clickable')=='true']
        if len(address)==1 and len(close)==1:
            cx,cy=prior.center(close[0])
            result['cleanup_close_current_case_tab']=dict(point=[cx,cy],node=close[0].attrib,
                command=prior.call(ADB,'-s',SERIAL,'shell','input','tap',str(cx),str(cy)))
        else:
            result['cleanup_note']='Current case tab could not be uniquely identified; left open'
        result['stage']='complete'
    except Exception as error:
        result['reason']=type(error).__name__+': '+str(error)
        result['classification']='INFRASTRUCTURE_ERROR'
        if str(error).startswith(('DISPLAY_STOP','FIREFOX_STOP')):
            result['stop_campaign']=True
        for name in ('before.png','after_middle.png','context_menu.png','after_menu_dismissal.png'):
            image=out/name
            if image.exists() and image.stat().st_size<25000:
                result['stop_campaign']=True
                result['reason']+='; DISPLAY_STOP: '+name+' is blank-sized'
    finally:
        result['end_utc']=stamp()
        prior.save(out/'result.json',result)
        log=prior.tablet.command(ADB,'-s',SERIAL,'logcat','-d','-v','time','-t','250')
        (out/'android_logcat_tail.txt').write_text(log['stdout']+log['stderr'],encoding='utf-8')
        finalize()
    print(sid+' '+result['classification']+' '+result.get('reason',''),flush=True)
    if result.get('stop_campaign'):raise SystemExit(3)

def finalize():
    rows=[]
    for sid in prior.IDS:
        path=ROOT/'cases'/sid/'result.json'
        rows.append(json.loads(path.read_text(encoding='utf-8')) if path.exists() else dict(scenario_id=sid,original_action=spec_for(sid)['original_action'],classification='INCONCLUSIVE',csp_status='NOT_RUN',csp_evidence_usable=False,reason='Not attempted'))
    keys=['scenario_id','source_set','source_browser','template','original_action','classification','csp_status','csp_evidence_usable','reason','start_utc','end_utc','evidence_dir','fixture_url','policy','scenario_sha256','fixture_sha256']
    with (ROOT/'scenario_results.csv').open('w',encoding='utf-8',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=keys,extrasaction='ignore');writer.writeheader();writer.writerows(rows)
    grouped={}
    for row in rows:
        key=row['original_action'];grouped.setdefault(key,{})[row['classification']]=grouped.setdefault(key,{}).get(row['classification'],0)+1
    prior.save(ROOT/'summary_counts.json',grouped)
    fields=['EXECUTED_NATIVE','ACTION_NOT_OFFERED','INPUT_UNAVAILABLE','ADAPTATION_ONLY','INFRASTRUCTURE_ERROR','INCONCLUSIVE']
    lines=['# Firefox tablet recovery campaign','',
        'Original BUIzz fixtures and CSP headers are served unchanged. Menu availability is not a CSP verdict.','',
        '| Original action | '+' | '.join(fields)+' |',
        '|---|'+''.join('---:|' for _ in fields)]
    for action,counts in grouped.items():
        lines.append('| '+action+' | '+' | '.join(str(counts.get(field,0)) for field in fields)+' |')
    usable=[r['scenario_id'] for r in rows if r.get('csp_evidence_usable')]
    lines.extend(['','Usable CSP evidence: '+(', '.join(usable) if usable else 'none.'),'',
        'See `scenario_results.csv`, `environment.json`, and `cases/<ID>/` for original fixture checks, screenshots, XML, input or menu records, and Android log tails.'])
    (ROOT/'summary.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')

def campaign():
    if json.loads((GATE/'status.json').read_text(encoding='utf-8')).get('startup_gate_8')!='PASSED':
        raise RuntimeError('Visual startup gate 8 has not passed')
    campaign_environment()
    for sid in prior.IDS:
        if (ROOT/'cases'/sid/'result.json').exists():
            print(sid+' already complete',flush=True)
            continue
        run_case(sid)
    print('RECOVERY_CAMPAIGN_COMPLETE',flush=True)

if __name__=='__main__':
    if sys.argv[1:]==['--gate-fixture']:
        gate_fixture()
    elif sys.argv[1:]==['--gate-context']:
        gate_context()
    elif sys.argv[1:]==['--gate-target']:
        gate_target()
    elif sys.argv[1:]==['--gate-reload']:
        gate_reload()
    elif sys.argv[1:]==['--gate-audit']:
        gate_audit()
    elif sys.argv[1:]==['--campaign-environment']:
        campaign_environment()
    elif len(sys.argv)==3 and sys.argv[1]=='--case':
        run_case(sys.argv[2])
    elif sys.argv[1:]==['--campaign']:
        campaign()
    else:raise SystemExit('Use a gate command, --campaign-environment, --case ID, or --campaign')
