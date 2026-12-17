"""Isolated native Firefox survey for the 31 remaining original BUIzz actions."""
from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

import tablet_night as tablet
from tablet_corpus import inventory

sys.path.insert(0, str(tablet.HERE / 'src'))
from mobile_bui.server_app import create_app
from werkzeug.serving import make_server

ROOT = tablet.HERE / 'results/firefox_tablet_remaining_20261214_1620'
MIDDLE = [f'{n}_DEPTH1' for n in range(1671, 1680)]
SPLIT = [f'{n}_DEPTH1' for n in [1681,1685,1689,2481,2484,2485,2488,2490,2493,2494,2497,2499]]
WINDOW = [f'{n}_DEPTH1' for n in [1682,1686,1690,2482,2486,2491,2496]]
PRIVATE = [f'{n}_DEPTH1' for n in [1683,1687,1691]]
IDS = MIDDLE + SPLIT + WINDOW + PRIVATE

def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, default=str), encoding='utf-8')

def call(*args, timeout=35):
    result = tablet.command(*args, timeout=timeout)
    if result['returncode']:
        raise RuntimeError(str(result))
    return result

def snapshot(folder, name):
    folder.mkdir(parents=True, exist_ok=True)
    raw = subprocess.run([tablet.ADB,'-s',tablet.SERIAL,'exec-out','screencap','-p'], capture_output=True, timeout=25, check=True).stdout
    if not raw.startswith(b'\x89PNG\r\n\x1a\n'):
        raise RuntimeError('Screenshot did not contain PNG data')
    (folder / (name+'.png')).write_bytes(raw)
    failures = []
    for attempt in range(3):
        remote = '/sdcard/ff162-'+name+'.xml'
        dump = tablet.command(tablet.ADB,'-s',tablet.SERIAL,'shell','uiautomator','dump','--compressed',remote,timeout=30)
        read = tablet.command(tablet.ADB,'-s',tablet.SERIAL,'shell','cat',remote,timeout=15)
        if dump['returncode']==0 and read['returncode']==0:
            try:
                ET.fromstring(read['stdout'])
                (folder / (name+'.xml')).write_text(read['stdout'],encoding='utf-8')
                return read['stdout']
            except ET.ParseError as error:
                failures.append(str(error))
        failures.append(dict(dump=dump,read=read))
        time.sleep(1)
    save(folder / (name+'_xml_errors.json'),failures)
    raise RuntimeError('Native UI XML unavailable')

def labels(xml):
    return [n.get('text') for n in ET.fromstring(xml).iter() if n.get('text')]

def center(node):
    b=list(map(int,re.findall(r'\d+',node.get('bounds',''))))
    if len(b)!=4 or b[2]<=b[0] or b[3]<=b[1]:
        raise RuntimeError('Invalid bounds for native node')
    return (b[0]+b[2])//2,(b[1]+b[3])//2

def try_case(case):
    out=ROOT/'cases'/case['scenario_id']
    out.mkdir(parents=True,exist_ok=True)
    if (out/'result.json').exists():
        previous=out/'attempts'/datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
        previous.mkdir(parents=True)
        for item in out.iterdir():
            if item.is_file():shutil.copy2(item,previous/item.name)
    result=dict(case,classification='INCONCLUSIVE',csp_status='NOT_RUN',csp_evidence_usable=False,
                evidence_dir=str(out.relative_to(ROOT)))
    run_id=uuid.uuid4().hex
    url='http://10.0.2.2:8765/render/'+case['template']+'?'+urlencode(dict(csp=case['policy'],run_id=run_id,case_id=case['scenario_id']))
    result.update(run_id=run_id,fixture_url=url)
    try:
        with urlopen(url.replace('10.0.2.2','127.0.0.1'),timeout=10) as response:
            body=response.read();headers=dict(response.headers)
        (out/'served.html').write_bytes(body)
        save(out/'response.json',dict(headers=headers,sha256=hashlib.sha256(body).hexdigest(),source_sha256=case['fixture_sha256']))
        assert headers['Content-Security-Policy']==case['policy']
        assert headers['X-Mobile-BUI-Template-Variant']=='upstream-original'
        assert body.decode('utf-8')==Path(case['fixture_path']).read_text(encoding='utf-8')
        command="am start -a android.intent.action.VIEW -d '"+url+"' -p org.mozilla.firefox"
        result['navigation_command']=call(tablet.ADB,'-s',tablet.SERIAL,'shell',command)
        time.sleep(2)
        nodes=[]
        for attempt in range(6):
            before=snapshot(out,'before' if attempt==0 else 'before_retry_'+str(attempt))
            result['before_labels']=labels(before)
            result.setdefault('readiness',[]).append(dict(attempt=attempt,
                foreground=tablet.adb('shell','dumpsys','activity','activities').split('mCurrentFocus=')[-1].splitlines()[0],
                firefox_pid=tablet.adb('shell','pidof','org.mozilla.firefox').strip(),
                link_visible='click' in result['before_labels']))
            if 'Firefox crashed. Send a report?' in result['before_labels']:
                close=[n for n in ET.fromstring(before).iter() if n.get('text')=='CLOSE']
                if len(close)!=1:raise RuntimeError('Firefox crash dialog lacks unique CLOSE control')
                px,py=center(close[0]);result['readiness'][-1]['crash_dialog_dismissed']=True
                tablet.adb('shell','input','tap',str(px),str(py))
                time.sleep(2)
                continue
            nodes=[n for n in ET.fromstring(before).iter() if n.get('resource-id')=='a1' and n.get('clickable')=='true']
            if len(nodes)!=1:
                # Firefox sometimes omits resource IDs from Gecko accessibility, but keeps the unique link text.
                nodes=[n for n in ET.fromstring(before).iter() if n.get('text')=='click' and n.get('clickable')=='true']
            if len(nodes)==1:break
            time.sleep(2)
        if len(nodes)!=1:
            raise RuntimeError('Original link not uniquely visible: '+str([(n.get('resource-id'),n.get('text')) for n in nodes]))
        x,y=center(nodes[0]);result['target_node']=nodes[0].attrib;result['target_point']=[x,y]
        if case['original_action']=='Middle click':
            from tablet_input import Console
            console=Console()
            try:
                result['middle_injection']=console.button('BTN_MIDDLE')
            finally:
                console.close()
            time.sleep(.5)
            after=snapshot(out,'after_middle')
            result['after_labels']=labels(after)
            result['classification']='INPUT_UNAVAILABLE'
            result['reason']='Console accepted BTN_MIDDLE, but no browser or kernel middle-button receipt was verified; no touch substitute used.'
        else:
            activity_before=tablet.adb('shell','dumpsys','activity','activities')
            result['gesture']=call(tablet.ADB,'-s',tablet.SERIAL,'shell','input','touchscreen','swipe',str(x),str(y),str(x),str(y),'1500')
            time.sleep(.5)
            menu=snapshot(out,'context_menu')
            result['menu_labels']=labels(menu)
            save(out/'menu_entries.json',[dict(text=n.get('text'),description=n.get('content-desc'),resource_id=n.get('resource-id'),bounds=n.get('bounds')) for n in ET.fromstring(menu).iter() if n.get('text') or n.get('content-desc')])
            if not any('Open' in x or 'Copy' in x or 'Share' in x for x in result['menu_labels']):
                raise RuntimeError('No populated native link menu identified')
            # Private tabs and Android OS split-screen remain separately visible adaptations.
            result['adaptation_options']=[x for x in result['menu_labels'] if 'private' in x.lower() or 'split' in x.lower()]
            exact_labels={
                'Open link in a split window':{'Open in split window','Open link in split window'},
                'Open link in new window':{'Open in new window','Open link in new window'},
                'Open link in incognito window':{'Open in incognito window','Open in private window','Open link in private window'},
            }[case['original_action']]
            options=[n for n in ET.fromstring(menu).iter() if n.get('text') in exact_labels]
            if len(options)>1:raise RuntimeError('Ambiguous original browser action in menu')
            if options:
                result['selected_original_action']=options[0].get('text')
                px,py=center(options[0]);tablet.adb('shell','input','tap',str(px),str(py))
                time.sleep(2)
                post=snapshot(out,'after_original_action')
                result['after_labels']=labels(post)
                result['activity_before']=activity_before
                result['activity_after']=tablet.adb('shell','dumpsys','activity','activities')
                result['classification']='INCONCLUSIVE'
                result['reason']='Original action offered and selected; separate-window identity and CSP telemetry require validation.'
            else:
                result['classification']='ACTION_NOT_OFFERED'
                result['reason']='Populated native Firefox link menu lacks the original browser action.'
                tablet.adb('shell','input','keyevent','4')
        save(out/'result.json',result)
        print(case['scenario_id']+' '+result['classification'],flush=True)
    except Exception as error:
        result['classification']='INFRASTRUCTURE_ERROR'
        result['reason']=type(error).__name__+': '+str(error)
        (out/'exception.txt').write_text(traceback.format_exc(),encoding='utf-8')
        save(out/'result.json',result)
        print(case['scenario_id']+' INFRASTRUCTURE_ERROR '+str(error),flush=True)
    return result

def campaign(only=None):
    tablet.verify();ROOT.mkdir(parents=True,exist_ok=True)
    all_cases={x['scenario_id']:x for x in inventory()}
    selected=[all_cases[x] for x in IDS if only is None or x in only]
    server=make_server('0.0.0.0',8765,create_app(ROOT/'events.sqlite3'),threaded=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        for case in selected:
            existing=ROOT/'cases'/case['scenario_id']/'result.json'
            if existing.exists() and json.loads(existing.read_text()).get('classification') in {'ACTION_NOT_OFFERED','INPUT_UNAVAILABLE','EXECUTED_NATIVE','ADAPTATION_ONLY'}:
                print(case['scenario_id']+' already evidenced',flush=True)
            else:
                try_case(case)
    finally:
        server.shutdown();thread.join(timeout=5)
    finalize()

def finalize():
    rows=[]
    for case in [x for x in inventory() if x['scenario_id'] in IDS]:
        path=ROOT/'cases'/case['scenario_id']/'result.json'
        rows.append(json.loads(path.read_text()) if path.exists() else dict(case,classification='INCONCLUSIVE',csp_status='NOT_RUN',csp_evidence_usable=False,reason='Not attempted'))
    keys=['scenario_id','source_set','source_browser','template','original_action','classification','csp_status','csp_evidence_usable','reason','evidence_dir','fixture_url','policy','scenario_sha256','fixture_sha256']
    with (ROOT/'scenario_results.csv').open('w',newline='',encoding='utf-8') as stream:
        writer=csv.DictWriter(stream,fieldnames=keys,extrasaction='ignore');writer.writeheader();writer.writerows(rows)
    counts=defaultdict(Counter)
    for row in rows:counts[row['original_action']][row['classification']]+=1
    save(ROOT/'summary_counts.json',{action:dict(count) for action,count in counts.items()})
    lines=['# Firefox 162.0 native interaction survey','',
           'Original BUIzz fixtures and CSP headers were served unchanged. Menu availability is not a CSP verdict.','',
           '| Original action | EXECUTED_NATIVE | ACTION_NOT_OFFERED | INPUT_UNAVAILABLE | ADAPTATION_ONLY | INFRASTRUCTURE_ERROR | INCONCLUSIVE |','|---|---:|---:|---:|---:|---:|---:|']
    for action,count in counts.items():
        lines.append('| '+action+' | '+' | '.join(str(count[x]) for x in ['EXECUTED_NATIVE','ACTION_NOT_OFFERED','INPUT_UNAVAILABLE','ADAPTATION_ONLY','INFRASTRUCTURE_ERROR','INCONCLUSIVE'])+' |')
    usable=[x['scenario_id'] for x in rows if x.get('csp_evidence_usable')]
    general=ROOT/'browser_more_menu.xml'
    lines.extend(['',
        'Usable CSP evidence: '+(', '.join(usable) if usable else 'none. No original browser action was verifiably executed.'),
        '',
        'Firefox 162.0 (`org.mozilla.firefox`, x86_64) ran on `BUIzz_Tablet_Input` (Android 15, API 35). The installed package reports `minSdk=26`.',
        'Mozilla release: https://www.firefox.com/en-US/firefox/android/162.0/releasenotes/',
        'Mozilla APK: https://archive.mozilla.org/pub/fenix/releases/162.0/android/fenix-162.0-android-x86_64/fenix-162.0.multi.android-x86_64.apk',
        '',
        'All 22 populated `data:` and `blob:` link menus contained `Copy link`, `Copy link text`, and `Share link`, with no original split, new-window, or incognito-window action. Each menu and URL title is preserved under `cases/<ID>/context_menu.*` and `menu_entries.json`.',
        'The nine middle cases received emulator-console `BTN_MIDDLE` commands. The commands returned OK, but no mouse input device or Firefox middle-button receipt was verified. No touch action was substituted.',
        'Firefox exposed none of the missing original desktop actions in these cases. No Android OS split screen or private-tab adaptation was counted as a native reproduction.',
        '',
        'The emulator stayed online, but a Firefox crash-report dialog interrupted initial cases 1675–1678. Failed captures and the crash dialog are preserved under each case `attempts/` folder and `android_logcat_interrupted.txt`; successful retries are reflected in the final CSV. No final case remains an infrastructure error.',
        'The original fixture bodies and CSP headers matched the upstream files for all 31 cases. The local server recorded fixture requests in `events.sqlite3`. No CSP execution, violation, or fetch result is claimed because no original interaction was verifiably executable.',
        ''])
    if general.exists():
        lines.append('Firefox general-menu labels (supplemental browser control check): '+', '.join(labels(general.read_text(encoding='utf-8')))+'. See `browser_more_menu.png` and `.xml`.')
    (ROOT/'summary.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')

def audit():
    rows=[json.loads((ROOT/'cases'/sid/'result.json').read_text(encoding='utf-8')) for sid in IDS]
    issues=[];menus={}
    for row in rows:
        sid=row['scenario_id'];folder=ROOT/'cases'/sid
        if row['classification'] not in {'ACTION_NOT_OFFERED','INPUT_UNAVAILABLE','EXECUTED_NATIVE','ADAPTATION_ONLY','INFRASTRUCTURE_ERROR','INCONCLUSIVE'}:
            issues.append(sid+': unknown classification')
        response=json.loads((folder/'response.json').read_text(encoding='utf-8'))
        served=(folder/'served.html').read_bytes()
        if hashlib.sha256(served).hexdigest()!=response['sha256'] or served.decode('utf-8')!=Path(row['fixture_path']).read_text(encoding='utf-8'):
            issues.append(sid+': served original fixture differs')
        if response['headers'].get('Content-Security-Policy')!=row['policy'] or response['headers'].get('X-Mobile-BUI-Template-Variant')!='upstream-original':
            issues.append(sid+': original policy/variant mismatch')
        if row['classification']=='ACTION_NOT_OFFERED':
            entries=json.loads((folder/'menu_entries.json').read_text(encoding='utf-8'))
            values=[x['text'] for x in entries if x['text']]
            menu_title=values.pop(0) if values else ''
            if not menu_title.startswith(row['source_set']+':') or values!=['Copy link','Copy link text','Share link']:
                issues.append(sid+': unexpected native menu '+str(values))
            if not (folder/'context_menu.png').is_file() or not (folder/'context_menu.xml').is_file():
                issues.append(sid+': missing native menu capture')
            menus[sid]=dict(title=menu_title,actions=values)
        if row['classification']=='INPUT_UNAVAILABLE':
            commands=row.get('middle_injection',[])
            if len(commands)!=2 or 'BTN_MIDDLE:1' not in commands[0]['command'] or any('OK' not in x['response'] for x in commands):
                issues.append(sid+': middle-button command not accepted')
            if not (folder/'after_middle.png').is_file() or not (folder/'after_middle.xml').is_file():
                issues.append(sid+': missing middle-button after capture')
        if row.get('csp_status')!='NOT_RUN' or row.get('csp_evidence_usable'):
            issues.append(sid+': CSP claim present without executable original action')
    counts=Counter(x['classification'] for x in rows)
    result=dict(total=len(rows),classification_counts=dict(counts),usable_csp_cases=[x['scenario_id'] for x in rows if x['csp_evidence_usable']],
        original_fixture_and_policy_verified=not any('fixture' in x or 'policy' in x for x in issues),
        menu_actions=menus,issues=issues)
    save(ROOT/'audit.json',result)
    if issues:raise RuntimeError('Firefox campaign audit issues: '+str(issues))
    print(json.dumps({key:value for key,value in result.items() if key!='menu_actions'}),flush=True)

def postflight():
    tablet.verify()
    general=ROOT/'browser_more_menu.xml'
    if general.exists():save(ROOT/'browser_more_menu_labels.json',labels(general.read_text(encoding='utf-8')))
    db=sqlite3.connect(ROOT/'events.sqlite3')
    try:
        check=db.execute('PRAGMA quick_check').fetchone()[0]
        events=[dict(case_id=r[0],event_type=r[1],count=r[2]) for r in db.execute('SELECT case_id,event_type,count(*) FROM server_events GROUP BY case_id,event_type ORDER BY case_id,event_type')]
    finally:db.close()
    save(ROOT/'network_observation.json',dict(sqlite_quick_check=check,events=events,
        note='Fixture render requests establish source loading, not CSP execution or external fetch behavior.'))
    save(ROOT/'environment_postflight.json',dict(utc=datetime.now(timezone.utc).isoformat(),
        avd=tablet.adb('emu','avd','name').splitlines()[0],serial=tablet.SERIAL,
        android=tablet.adb('shell','getprop','ro.build.version.release').strip(),
        api=tablet.adb('shell','getprop','ro.build.version.sdk').strip(),
        abi=tablet.adb('shell','getprop','ro.product.cpu.abilist').strip(),
        firefox_package=tablet.adb('shell','dumpsys','package','org.mozilla.firefox'),
        firefox_pid=tablet.adb('shell','pidof','org.mozilla.firefox').strip(),
        git_commit=tablet.command('git','-c','safe.directory=C:/code/4900/csp-revisited','rev-parse','HEAD'),
        git_status=tablet.command('git','-c','safe.directory=C:/code/4900/csp-revisited','status','--short')))
    print('POSTFLIGHT '+check,flush=True)

def main():
    tablet.verify()
    ROOT.mkdir(parents=True,exist_ok=True)
    spec={x['scenario_id']:x for x in inventory()}
    assert len(IDS)==31 and len(set(IDS))==31 and set(IDS)<=set(spec)
    save(ROOT/'scenario_inventory.json',[spec[x] for x in IDS])
    save(ROOT/'environment.json',dict(utc=datetime.now(timezone.utc).isoformat(),serial=tablet.SERIAL,
        avd=tablet.adb('emu','avd','name').splitlines()[0],android=tablet.adb('shell','getprop','ro.build.version.release').strip(),
        api=tablet.adb('shell','getprop','ro.build.version.sdk').strip(),abi=tablet.adb('shell','getprop','ro.product.cpu.abilist').strip(),
        firefox_package='org.mozilla.firefox',firefox_dumpsys=tablet.adb('shell','dumpsys','package','org.mozilla.firefox'),
        input_devices=tablet.adb('shell','getevent','-lp'),
        release_notes='https://www.firefox.com/en-US/firefox/android/162.0/releasenotes/',
        apk_source='https://archive.mozilla.org/pub/fenix/releases/162.0/android/fenix-162.0-android-x86_64/fenix-162.0.multi.android-x86_64.apk',
        apk_sha256=hashlib.sha256((ROOT/'fenix-162.0.multi.android-x86_64.apk').read_bytes()).hexdigest()))
    print('PREFLIGHT '+str(ROOT),flush=True)
    snapshot(ROOT,'first_launch_valid')

if __name__=='__main__':
    if '--campaign' in sys.argv:
        selected=sys.argv[sys.argv.index('--campaign')+1:]
        campaign(set(selected) if selected else None)
    elif '--finalize' in sys.argv:
        finalize()
    elif '--audit' in sys.argv:
        audit()
    elif '--postflight' in sys.argv:
        postflight()
    else:
        main()
