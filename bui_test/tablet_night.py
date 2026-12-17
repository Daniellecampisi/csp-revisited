"""Isolated tablet campaign: preserves existing suites, fixtures, and oracle rules."""
from __future__ import annotations
import argparse, csv, hashlib, json, os, re, socket, subprocess, sys, time, traceback, uuid
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit,parse_qs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'src'))
ADB = str(Path(os.environ['LOCALAPPDATA']) / 'Android/Sdk/platform-tools/adb.exe')
SERIAL = 'emulator-5554'  # Verified on every invocation; never used without AVD validation.
AVD = 'BUIzz_Tablet_Input'
DRIVER = Path('C:/Users/danie/.appium/node_modules/appium-uiautomator2-driver/node_modules/appium-chromedriver/chromedriver/win/chromedriver-win64_v124.0.6367.207.exe')

def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, default=str), encoding='utf-8')

def command(*args, timeout=40):
    p = subprocess.run(list(args), capture_output=True, timeout=timeout)
    return dict(command=list(args), returncode=p.returncode,
                stdout=p.stdout.decode('utf-8', 'replace'), stderr=p.stderr.decode('utf-8', 'replace'))

def adb(*args):
    r = command(ADB, '-s', SERIAL, *args)
    if r['returncode']: raise RuntimeError(str(r))
    return r['stdout']

def verify():
    global SERIAL
    candidates = re.findall(r'^(\S+)\s+device\b', command(ADB, 'devices')['stdout'], re.M)
    for serial in candidates:
        result = command(ADB, '-s', serial, 'emu', 'avd', 'name')['stdout']
        if result.splitlines()[0].strip() == AVD:
            SERIAL = serial
            assert adb('shell', 'getprop', 'sys.boot_completed').strip() == '1'
            return
    raise RuntimeError('Booted target AVD not found; no other AVD will be touched')

def snap(root, name):
    p = subprocess.run([ADB, '-s', SERIAL, 'exec-out', 'screencap', '-p'], capture_output=True, timeout=30)
    (root/(name+'.png')).write_bytes(p.stdout)
    adb('shell', 'uiautomator', 'dump', '/sdcard/tablet_night.xml')
    (root/(name+'.xml')).write_text(adb('shell', 'cat', '/sdcard/tablet_night.xml'), encoding='utf-8')

def session():
    from mobile_bui.driver_factory import create_chrome_driver
    from mobile_bui.contexts import switch_to_chromium
    from browser_final import Browser
    adb('shell', 'am', 'start', '-n', 'com.android.chrome/com.google.android.apps.chrome.Main')
    b = Browser.__new__(Browser)
    b.browser='chrome'; b.device=SERIAL; b.rec=None
    old_timeout=socket.getdefaulttimeout();socket.setdefaulttimeout(60)
    try:b.d=create_chrome_driver('http://127.0.0.1:4723', SERIAL, attach_running=True, chromedriver_executable=str(DRIVER))
    finally:socket.setdefaulttimeout(old_timeout)
    b.d.command_executor._client_config.timeout=35
    b.d.update_settings({'enableMultiWindows':True})
    b.chrome=switch_to_chromium(b.d)
    # A preserving attachment may select a background tab after native New tab UI.
    # Activate the selected real browser target before mixing native and web observations.
    b.d.switch_to.window(b.d.current_window_handle)
    b.d.set_page_load_timeout(20)
    b.d.command_executor._client_config.timeout=35
    # Chrome 124 exposes web accessibility labels but omits HTML resource IDs.
    # Keep the existing native tap gesture; resolve a unique label against the DOM.
    from types import MethodType
    b.tap=MethodType(tablet_tap,b)
    return b

def cleanup_sessions(root):
    import urllib.request
    assert (root/'appium_process.json').exists(), 'Only a server created for this campaign may be cleaned'
    log=(root/'appium.log').read_text(encoding='utf-8')
    created=re.findall(r'session ([0-9a-f-]{36}) added to master',log)
    deleted=set(re.findall(r'<-- DELETE /session/([0-9a-f-]{36}) 200',log))
    results=[]
    for sid in sorted(set(created)-deleted):
        try:
            req=urllib.request.Request('http://127.0.0.1:4723/session/'+sid,method='DELETE')
            with urllib.request.urlopen(req,timeout=12) as response:results.append(dict(session=sid,status=response.status))
        except Exception as e:results.append(dict(session=sid,error=str(e)))
    dump(root/('session_cleanup_'+uuid.uuid4().hex[:8]+'.json'),results)
    print(json.dumps(results),flush=True)

def postflight(root):
    import sqlite3
    meta=dict(serial=SERIAL,avd=adb('emu','avd','name'),boot=adb('shell','getprop','sys.boot_completed'),
        python=sys.version,chrome=adb('shell','dumpsys','package','com.android.chrome'),
        size=adb('shell','wm','size'),density=adb('shell','wm','density'),
        chrome_pid=adb('shell','pidof','com.android.chrome'),activities=adb('shell','dumpsys','activity','activities'))
    try:snap(root,'final_browser');meta['final_capture']='saved'
    except Exception as e:meta['final_capture_error']=str(e)
    dump(root/'environment_postflight.json',meta)
    git=['git','-c','safe.directory=C:/code/4900/csp-revisited']
    status=command(*git,'status','--short','--branch');commit=command(*git,'rev-parse','HEAD')
    baseline=json.loads((root/'git_baseline.json').read_text())
    before=re.findall(r'^ M .+$',baseline['status']['stdout'],re.M)
    after=re.findall(r'^ M .+$',status['stdout'],re.M)
    integrity=dict(commit_before=baseline['commit']['stdout'].strip(),commit_after=commit['stdout'].strip(),
        preexisting_tracked_status_preserved=before==after,git_status=status)
    assert integrity['commit_before']==integrity['commit_after']
    assert integrity['preexisting_tracked_status_preserved']
    dump(root/'source_preservation_audit.json',integrity)
    raw=(root/'corpus_validation_final.txt').read_bytes()
    validation=json.loads(raw.decode('utf-16' if raw.startswith(b'\xff\xfe') else 'utf-8-sig'))
    assert validation['valid'] is True
    db=sqlite3.connect((root/'events.sqlite3').as_uri()+'?mode=ro',uri=True)
    try:
        check=db.execute('PRAGMA quick_check').fetchone()[0]
        tables=[r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        counts={name:db.execute('SELECT count(*) FROM "'+name.replace('"','""')+'"').fetchone()[0] for name in tables}
        assert check=='ok'
    finally:db.close()
    dump(root/'collector_postflight.json',dict(quick_check=check,table_counts=counts))
    print(json.dumps(dict(commit_preserved=True,tracked_status_preserved=True,corpus_valid=True,collector_integrity=check,chrome_pid=meta['chrome_pid'].strip())),flush=True)

def tablet_target(browser,out,resource,name='before_tap'):
    import xml.etree.ElementTree as ET
    d=browser.d
    identity=d.execute_script('const e=document.getElementById(arguments[0]);if(!e)return null;return {id:e.id,text:e.textContent.trim(),tag:e.tagName,href:e.href||null};',resource)
    if not identity or not identity['text']:raise RuntimeError('No unique DOM identity for native tablet tap: '+resource)
    nodes=[]
    for retry in range(5):
        xml=browser.snap(out,name if retry==0 else name+'_readiness_'+str(retry))
        nodes=[n for n in ET.fromstring(xml).iter() if n.get('clickable')=='true' and
            (n.get('resource-id')==resource or n.get('content-desc')==identity['text'] or n.get('text')==identity['text'])]
        if nodes:break
        if retry<4:time.sleep(.5)
    if len(nodes)!=1:raise RuntimeError('Need one native tablet label for '+resource+'; found '+str(len(nodes)))
    values=list(map(int,re.findall(r'\d+',nodes[0].get('bounds',''))));assert len(values)==4
    x,y=(values[0]+values[2])//2,(values[1]+values[3])//2
    point=dict(x=x,y=y,native_node=nodes[0].attrib,dom_identity=identity,locator='unique DOM text matched to native accessibility label; Chrome124 omits HTML resource IDs')
    dump(out/(name+'_target.json'),point)
    return point

def tablet_tap(browser,out,resource,name='before_tap',long=False):
    point=tablet_target(browser,out,resource,name);x,y=point['x'],point['y']
    args=['touchscreen','swipe',str(x),str(y),str(x),str(y),'1500'] if long else ['tap',str(x),str(y)]
    adb('shell','input',*args);time.sleep(.5)
    return point

def bootstrap(root):
    root.mkdir(parents=True, exist_ok=False)
    git = ['git', '-c', 'safe.directory=C:/code/4900/csp-revisited']
    dump(root/'git_baseline.json', dict(status=command(*git,'status','--short','--branch'),commit=command(*git,'rev-parse','HEAD')))
    measurements={}
    for label,args in {
        'avd':['emu','avd','name'], 'boot':['shell','getprop','sys.boot_completed'],
        'android':['shell','getprop','ro.build.version.release'], 'api':['shell','getprop','ro.build.version.sdk'],
        'abi':['shell','getprop','ro.product.cpu.abi'], 'size':['shell','wm','size'],
        'density':['shell','wm','density'], 'chrome':['shell','dumpsys','package','com.android.chrome'],
        'packages':['shell','pm','list','packages','-f'], 'input_devices':['shell','getevent','-lp'],
        'input_help':['shell','input','--help'], 'console_help':['emu','help','event'],
        'console_types':['emu','event','types'], 'console_keys':['emu','event','codes','EV_KEY'],
        'console_rel':['emu','event','codes','EV_REL'], 'console_abs':['emu','event','codes','EV_ABS'],
    }.items():
        measurements[label]=command(ADB,'-s',SERIAL,*args)
    measurements['serial']=SERIAL
    measurements['utc']=datetime.now(timezone.utc).isoformat()
    measurements['java']=command('C:/Program Files/Android/Android Studio/jbr/bin/java.exe','-version')
    measurements['host_keyboard_config']=Path('C:/Users/danie/.android/avd/'+AVD+'.avd/config.ini').read_text()
    dump(root/'environment.json',measurements)
    adb('shell','am','start','-n','com.android.chrome/com.google.android.apps.chrome.Main')
    time.sleep(3);snap(root,'initial_chrome')
    dump(root/'chrome_stability.json',dict(pid=adb('shell','pidof','com.android.chrome'),activity=adb('shell','dumpsys','activity','activities')))
    # Dedicated hidden process, inherited explicit SDK/JDK, no global configuration edits.
    env=os.environ.copy();env['JAVA_HOME']='C:/Program Files/Android/Android Studio/jbr';env['ANDROID_HOME']=str(Path(os.environ['LOCALAPPDATA'])/'Android/Sdk')
    env['PATH']=str(Path(ADB).parent)+os.pathsep+env['JAVA_HOME']+'/bin'+os.pathsep+env['PATH']
    import urllib.request
    try:
        with urllib.request.urlopen('http://127.0.0.1:4723/status',timeout=3) as response:dump(root/'existing_appium_status.json',json.load(response))
    except Exception:
        node='C:/Program Files/nodejs/node.exe'
        appium='C:/Users/danie/AppData/Roaming/npm/node_modules/appium/index.js'
        with (root/'appium_stdout.log').open('wb') as out:
            p=subprocess.Popen([node,appium,'--address','127.0.0.1','--port','4723','--log',str(root/'appium.log')],stdout=out,stderr=subprocess.STDOUT,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
        dump(root/'appium_process.json',dict(pid=p.pid))
    print(root,flush=True)

def configure_existing():
    import csp_expansion as suite
    import run_mobile_interactions as mobile
    import smoke_firefox_blob
    suite.adb=adb; suite.DRIVER=DRIVER; suite.chrome_session=session
    original_get=suite.get
    def tablet_get(url):
        raw,headers=original_get(url)
        if url.endswith('/json/list'):
            # This Chrome build's HTTP list can be stale while browser Target discovery is live.
            # Use the actual browser-level target IDs; preserve both discovery responses.
            import websocket
            base=url.rsplit('/',1)[0]
            version=json.loads(original_get(base+'/version')[0])
            ws=websocket.create_connection(version['webSocketDebuggerUrl'],timeout=5,suppress_origin=True)
            try:
                ws.send(json.dumps(dict(id=1,method='Target.getTargets')))
                while True:
                    response=json.loads(ws.recv())
                    if response.get('id')==1:break
            finally:ws.close()
            targets=response['result']['targetInfos']
            actual=[dict(x,id=x['targetId'],webSocketDebuggerUrl='ws://'+urlsplit(url).netloc+'/devtools/page/'+x['targetId']) for x in targets]
            if DISCOVERY_ROOT:
                dump(DISCOVERY_ROOT/('cdp_discovery_'+uuid.uuid4().hex[:8]+'.json'),dict(http_list=json.loads(raw),browser_version=version,live_target_response=response,selected_discovery=actual))
            return json.dumps(actual).encode(),headers
        return raw,headers
    suite.get=tablet_get
    mobile.DEVICE=SERIAL
    original_nodes=mobile.nodes
    def tablet_nodes(d):
        nodes=original_nodes(d)
        expected=getattr(d,'_tablet_expected_mobile_title',None)
        documents=[n for n in nodes if n.get('class')=='android.webkit.WebView' and n.get('text')==expected] if expected else []
        scope=list(documents[0].iter()) if len(documents)==1 else nodes
        matches=[n for n in scope if n.get('text')=='Check CSP now' and n.get('clickable')=='true' and n.get('class')=='android.widget.Button']
        if len(matches)==1 and not matches[0].get('resource-id'):
            matches[0].set('resource-id','mobile-probe')
        return nodes
    mobile.nodes=tablet_nodes
    original_pick=mobile.pick
    def tablet_pick(d,predicate):
        for retry in range(12):
            try:return original_pick(d,predicate)
            except RuntimeError as error:
                if str(error)!='Required native UI control not found' or retry==11:raise
                time.sleep(.4)
    mobile.pick=tablet_pick
    original_address=mobile.address
    def tablet_address(d,browser,url):
        if browser!='chrome':return original_address(d,browser,url)
        from selenium.webdriver.support.ui import WebDriverWait
        from smoke_firefox_blob import center
        choices=[n for n in mobile.nodes(d) if n.get('resource-id') in {'com.android.chrome:id/url_bar','com.android.chrome:id/search_box_text'}]
        choices.sort(key=lambda n:0 if n.get('resource-id')=='com.android.chrome:id/url_bar' else 1)
        if not choices:raise RuntimeError('Tablet Chrome address control unavailable')
        mobile.touch(d,*center(choices[0]))
        def focused_editor(current):
            editors=[e for e in current.find_elements('id','com.android.chrome:id/url_bar') if e.is_displayed() and str(e.get_attribute('focused')).lower()=='true']
            return editors[0] if len(editors)==1 else False
        editor=WebDriverWait(d,8).until(focused_editor)
        if DISCOVERY_ROOT:dump(DISCOVERY_ROOT/('address_selection_'+uuid.uuid4().hex[:8]+'.json'),dict(url=url,resource='com.android.chrome:id/url_bar',focused=True,explanation='Tablet new-tab page simultaneously exposes a second unfocused decorative search EditText'))
        editor.clear();editor.send_keys(url);d.press_keycode(66)
        query=parse_qs(urlsplit(url).query)
        if urlsplit(url).path=='/mobile-experiments/page' and query.get('run_id') and query.get('case_id'):
            d._tablet_expected_mobile_title='MOBILE '+query['case_id'][0]+' '+query['run_id'][0][:8]
    mobile.address=tablet_address
    # Existing Browser.tap delegates to smoke_firefox_blob.adb with explicit device.
    return suite

DISCOVERY_ROOT=None

def serve(root):
    configure_existing().serve(root)

def run(root, only):
    global DISCOVERY_ROOT
    root.mkdir(parents=True,exist_ok=True)
    DISCOVERY_ROOT=root
    suite=configure_existing()
    specs=[r for r in suite.load_matrix() if r['browser']=='chrome' and (not only or r['configuration_id'] in only)]
    done={json.loads(p.read_text())['configuration_id'] for p in (root/'trials').glob('*/result.json') if json.loads(p.read_text()).get('status')=='PASS'}
    for index,spec in enumerate(specs):
        cid=spec['configuration_id']
        if cid in done:continue
        if index % 8 == 0:
            health=json.loads(suite.get(suite.HOST+'/health')[0])
            assert health['status']=='ok'
            dump(root/('batch_health_'+uuid.uuid4().hex[:8]+'.json'),dict(starting_configuration=cid,health=health))
        out=root/'trials'/(cid+'__'+uuid.uuid4().hex[:8]);out.mkdir(parents=True)
        b=None;port=None
        print('START '+cid,flush=True)
        try:
            b=session();d=b.d
            dump(out/'capabilities.json',d.capabilities)
            port=adb('forward','tcp:0','localabstract:chrome_devtools_remote').strip()
            if spec['policy_id'].startswith('M'):
                d.switch_to.context('NATIVE_APP');r=suite.mobile_case(d,spec,out)
            else:r=suite.content_case(b,spec,out,port)
        except Exception as e:
            partial=out/'partial_observation.json'
            if not partial.exists():partial=out/'mobile_baseline.json'
            r=json.loads(partial.read_text()) if partial.exists() else {}
            r.update(configuration_id=cid,status='ERROR',reason=str(e),exception=traceback.format_exc())
        finally:
            try:
                if b:b.snap(out,'final')
                else:snap(out,'final')
            except Exception as e:dump(out/'capture_error.json',dict(error=str(e)))
            dump(out/'logcat.json',command(ADB,'-s',SERIAL,'logcat','-d','-t','1000'))
            if b:
                try:b.d.quit()
                except Exception:pass
            if port:adb('forward','--remove','tcp:'+port)
        r.update(specification=spec,browser_version='124.0.6367.219',avd=AVD,android='15',api=35,evidence_path=str(out))
        dump(out/'result.json',r)
        print(json.dumps(dict(configuration_id=cid,status=r['status'],reason=r.get('reason'))),flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('command',choices=['bootstrap','serve','run','cleanup','postflight']);ap.add_argument('--root',type=Path,required=True);ap.add_argument('--only',nargs='*');args=ap.parse_args()
    verify()
    if args.command=='bootstrap':bootstrap(args.root.resolve())
    elif args.command=='serve':serve(args.root.resolve())
    elif args.command=='cleanup':cleanup_sessions(args.root.resolve())
    elif args.command=='postflight':postflight(args.root.resolve())
    else:run(args.root.resolve(),args.only)
