"""Isolated menu controls; no CSP experiments, browser settings, or fixtures edited."""
from __future__ import annotations

import argparse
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
from urllib.parse import parse_qs, urlsplit
import uuid
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent/'src'))
from smoke_firefox_android import command, dump
from smoke_firefox_blob import adb, native_snapshot, center
from firefox_data_native import menu_choice
from mobile_bui.config import PROJECT_ROOT, LabConfig
from mobile_bui.driver_factory import create_chrome_driver, chrome_capabilities
from mobile_bui.firefox_driver import create_firefox_driver, firefox_capabilities
from mobile_bui.context_menu import open_link_in_new_tab, NativeActionUnavailable
from mobile_bui.contexts import switch_to_chromium
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

SCHEMES = ('http', 'https', 'data', 'blob')
PORT = 8767
APP_LOG = PROJECT_ROOT/'results/firefox/appium_wildcard_ea2861b2-f648-41ca-ad4b-e716fbb81cb7.log'


def fixture(scheme):
    """All four links retain default current-tab anchor semantics (no target)."""
    destinations = dict(http=f'http://10.0.2.2:{PORT}/destination',
                        https='https://example.com/',
                        data='data:text/html,%3Ctitle%3EMENU_TARGET_OK%3C/title%3EMENU_TARGET_OK',
                        blob='about:blank')
    if scheme not in destinations:
        raise ValueError(scheme)
    # JS constructs the blob URL only. No JS triggers navigation or creates tabs.
    script = ("<script>a1.href=URL.createObjectURL(new Blob(['<title>MENU_TARGET_OK</title>MENU_TARGET_OK'],"
              "{type:'text/html'}));</script>") if scheme == 'blob' else ''
    return ("<!doctype html><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Isolated native menu diagnostic</title><body>"
            f'<a id="a1" href="{destinations[scheme]}">Native menu diagnostic link</a>{script}</body>').encode()


def relevant_preferences(device):
    result = {}
    for path in ('/data/data/com.android.chrome/shared_prefs/com.android.chrome_preferences.xml',
                 '/data/data/org.mozilla.firefox/shared_prefs/fenix_preferences.xml',
                 '/data/data/org.mozilla.firefox/shared_prefs/fenix.onboarding.xml'):
        raw = command('adb','-s',device,'shell','su','0','cat',path)
        if raw['returncode']:
            result[path] = dict(error=raw['stderr']); continue
        # Parse only matching preference entries. Unrelated Chrome entries can
        # contain Android XML character references that XML 1.0 rejects.
        selected = []
        for line in raw['stdout'].splitlines():
            name = re.search(r'name="([^"]+)"',line)
            if not name or not any(t in name.group(1).lower() for t in
                                   ('first','fre_','onboard','private','incognito','browsing_mode','startup')):
                continue
            try:
                node = ET.fromstring(line.strip())
                selected.append(dict(key=node.get('name'),value=node.get('value',node.text)))
            except ET.ParseError:
                selected.append(dict(key=name.group(1),value='Unparsed; no unrelated preference data saved'))
        result[path] = selected
    return result


def profile_preferences(device):
    result = {}
    paths = command('adb','-s',device,'shell','su','0','find','/data/local/tmp',
                    '/sdcard/Android/data/org.mozilla.firefox/files/test_root','-maxdepth','3','-name','user.js')
    for path in paths['stdout'].splitlines():
        if not path.startswith(('/data/local/tmp/','/sdcard/Android/data/org.mozilla.firefox/files/test_root/')) or not path.endswith('/user.js'):
            continue
        raw = command('adb','-s',device,'shell','su','0','cat',path)
        result[path] = [line for line in raw['stdout'].splitlines() if any(t in line for t in
                        ('privatebrowsing','browser.startup','remote.active-protocols','marionette.enabled'))]
    return result


def native_labels(xml):
    return [n.get('text') or n.get('content-desc') for n in ET.fromstring(xml).iter()
            if n.get('text') or n.get('content-desc')]


def controls_passed(controls):
    if set(controls) != {'chrome','firefox'}:
        return False
    for session_result in controls.values():
        observations = session_result.get('observations',[])
        if (session_result.get('status')!='PASS' or not session_result.get('session_closed')
                or session_result.get('quit_error') or len(observations)!=1):
            return False
        observation = observations[0]
        if (observation.get('scheme')!='https' or observation.get('status')!='PASS'
                or observation.get('native_action_available') is not True
                or observation.get('new_tab_verified') is not True
                or observation.get('owned_tab_cleanup')!='complete' or observation.get('cleanup_error')):
            return False
    return True


def observe(driver, browser, scheme, phase, config, bundle, chromium, chrome_gesture='appium'):
    bundle.mkdir(exist_ok=False)
    r = dict(browser=browser,scheme=scheme,phase=phase,status='RUNNING',
             started_utc=datetime.now(timezone.utc).isoformat(),
             fixture_sha256=hashlib.sha256(fixture(scheme)).hexdigest(),
             interaction='Native long-press followed only by exact native Open link/in new tab action; no fallback',
             fixture_note='No CSP header; no target attribute. Blob JS only generates its destination URL.')
    r['gesture_backend'] = 'adb native long-press' if browser=='firefox' or chrome_gesture=='adb' else 'existing Appium longClickGesture helper'
    (bundle/'fixture.html').write_bytes(fixture(scheme))
    creator = None
    try:
        driver.get(f'http://10.0.2.2:{PORT}/link?scheme={scheme}')
        link = WebDriverWait(driver,20).until(lambda d:d.find_element(By.CSS_SELECTOR,'#a1'))
        if scheme == 'blob':
            WebDriverWait(driver,20).until(lambda d:link.get_attribute('href').startswith('blob:'))
        href = link.get_attribute('href')
        assert urlsplit(href).scheme == scheme, 'Unexpected diagnostic target scheme'
        assert not link.get_attribute('target'), 'Diagnostic must not use target=_blank'
        r.update(url_before=driver.current_url,target_href=href,handles_before=list(driver.window_handles),
                 user_agent=driver.execute_script('return navigator.userAgent'),
                 link_outer_html=driver.execute_script('return arguments[0].outerHTML',link))
        creator = driver.current_window_handle
        if browser == 'chrome':
            driver.switch_to.context('NATIVE_APP')
            (bundle/'baseline_native.xml').write_text(driver.page_source,encoding='utf-8')
            assert driver.save_screenshot(str(bundle/'baseline_native.png'))
            driver.switch_to.context(chromium)
            if chrome_gesture=='appium':
                observation = open_link_in_new_tab(driver,link,chromium,bundle/'menu_native.png',bundle/'menu_native.xml',
                    duration_ms=config.long_press_duration_ms,allow_group_fallback=False)
                r.update(visible_native_labels=observation.labels,selected_label=observation.menu_label,
                         gesture=observation.point.__dict__)
                new = observation.new_handles
            else:
                # Explicit gesture-backend comparison, after the existing helper
                # failed to open any menu. Never run shell uiautomator dump while
                # the UiAutomator2 server owns Android instrumentation.
                driver.switch_to.context('NATIVE_APP')
                xml=driver.page_source
                anchors=[n for n in ET.fromstring(xml).iter() if n.get('resource-id')=='a1' and n.get('clickable')=='true']
                if len(anchors)!=1:raise RuntimeError('Need one clickable Chrome native a1 target for ADB gesture')
                x,y=center(anchors[0])
                r['gesture']=dict(x=x,y=y,duration_ms=config.long_press_duration_ms,native_node=anchors[0].attrib)
                adb(config.device,'shell','input','touchscreen','swipe',str(x),str(y),str(x),str(y),str(config.long_press_duration_ms))
                time.sleep(1)
                xml=driver.page_source
                (bundle/'menu_native.xml').write_text(xml,encoding='utf-8')
                assert driver.save_screenshot(str(bundle/'menu_native.png'))
                r['visible_native_labels']=native_labels(xml)
                nodes=list(ET.fromstring(xml).iter())
                if not any('context_menu' in n.get('resource-id','') for n in nodes):
                    raise RuntimeError('ADB long-press did not expose an identified Chrome menu')
                choices=[n for n in nodes if n.get('text')=='Open in new tab']
                if not choices:raise NativeActionUnavailable('Identified Chrome menu lacks exact Open in new tab')
                if len(choices)!=1:raise RuntimeError('Ambiguous Chrome new-tab menu item')
                r['selected_label']='Open in new tab'
                x,y=center(choices[0]);adb(config.device,'shell','input','tap',str(x),str(y))
                driver.switch_to.context(chromium)
                WebDriverWait(driver,20).until(lambda d:len(d.window_handles)>len(r['handles_before']))
                new=[h for h in driver.window_handles if h not in r['handles_before']]
        else:
            xml = native_snapshot(config.device,bundle,'baseline')
            nodes = [n for n in ET.fromstring(xml).iter() if n.get('resource-id')=='a1' and n.get('clickable')=='true']
            if len(nodes)!=1:
                raise RuntimeError('Need exactly one clickable native Firefox a1 target')
            x,y = center(nodes[0])
            r['gesture'] = dict(x=x,y=y,duration_ms=config.long_press_duration_ms,native_node=nodes[0].attrib)
            adb(config.device,'shell','input','touchscreen','swipe',str(x),str(y),str(x),str(y),str(config.long_press_duration_ms))
            xml = native_snapshot(config.device,bundle,'menu')
            r['visible_native_labels'] = native_labels(xml)
            choice = menu_choice(xml,href,{'Open link in new tab','Open in new tab'})
            if choice is None:
                raise NativeActionUnavailable('Identified Firefox link menu lacks exact new-tab action')
            r['selected_label'] = choice.get('text')
            x,y = center(choice)
            adb(config.device,'shell','input','tap',str(x),str(y))
            WebDriverWait(driver,20).until(lambda d:len(d.window_handles)>len(r['handles_before']))
            new = [h for h in driver.window_handles if h not in r['handles_before']]
        r['new_handles'] = new
        r['handles_after'] = list(driver.window_handles)
        if len(new)!=1:
            raise RuntimeError('Native action did not create exactly one additional tab')
        driver.switch_to.window(new[0])
        # Tab creation is the positive-control outcome even if the external
        # destination cannot load; save navigation separately, without hiding it.
        r['url_after'] = driver.current_url
        r['destination_title'] = driver.title
        r['destination_ready_state'] = driver.execute_script('return document.readyState')
        if browser=='chrome':
            driver.switch_to.context('NATIVE_APP')
            (bundle/'post_native.xml').write_text(driver.page_source,encoding='utf-8')
            assert driver.save_screenshot(str(bundle/'post_native.png'))
            driver.switch_to.context(chromium)
        else:
            native_snapshot(config.device,bundle,'post')
        r.update(status='PASS',native_action_available=True,new_tab_verified=True)
    except NativeActionUnavailable as e:
        r.update(status='UNSUPPORTED_NATIVE_ACTION',native_action_available=False,new_tab_verified=False,error=str(e))
        if (bundle/'menu_native.xml').exists():
            r['visible_native_labels'] = native_labels((bundle/'menu_native.xml').read_text(encoding='utf-8'))
        if browser=='chrome': driver.switch_to.context(chromium)
        r.update(handles_after=list(driver.window_handles),url_after=driver.current_url)
        adb(config.device,'shell','input','keyevent','4')
    except Exception as e:
        r.update(status='ERROR',error=f'{type(e).__name__}: {e}')
        (bundle/'exception.txt').write_text(traceback.format_exc(),encoding='utf-8')
        try:
            if browser=='chrome':
                driver.switch_to.context('NATIVE_APP')
                (bundle/'failure_native.xml').write_text(driver.page_source,encoding='utf-8')
                driver.save_screenshot(str(bundle/'failure_native.png'))
            else:native_snapshot(config.device,bundle,'failure')
        except Exception as capture: r['capture_error']=str(capture)
    finally:
        # Close only handles created by this observation; this is cleanup, never
        # a replacement for the native tab-creation interaction under test.
        if creator:
            try:
                if browser=='chrome': driver.switch_to.context(chromium)
                for h in [h for h in driver.window_handles if h not in r.get('handles_before',[])]:
                    driver.switch_to.window(h);driver.close()
                driver.switch_to.window(creator)
                r['owned_tab_cleanup']='complete'
            except Exception as error:r['cleanup_error']=str(error)
        r['finished_utc']=datetime.now(timezone.utc).isoformat()
        dump(bundle/'result.json',r)
        print(json.dumps(dict(browser=browser,scheme=scheme,phase=phase,status=r['status'],bundle=str(bundle))),flush=True)
    return r


def session(browser,phase,schemes,config,root,chrome_gesture='appium',chrome_attach_running=True,
            followup_chrome_gesture=None):
    bundle=root/(phase+'_'+browser);bundle.mkdir(exist_ok=False)
    r=dict(browser=browser,phase=phase,status='RUNNING',session_closed=False,
           factory_mode=('existing factory attach_running='+str(chrome_attach_running)) if browser=='chrome' else 'existing factory Android intent; no capability changes')
    driver=None;chromium=None
    offset=APP_LOG.stat().st_size if APP_LOG.exists() else 0
    try:
        caps=chrome_capabilities(config.device,attach_running=chrome_attach_running) if browser=='chrome' else firefox_capabilities(config.device)
        r['requested_capabilities']=caps
        dump(bundle/'requested_capabilities.json',caps)
        if browser=='chrome':
            # Existing documented attachment mode preserves the already prepared
            # Chrome profile; no new FRE-skipping flags or profile reset.
            if chrome_attach_running:
                adb(config.device,'shell','am','start','-n','com.android.chrome/com.google.android.apps.chrome.Main')
            xml=native_snapshot(config.device,bundle,'before_session')
            from mobile_bui.native_preflight import classify_ui
            foreground=adb(config.device,'shell','dumpsys','window')
            pid=adb(config.device,'shell','pidof','com.android.chrome')
            state,reasons=classify_ui(xml,foreground,pid)
            r['chrome_native_preflight']=dict(state=state,reasons=reasons)
            if state!='CHROME_READY' and chrome_attach_running:raise RuntimeError('Chrome native preflight: '+state)
            driver=create_chrome_driver(config.appium_url,config.device,attach_running=chrome_attach_running)
            chromium=switch_to_chromium(driver)
            driver.get('chrome://version/')
            r['chrome_version_page']=driver.execute_script("return Object.fromEntries(['version','command_line','profile_path','user_agent'].map(id=>[id,document.getElementById(id)?.textContent]));")
            try:dump(bundle/'baseline_browser_logs.json',driver.get_log('browser'))
            except Exception as e:r['browser_log_error']=str(e)
        else:
            driver=create_firefox_driver(config.appium_url,config.device)
            r['active_profile_selected_preferences']=profile_preferences(config.device)
            exe=caps['appium:geckodriverExecutable']
            r['geckodriver']=dict(path=exe,sha256=hashlib.sha256(Path(exe).read_bytes()).hexdigest(),version=command(exe,'--version'))
        r.update(session_id=driver.session_id,returned_capabilities=driver.capabilities)
        driver.set_page_load_timeout(25)
        r['preferences_at_session_start']=relevant_preferences(config.device)
        if browser=='chrome' and followup_chrome_gesture:
            r['observations']=[observe(driver,browser,s,phase,config,bundle/(s+'_'+backend),chromium,backend)
                               for s in schemes for backend in (chrome_gesture,followup_chrome_gesture)]
        else:
            r['observations']=[observe(driver,browser,s,phase,config,bundle/s,chromium,chrome_gesture) for s in schemes]
        r['status']='PASS' if all(o['status']=='PASS' for o in r['observations']) else 'OBSERVED_LIMITATIONS'
        if browser=='chrome':
            try:dump(bundle/'browser_logs.json',driver.get_log('browser'))
            except Exception as e:r['browser_log_error']=str(e)
    except Exception as e:
        r.update(status='ERROR',error=f'{type(e).__name__}: {e}')
        (bundle/'exception.txt').write_text(traceback.format_exc(),encoding='utf-8')
        try:native_snapshot(config.device,bundle,'session_failure')
        except Exception as capture:r['capture_error']=str(capture)
    finally:
        if driver:
            try:driver.quit();r['session_closed']=True
            except Exception as e:r['quit_error']=str(e)
        if APP_LOG.exists():
            with APP_LOG.open('rb') as f:f.seek(offset);(bundle/'appium.log').write_bytes(f.read())
        dump(bundle/'session.json',r)
    return r


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--chrome-gesture',choices=['appium','adb'],default='appium',
                        help='Explicit native gesture-backend comparison; never a navigation fallback')
    args=parser.parse_args()
    root=args.output or PROJECT_ROOT/'results/diagnostics'/('native_menu_'+str(uuid.uuid4()))
    root.mkdir(parents=True,exist_ok=False)
    print('ARTIFACTS '+str(root),flush=True)
    config=LabConfig.load()
    source_paths=[Path(__file__),PROJECT_ROOT/'src/mobile_bui/driver_factory.py',PROJECT_ROOT/'src/mobile_bui/firefox_driver.py',
                  PROJECT_ROOT/'src/mobile_bui/context_menu.py',PROJECT_ROOT/'src/mobile_bui/geometry.py']
    implementation=root/'implementation';implementation.mkdir()
    for path in source_paths:shutil.copyfile(path,implementation/path.name)
    audit=dict(timestamp_utc=datetime.now(timezone.utc).isoformat(),config_changes=[],
        chrome_capabilities=chrome_capabilities(config.device,attach_running=True),firefox_capabilities=firefox_capabilities(config.device),
        preferences_before=relevant_preferences(config.device),
        persistent_chrome_flags=command('adb','-s',config.device,'shell','cat','/data/local/tmp/chrome-command-line'),
        android_release=command('adb','-s',config.device,'shell','getprop','ro.build.version.release'),
        android_api=command('adb','-s',config.device,'shell','getprop','ro.build.version.sdk'),
        appium=command('appium.cmd','--version'),drivers=command('appium.cmd','driver','list','--installed','--json'))
    for package in ('com.android.chrome','org.mozilla.firefox'):
        output=command('adb','-s',config.device,'shell','dumpsys','package',package)
        audit[package+'_version']=re.findall(r'\bversionName=([^\s]+)',output['stdout'])
    dump(root/'configuration_audit.json',audit)
    server_events=[]
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            query=parse_qs(urlsplit(self.path).query)
            if urlsplit(self.path).path=='/link':
                body=fixture(query.get('scheme',['https'])[0])
            else:body=b'<!doctype html><title>MENU_TARGET_OK</title>MENU_TARGET_OK'
            server_events.append(dict(path=self.path,time=datetime.now(timezone.utc).isoformat(),user_agent=self.headers.get('User-Agent')))
            self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8')
            self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(body)
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('0.0.0.0',PORT),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    result=dict(diagnostic_only=True,port=PORT,controls={},schemes={},scheme_diagnostic_run=False)
    try:
        for browser in ('chrome','firefox'):
            result['controls'][browser]=session(browser,'positive_control',('https',),config,root,args.chrome_gesture)
            dump(root/'progress.json',result)
        controls_ok=controls_passed(result['controls'])
        result['positive_controls_passed']=controls_ok
        if controls_ok:
            result['scheme_diagnostic_run']=True
            for browser in ('chrome','firefox'):
                result['schemes'][browser]=session(browser,'four_scheme',SCHEMES,config,root,args.chrome_gesture)
                dump(root/'progress.json',result)
        else:result['stop_reason']='Both HTTPS native tab-creation positive controls must pass before four-scheme testing.'
    finally:
        server.shutdown();server.server_close()
        dump(root/'server_events.json',server_events)
        result['preferences_after']=relevant_preferences(config.device)
        result['persistent_chrome_flags_after']=command('adb','-s',config.device,'shell','cat','/data/local/tmp/chrome-command-line')
        dump(root/'result.json',result)
        dump(root/'artifact_hashes.json',{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
             for p in root.rglob('*') if p.is_file()})
        print(json.dumps(dict(bundle=str(root),positive_controls_passed=result.get('positive_controls_passed'),
                              scheme_diagnostic_run=result['scheme_diagnostic_run'])),flush=True)
    return 0 if result.get('positive_controls_passed') else 1


if __name__=='__main__':raise SystemExit(main())
