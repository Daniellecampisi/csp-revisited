import sys,json,time,uuid,subprocess,threading,pathlib,traceback
from urllib.parse import urlsplit,parse_qs,urlencode,urlunsplit
sys.path.insert(0,str(pathlib.Path('bui_test').resolve()))
import firefox50_campaign as f
from firefox50_legacy_collector import Log
f.SER='emulator-5556';f.UIA_AVAILABLE=False
ROOT=f.ROOT/'results'/('firefox50_matched_data_'+time.strftime('%Y%m%d_%H%M%S')+'_'+uuid.uuid4().hex[:6]);ROOT.mkdir()
print('OUTPUT_ROOT',ROOT,flush=True)
log=Log(ROOT/'rdp_raw.jsonl');server=None;legacy=None;port=None;results=[]
try:
 assert f.adb('emu','avd','name').splitlines()[0]==b'Firefox50_API26_x86'
 pkg=f.adb('shell','dumpsys','package','org.mozilla.firefox').decode();assert 'versionCode=2015458076 ' in pkg
 server=f.make_server(ROOT,[]);threading.Thread(target=server.serve_forever,daemon=True).start()
 old=f.forwarding();p=subprocess.run([f.ADB,'-s',f.SER,'forward','tcp:0',f.REMOTE],capture_output=True,text=True,check=True);port=int(p.stdout.strip());own=[f.SER,'tcp:'+str(port),f.REMOTE];assert own in f.forwarding() and own not in old
 legacy=f.Legacy.__new__(f.Legacy);f.Legacy.__init__(legacy,log,port)
 listing=legacy.listing();parent=legacy.attach(listing['tabs'][listing['selected']])
 for arm,name in [('direct','1680_DEPTH1_DIRECT_ANCHOR_V1_5d12d991'),('menu','1680_DEPTH1_9c16c99d')]:
  cpath=pathlib.Path(r'C:/code/4900/historical_chrome55_quarantine/pilot_20261208_bcdf016d/trials')/name/'result.json';c=json.loads(cpath.read_text(encoding='utf-8'))
  out=ROOT/(arm+'_'+uuid.uuid4().hex[:8]);out.mkdir();run=uuid.uuid4().hex;parts=urlsplit(c['url']);q=dict(parse_qs(parts.query));q={k:v[0] for k,v in q.items()};q.update(run_id=run,case_id=c['case_id']);url=urlunsplit((parts.scheme,parts.netloc,parts.path,urlencode(q),''))
  r=dict(case_id=c['case_id'],arm=arm,run_id=run,url=url,expected_parent_csp=c['expected_parent_csp'],browser='Firefox50.1.0 candidate build1',version_code=2015458076,build_id='20161207183602',status='INCONCLUSIVE',physical_input_completed=False,navigation_outcome='INCONCLUSIVE',script_execution='INCONCLUSIVE',chrome_comparison=str(cpath),evidence_directory=str(out));start=len(legacy.r.packets)
  try:
   legacy.call(parent['actor'],'navigateTo',lambda p:set(p)=={'from'},url=url)
   end=time.monotonic()+10
   while time.monotonic()<end:
    legacy.pump(.15);doc=legacy.doc(parent)
    if doc['url']==url and doc['ready']=='complete':break
   assert doc['url']==url;r['parent_before']=doc
   href=doc['href'];r['target_href']=href;assert href.startswith('data:')
   net=[p['eventActor'] for p in legacy.r.packets[start:] if p.get('type')=='networkEvent' and p['eventActor'].get('url')==url];assert net
   headers=legacy.call(net[-1]['actor'],'getResponseHeaders',lambda p:isinstance(p.get('headers'),list));r['actual_browser_headers']=headers
   actual={h['name'].lower():h['value'] for h in headers['headers']}.get('content-security-policy');assert actual==c['expected_parent_csp'];r['delivered_csp_verified']=True
   baseline={t['actor'] for t in legacy.listing()['tabs']};cut=len(legacy.r.packets)
   if arm=='direct':r['physical_input']=f.native_tap(out,'a1',legacy,parent)
   else:
    native=f.adb('shell','dumpsys','activity','top').decode(errors='replace');assert 'BrowserToolbarPhone' in native
    geometry=json.loads(legacy.eval(parent,"JSON.stringify((function(){var b=document.getElementById('a1').getBoundingClientRect();return {x:b.left+b.width/2,y:b.top+b.height/2,w:innerWidth,d:devicePixelRatio,scrollY:scrollY};})())"));assert geometry['w']==320 and geometry['d']==1 and geometry['scrollY']==0
    point=[round(geometry['x']),round(72+geometry['y'])];r['long_press_geometry']=geometry;r['long_press_point']=point
    f.adb('shell','input','touchscreen','swipe',*point,*point,1500);time.sleep(.3)
    (out/'menu.png').write_bytes(f.adb('exec-out','screencap','-p'))
    (out/'menu_native.txt').write_bytes(f.adb('shell','dumpsys','activity','top'))
    try:
     f.adb('shell','uiautomator','dump','/sdcard/firefox50_matched_menu.xml');raw=f.adb('shell','cat','/sdcard/firefox50_matched_menu.xml');(out/'menu.xml').write_bytes(raw)
    except Exception as e:r['uia_error']=repr(e)
    print('MENU_SCREEN_READY',str(out/'menu.png'),flush=True)
    answer=input().strip();x,y=map(int,answer.split());assert 0<x<320 and 72<y<600
    r['native_menu_selection']=dict(label='Open Link in New Tab',point=[x,y],verification='Visible exact native menu row inspected in saved screenshot')
    f.adb('shell','input','tap',x,y)
   r['physical_input_completed']=True;children=[];observed=[];end=time.monotonic()+6
   while time.monotonic()<end:
    legacy.pump(.2);listing=legacy.listing();observed.append(listing)
    for t in listing['tabs']:
     if t['actor'] not in baseline and t['actor'] not in {k['actor'] for k in children}:children.append(legacy.attach(t))
    if children:
     child=children[-1]
     try:r['child_document']=legacy.doc(child)
     except Exception as e:r['child_read_error']=repr(e)
     if r.get('child_document',{}).get('url') not in [None,'about:blank']:break
   legacy.pump(1);r['tabs_during_observation']=observed;r['browser_errors']=legacy.cached(parent)
   for child in children:
    try:r.setdefault('child_errors',[]).extend(legacy.cached(child))
    except Exception:pass
   childdoc=r.get('child_document',{});loaded=childdoc.get('url')==href
   r['navigation_outcome']='ALLOWED_VERIFIED' if loaded else 'INCONCLUSIVE'
   arrivals=[json.loads(line) for line in (ROOT/'http_raw.jsonl').read_text(encoding='utf-8').splitlines() if '/report/report?' in line and run in line];r['new_collector_reports']=arrivals
   errors=r.get('browser_errors',[])+r.get('child_errors',[])
   scriptblocks=[e for e in errors if e.get('category')=='CSP' and not e.get('warning') and ('script-src' in str(e.get('errorMessage',''))) and (e.get('sourceName') in [url,href] or run in str(e))]
   r['script_blocks']=scriptblocks
   if arrivals or childdoc.get('marker'):
    r['script_execution']='EXECUTED_VERIFIED';r['status']='FAIL'
   elif loaded and scriptblocks:
    r['script_execution']='BLOCKED_VERIFIED';r['status']='PASS'
   r['reason']='Measured original adapted payload with physical native action; navigation identity remains separate from execution/collector evidence'
   f.snap(out,'after_input')
   for child in children:legacy.detach(child['actor'])
   listing=legacy.listing();selected=listing['tabs'][listing['selected']]
   if selected['actor']!=parent['actor']:
    assert selected['actor'] in {t['actor'] for t in children}
    f.adb('shell','input','keyevent','4');legacy.pump(.3)
    listing=legacy.listing();assert listing['tabs'][listing['selected']]['actor']==parent['actor']
  except BaseException as e:r['error']=repr(e);r['traceback']=traceback.format_exc()
  finally:
   f.save(out/'result.json',r);f.save(out/'rdp_packets.json',legacy.r.packets[start:]);results.append(r);f.save(ROOT/'results.json',results)
  print('RESULT',json.dumps(r,ensure_ascii=True),flush=True)
  if r.get('error'):break
finally:
 cleanup={}
 if legacy:
  try:cleanup['listener_errors']=legacy.close()
  except Exception as e:cleanup['listener_errors']=[repr(e)]
 if port:
  if own in f.forwarding():subprocess.run([f.ADB,'-s',f.SER,'forward','--remove','tcp:'+str(port)],capture_output=True,check=True)
  cleanup['final_forwards']=f.forwarding();cleanup['own_forward_removed']=own not in cleanup['final_forwards']
 if server:server.shutdown();server.server_close()
 f.save(ROOT/'cleanup.json',cleanup);log.close();print('CLEANUP',json.dumps(cleanup),flush=True)