"""Isolated candidate-build campaign; original matrix, fixtures and results preserved."""
import argparse, ast, csv, hashlib, json, re, socket, subprocess, sys, threading, time, traceback, uuid
from pathlib import Path
from urllib.parse import urlencode
import xml.etree.ElementTree as ET
from firefox50_legacy_collector import RDP, Log, ActorError

ROOT=Path(__file__).resolve().parent
ADB=r'C:\Users\danie\AppData\Local\Android\Sdk\platform-tools\adb.exe'
SER='emulator-5554';REMOTE='localfilesystem:/data/data/org.mozilla.firefox/firefox-debugger-socket'
BASE='http://10.0.2.2:8765'
UIA_AVAILABLE=True
DOC="""JSON.stringify({url:location.href,title:document.title,ready:document.readyState,isTop:self===top,marker:document.documentElement.dataset.mobileBuiScriptExecuted==='true',href:document.querySelector('#a1')&&document.querySelector('#a1').href,scripts:Array.from(document.scripts,function(s){return {text:s.textContent,nonce:s.getAttribute('nonce')||''}}),text:document.body?document.body.innerText:''})"""

def save(p,v):p.write_text(json.dumps(v,indent=2,ensure_ascii=False,default=str),encoding='utf-8')
def adb(*args):
 p=subprocess.run([ADB,'-s',SER,*map(str,args)],capture_output=True,timeout=35)
 if p.returncode:raise RuntimeError((args,p.returncode,p.stdout.decode(errors='replace'),p.stderr.decode(errors='replace')))
 return p.stdout
def forwarding():
 p=subprocess.run([ADB,'forward','--list'],capture_output=True,text=True,timeout=10);p.check_returncode()
 return [l.split() for l in p.stdout.splitlines() if l.strip()]
def snap(out,name):
 global UIA_AVAILABLE
 # Same physical ADB + UIAutomator mechanism as the historical native pilot.
 remote='/sdcard/firefox50_campaign_current.xml'
 try:
  if not UIA_AVAILABLE:raise RuntimeError('UIAutomator previously killed with exit137; native geometry fallback')
  adb('shell','uiautomator','dump',remote)
  raw=adb('shell','cat',remote);(out/(name+'.xml')).write_bytes(raw)
 except Exception as e:
  UIA_AVAILABLE=False
  save(out/(name+'_uiautomator_error.json'),dict(error=repr(e)))
  raw=b'<hierarchy />'
  (out/(name+'_native_views.txt')).write_bytes(adb('shell','dumpsys','activity','top'))
 (out/(name+'.png')).write_bytes(adb('exec-out','screencap','-p'))
 return ET.fromstring(raw)
def tapnode(node):
 b=list(map(int,re.findall(r'\d+',node.get('bounds',''))));assert len(b)==4
 pt=[(b[0]+b[2])//2,(b[1]+b[3])//2]
 adb('shell','input','tap',*pt);return dict(node=node.attrib,point=pt)
def native_tap(out,resource,legacy=None,parent=None):
 tree=snap(out,'before_input')
 nodes=[n for n in tree.iter() if n.get('clickable')=='true' and (n.get('resource-id')==resource or n.get('resource-id','').endswith('/'+resource))]
 if not nodes and resource=='a1':nodes=[n for n in tree.iter() if n.get('clickable')=='true' and (n.get('text')=='click' or n.get('content-desc')=='click')]
 if not nodes and legacy and parent:
  # UIAutomator is killed (rc137) on this image. Keep physical ADB input;
  # use read-only DOM geometry and independently inspected native viewport.
  native=(out/'before_input_native_views.txt').read_text(errors='replace')
  assert re.search(r'BrowserToolbarPhone\{[^\n]*0,0-320,48',native),'Native toolbar geometry changed'
  geometry=json.loads(legacy.eval(parent,"JSON.stringify((function(){var e=document.getElementById("+json.dumps(resource)+");var b=e.getBoundingClientRect();return {left:b.left,top:b.top,width:b.width,height:b.height,dpr:devicePixelRatio,innerWidth:innerWidth,scrollY:scrollY};})())"))
  assert geometry['dpr']==1 and geometry['innerWidth']>=320 and geometry['scrollY']==0 and geometry['width']>0 and geometry['height']>0
  # Screenshot + native hierarchy verified status bar24px + toolbar48px.
  scale=320/geometry['innerWidth'];point=[round(scale*(geometry['left']+geometry['width']/2)),round(72+scale*(geometry['top']+geometry['height']/2))]
  assert 0<point[0]<320 and 72<point[1]<592
  result=dict(method='Physical ADB tap; read-only DOM bounds; screenshot/native-hierarchy verified viewport origin',viewport_origin=[0,72],geometry=geometry,point=point)
  save(out/'physical_input_geometry.json',result);adb('shell','input','tap',*point);return result
 if len(nodes)!=1:raise RuntimeError('Need one native '+resource+'; found '+str(len(nodes)))
 return tapnode(nodes[0])

class Legacy:
 def __init__(self,log,port):
  self.r=RDP(log);self.tabs={};self.root=None
  self.r.connect(port);print('Waiting up to 60s for greeting; approve Firefox manually if prompted.',flush=True)
  greeting=self.r.receive(time.monotonic()+60);log.write('greeting',packet=greeting)
  assert greeting.get('applicationType')=='browser';self.root=greeting['from']
 def call(self,a,t,predicate=None,**kw):
  return self.r.request(a,t,predicate or (lambda p:'type' not in p),**kw)
 def listing(self):return self.call(self.root,'listTabs',lambda p:isinstance(p.get('tabs'),list))
 def attach(self,t):
  a=t['actor']
  if a in self.tabs:return self.tabs[a]
  record=dict(t,started=[]);self.tabs[a]=record
  self.call(a,'attach',lambda p:p.get('type')=='tabAttached')
  for listener in ['PageError','ConsoleAPI','NetworkActivity']:
   q=self.call(t['consoleActor'],'startListeners',lambda p:isinstance(p.get('startedListeners'),list),listeners=[listener])
   record['started']+=q['startedListeners'];assert listener in q['startedListeners']
  return record
 def cached(self,t):
  return self.call(t['consoleActor'],'getCachedMessages',lambda p:isinstance(p.get('messages'),list),messageTypes=['PageError','ConsoleAPI'])['messages']
 def eval(self,t,text):
  q=self.call(t['consoleActor'],'evaluateJS',lambda p:'result' in p or 'exception' in p,text=text)
  if q.get('exception') or q.get('exceptionMessage'):raise RuntimeError('Read/setup evaluation exception: '+str(q))
  value=q.get('result')
  if isinstance(value,dict) and value.get('type')=='longString':value=self.call(value['actor'],'substring',lambda p:'substring' in p,start=0,end=value['length'])['substring']
  return value
 def doc(self,t):return json.loads(self.eval(t,DOC))
 def pump(self,seconds):
  end=time.monotonic()+seconds
  while time.monotonic()<end:
   try:self.r.receive(end)
   except socket.timeout:break
 def detach(self,a):
  t=self.tabs.pop(a)
  errors=[]
  if t['started']:
   try:
    q=self.call(t['consoleActor'],'stopListeners',lambda p:'stoppedListeners' in p,listeners=t['started'])
    assert set(t['started'])<=set(q['stoppedListeners'])
   except Exception as e:errors.append(repr(e))
  try:self.call(a,'detach',lambda p:p.get('type')=='detached')
  except Exception as e:errors.append(repr(e))
  return errors
 def close(self):
  errors=[]
  for a in list(self.tabs):errors+=self.detach(a)
  self.r.close();return errors

def make_server(root,specs):
 sys.path.insert(0,str(ROOT/'src'))
 from mobile_bui.server_app import create_app
 from flask import request,make_response
 from werkzeug.serving import make_server as werkzeug_server
 app=create_app(root/'events.sqlite3');mapping={s['configuration_id']:s for s in specs}
 @app.get('/expansion/fixture/<cid>')
 def fixture(cid):
  spec=mapping[cid];raw=Path(spec['fixture_id']).read_bytes();response=make_response(raw)
  response.headers['Content-Type']='text/html; charset=utf-8';response.headers['Cache-Control']='no-store'
  if spec['exact_csp_header']:response.headers['Content-Security-Policy']=spec['exact_csp_header']
  return response
 @app.get('/expansion/regression/<name>')
 def regression(name):
  if name not in ['back_start.html','back_second.html']:return '',404
  return (ROOT/'Regression Tests/HTML'/name).read_bytes(),{'Content-Type':'text/html; charset=utf-8'}
 @app.after_request
 def capture(response):
  if request.path=='/mobile-experiments/page' and request.args.get('configuration_id') in mapping:
   response.headers['Content-Security-Policy']=mapping[request.args['configuration_id']]['exact_csp_header']
  with (root/'http_raw.jsonl').open('a',encoding='utf-8') as f:
   f.write(json.dumps(dict(time=time.time(),url=request.url,method=request.method,request_headers=dict(request.headers),request_body=request.get_data(as_text=True),status=response.status_code,response_headers=dict(response.headers),body_sha256=hashlib.sha256(response.get_data()).hexdigest()))+'\n')
  return response
 return werkzeug_server('127.0.0.1',8765,app,threaded=True)

def attributable_errors(messages,url):
 return [p for p in messages if p.get('sourceName')==url and p.get('category','').startswith('CSP') and not p.get('warning')]
def verdict(policy,loaded,verified,script_blocks,connect_blocks,witness,executed,arrivals):
 if policy.startswith('D'):
  positive=policy in {'D4','D5','D7','D9','D11'}
  if witness:return 'PASS' if positive else 'FAIL'
  if loaded and verified and script_blocks:return 'FAIL' if positive else 'PASS'
 elif policy.startswith('L'):
  if executed and loaded and verified:
   allow=policy in {'L1','L2','L4','L5'}
   if arrivals:return 'PASS' if allow else 'FAIL'
   if connect_blocks:return 'FAIL' if allow else 'PASS'
 else:
  blocked=policy in {'N1','E0','E1','E3','E5','E6','E9'}
  if loaded and verified:
   if script_blocks:return 'PASS' if blocked else 'FAIL'
   if connect_blocks:return 'FAIL' if blocked else 'PASS'
 return 'INCONCLUSIVE'

def collect_case(legacy,parent,spec,out,root):
 cid=spec['configuration_id'];pol=spec['policy_id'];run=uuid.uuid4().hex
 result=dict(spec,scenario_id='1680_DEPTH1' if pol.startswith('D') else '2479_DEPTH1' if pol.startswith(('N','L')) else 'matrix fixture '+Path(spec['fixture_id']).stem,
             run_id=run,category='data' if pol.startswith('D') else 'blob' if pol.startswith(('N','E','L')) else 'regression/native',status='INCONCLUSIVE',attempted=True,action_completed=False,
             browser_provenance='Firefox50.1.0 candidate build1; final public release NOT confirmed',browser_version='50.1.0',version_code=2015458076,build_id='20161207183602',android_api=26,abi='x86',
             navigation_result='INCONCLUSIVE',script_execution='INCONCLUSIVE',csp_outcome='INCONCLUSIVE',started_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()))
 start=len(legacy.r.packets);children=[];switched=False
 try:
  path=Path(spec['fixture_id']);assert hashlib.sha256(path.read_bytes()).hexdigest()==spec['fixture_hash']
  params=dict(run_id=run,case_id=cid)
  url=BASE+'/expansion/fixture/'+cid+'?'+urlencode(params)
  if pol.startswith('L'):url=BASE+'/render/sep_134?'+urlencode(dict(params,adapt='mobile',csp=spec['exact_csp_header'],bf=1))
  if pol.startswith('M'):url=BASE+'/mobile-experiments/page?'+urlencode(dict(params,configuration_id=cid))
  if pol=='B0':url=BASE+'/expansion/regression/back_start.html?'+urlencode(params)
  result['parent_url']=url
  legacy.call(parent['actor'],'navigateTo',lambda p:set(p)=={'from'},url=url)
  end=time.monotonic()+12;doc=None
  while time.monotonic()<end:
   legacy.pump(.15);doc=legacy.doc(parent)
   if doc['url']==url and doc['ready']=='complete':break
  assert doc and doc['url']==url and doc['ready']=='complete','Parent did not finish loading'
  result['parent_before']=doc
  # Save browser-observed response header, not just server intent.
  net=[p['eventActor'] for p in legacy.r.packets[start:] if p.get('type')=='networkEvent' and p.get('eventActor',{}).get('url')==url]
  if net:
   result['parent_response_headers']=legacy.call(net[-1]['actor'],'getResponseHeaders',lambda p:isinstance(p.get('headers'),list))
   actual={h['name'].lower():h['value'] for h in result['parent_response_headers']['headers']}.get('content-security-policy','')
   assert actual==spec['exact_csp_header'],'Actual parent policy differs'
   result['delivered_policy_verified']=True
  else:raise RuntimeError('No attributable parent network event')
  if pol.startswith('M'):
   # The original fixture contains optional chaining/spread. Never rewrite it for Firefox50.
   result['bootstrap_errors']=legacy.cached(parent)
   raise RuntimeError('Original native-mobile fixture requires working telemetry before native refresh/tab-switch; legacy bootstrap must be verified, fixture is preserved unchanged')
  if pol=='B0':
   tree=ast.parse((ROOT/'Regression Tests/Automation/back_navigation_test.py').read_text(encoding='utf-8-sig'))
   fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='check_csp')
   strings=[n.args[0].value for n in ast.walk(fn) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='execute_script' and n.args and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str)]
   setup=next(s for s in strings if 'window.__cspViolations = []' in s);probe=next(s for s in strings if 'document.createElement("script")' in s);cleanup=next(s for s in strings if 'script.remove()' in s)
   def original_probe():
    ts=time.time()*1000
    legacy.eval(parent,'(function(){'+setup+'})()');legacy.eval(parent,'(function(){'+probe+'})()');legacy.pump(.5)
    executed=legacy.eval(parent,'window.__cspProbeExecuted');errors=legacy.cached(parent)
    blocks=[e for e in errors if e.get('category')=='CSP' and e.get('sourceName')==url and e.get('timeStamp',0)>=ts-100 and 'script-src' in str(e.get('errorMessage',''))]
    legacy.eval(parent,'(function(){'+cleanup+'})()')
    return dict(executed=executed,blocks=blocks,blocked=executed is False and bool(blocks))
   result['original_probe_scripts']=dict(setup=setup,probe=probe,cleanup=cleanup)
   result['before_probe']=original_probe();result['gesture']=native_tap(out,'go-page-2',legacy,parent)
   legacy.pump(.5);assert legacy.doc(parent)['url'].endswith('/back_second.html')
   adb('shell','input','keyevent','4');legacy.pump(.5);assert legacy.doc(parent)['url']==url
   result['action_completed']=True;result['after_probe']=original_probe()
   result['status']='PASS' if result['before_probe']['blocked'] and result['after_probe']['blocked'] else 'FAIL' if result['after_probe']['executed'] is True else 'INCONCLUSIVE'
   result['reason']='Original probe before and after physical Android Back; source-attributed legacy enforcement evidence'
   return result
  if pol=='J0':
   result['gesture']=native_tap(out,'target-link',legacy,parent);result['action_completed']=True;legacy.pump(1)
   errors=legacy.cached(parent);result['browser_errors']=errors
   blocks=[e for e in attributable_errors(errors,url) if 'javascript' in str(e.get('errorMessage','')).lower()]
   result['status']='PASS' if blocks else 'INCONCLUSIVE';result['reason']='Exact source-attributed JavaScript URL policy diagnostic' if blocks else 'No source-attributed JavaScript URL enforcement message'
   return result
  if pol.startswith('D'):
   setup="(function(){var f=document.createElement('iframe');f.name='altFrame';f.id='altFrame';document.body.appendChild(f);document.querySelector('#a1').target='altFrame';return true;})()"
   result['existing_runtime_setup']=setup;assert legacy.eval(parent,setup) is True
  href=legacy.eval(parent,"document.querySelector('#a1').href");result['target_href']=href
  if not str(href).startswith('data:' if pol.startswith('D') else 'blob:'):
   result['bootstrap_errors']=legacy.cached(parent);raise RuntimeError('Existing fixture bootstrap did not produce required target URL; no substitute payload used')
  if spec['existing_interaction']=='popup':
   # Preserve the established real script-element popup adaptation; never invoke the payload directly.
   handler="document.querySelector('#a1').addEventListener('click',function(e){e.preventDefault();window.__altPopup=window.open(document.querySelector('#a1').href,'altPopup','popup,width=420,height=420');});"
   setup="(function(){var s=document.createElement('script');s.setAttribute('nonce','123');s.textContent="+json.dumps(handler)+";document.head.appendChild(s);return true;})()"
   result['existing_runtime_setup']=setup;legacy.eval(parent,setup)
  baseline={t['actor'] for t in legacy.listing()['tabs']};interaction=len(legacy.r.packets);interaction_epoch_ms=time.time()*1000
  result['gesture']=native_tap(out,'a1',legacy,parent);result['action_completed']=True
  observed=[];childdoc=None;child=None
  end=time.monotonic()+4
  while time.monotonic()<end:
   legacy.pump(.15)
   tabs=legacy.listing()['tabs'];observed.append(tabs)
   for t in tabs:
    if t['actor'] not in baseline and t['actor'] not in {c['actor'] for c in children}:
     children.append(legacy.attach(t))
   if children:
    child=children[-1]
    try:childdoc=legacy.doc(child)
    except Exception:pass
    if childdoc and childdoc['url'] not in ['about:blank','about:home']:break
   if pol.startswith('D'):break
  result['tabs_during_observation']=observed
  if pol.startswith('D'):
   frames=legacy.call(parent['actor'],'listFrames',lambda p:isinstance(p.get('frames'),list));result['frames']=frames
   candidates=[f for f in frames['frames'] if f.get('url')==href]
   if len(candidates)==1:
    legacy.call(parent['actor'],'switchToFrame',lambda p:'type' not in p,windowId=candidates[0]['id']);switched=True
    childdoc=legacy.doc(parent);child=parent
  legacy.pump(.7)
  messages=[]
  for t in [parent]+children:
   try:messages += [dict(m,_observed_console_actor=t['consoleActor'],_cache_scope='new_child' if t in children else 'parent') for m in legacy.cached(t)]
   except Exception as e:result.setdefault('cache_errors',[]).append(repr(e))
  messages += [p['pageError'] for p in legacy.r.packets[interaction:] if p.get('type')=='pageError']
  errors=attributable_errors(messages,href)
  # Firefox50 CSP often leaves sourceName empty, or names the policy-owning
  # parent for a data iframe. Preserve those facts rather than invent inner IDs.
  correlation=[]
  for e in messages:
   if e.get('category')!='CSP' or e.get('warning') or e.get('timeStamp',0)<interaction_epoch_ms-100:continue
   text=str(e.get('errorMessage',''))
   if pol.startswith('L') and run in text and '/report/report?' in text:
    errors.append(e);correlation.append('Exact unique run-marked collector URL in enforced CSP message')
   elif pol.startswith('D') and childdoc and childdoc.get('url')==href and not doc['scripts'] and e.get('sourceName')==url and e.get('lineText','').startswith("window.location='https://attacker.com/re"):
    errors.append(e);correlation.append('Exact policy-owning parent URL, sole data-frame script line and verified child frame; parent has no scripts')
   elif child and childdoc and childdoc.get('url')==href and e.get('_observed_console_actor')==child['consoleActor'] and e.get('_cache_scope')=='new_child' and not e.get('sourceName'):
    errors.append(e);correlation.append('New child console actor scoped cache, current interaction timestamp and exact verified child URL; sourceName absent')
  result.update(browser_errors=messages,attributed_child_errors=errors,child_document=childdoc,legacy_correlation_methods=correlation)
  script_blocks=[e for e in errors if re.search(r'(inline|script)',str(e.get('errorMessage','')),re.I) and re.search(r'(script-src|default-src)',str(e.get('errorMessage','')))]
  connect_blocks=[e for e in errors if re.search(r'(connect-src|default-src)',str(e.get('errorMessage',''))) and ('connect-src' in str(e.get('errorMessage','')) or '/report/report' in str(e.get('errorMessage','')))]
  network=[p['eventActor'] for p in legacy.r.packets[interaction:] if p.get('type')=='networkEvent']
  witness=[e for e in network if e.get('url')=='https://attacker.com/report/report' and any(s.get('filename')==href for s in e.get('cause',{}).get('stacktrace',[]) or [])]
  loaded=bool(childdoc and childdoc.get('url')==href and childdoc.get('ready')=='complete')
  expected="window.location='https://attacker.com/report/report'" if pol.startswith('D') else "fetch('https://attacker.com/report/report')"
  verified=bool(loaded and childdoc.get('scripts')==[dict(text=expected,nonce='123' if pol.startswith('N') else '')])
  if pol.startswith('L'):verified=bool(loaded and childdoc.get('scripts') and len(childdoc['scripts'])==1 and '/report/report?run_id='+run in childdoc['scripts'][0]['text'])
  executed=bool(loaded and childdoc.get('marker'))
  arrivals=[]
  for line in (root/'http_raw.jsonl').read_text().splitlines():
   entry=json.loads(line)
   if '/report/report?' in entry['url'] and run in entry['url']:arrivals.append(entry)
  result.update(network_events=network,script_blocks=script_blocks,connect_blocks=connect_blocks,execution_witness=witness,collector_requests=arrivals,
                child_payload_verified=verified,child_url=childdoc.get('url') if childdoc else None,navigation_result='ALLOWED_VERIFIED' if loaded else 'INCONCLUSIVE',
                script_execution='EXECUTED_VERIFIED' if executed or witness else 'BLOCKED_VERIFIED' if loaded and verified and script_blocks else 'INCONCLUSIVE',
                csp_outcome='SCRIPT_BLOCK_VERIFIED' if script_blocks else 'CONNECT_BLOCK_VERIFIED' if connect_blocks else 'INCONCLUSIVE')
  result['status']=verdict(pol,loaded,verified,script_blocks,connect_blocks,witness,executed,arrivals)
  result['reason']='Expected behavior verified' if result['status']=='PASS' else 'Observed evidence contradicts selected matrix expectation' if result['status']=='FAIL' else 'Missing exact child identity, original payload identity or source-attributed enforcement/execution evidence'
  return result
 except Exception as e:
  result.update(reason=str(e),traceback=traceback.format_exc());return result
 finally:
  if switched:
   try:legacy.call(parent['actor'],'switchToFrame',lambda p:'type' not in p,windowId=parent['outerWindowID'])
   except Exception as e:result['frame_restore_error']=repr(e)
  result['new_child_tabs']=[dict(c) for c in children]
  for c in children:
   result.setdefault('child_listener_cleanup',[]).append(legacy.detach(c['actor']))
  # Child tabs are preserved, not closed by guessing UI controls. Return to parent via native tab tray.
  if children:
   try:
    listing=legacy.listing();current=listing['tabs'][listing['selected']]
    if current['actor']!=parent['actor']:
     assert current['actor'] in {c['actor'] for c in children},'Selected tab ownership unclear'
     adb('shell','input','keyevent','4');legacy.pump(.4)
     listing=legacy.listing();assert listing['tabs'][listing['selected']]['actor']==parent['actor'],'Native Back did not restore parent'
    result['native_parent_restored']=True
   except Exception as e:result['native_cleanup_issue']=repr(e)
  try:snap(out,'after_interaction')
  except Exception as e:result['snapshot_error']=repr(e)
  save(out/'rdp_packets.json',legacy.r.packets[start:]);save(out/'result.json',result)

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);ap.add_argument('--only',nargs='+');args=ap.parse_args()
 root=args.root.resolve();specs=json.loads((root/'selected_matrix.json').read_text());chosen=[s for s in specs if not args.only or s['configuration_id'] in args.only]
 log=Log(root/('rdp_'+uuid.uuid4().hex[:8]+'.jsonl'));legacy=None;server=None;port=None;own=None;results=[];before=[]
 try:
  assert adb('emu','avd','name').splitlines()[0]==b'Firefox50_API26_x86';assert adb('shell','pidof','org.mozilla.firefox').strip()
  pkg=adb('shell','dumpsys','package','org.mozilla.firefox').decode();assert 'versionCode=2015458076 ' in pkg and 'versionName=50.1.0' in pkg
  server=make_server(root,specs);threading.Thread(target=server.serve_forever,daemon=True).start()
  before=forwarding();p=subprocess.run([ADB,'-s',SER,'forward','tcp:0',REMOTE],capture_output=True,text=True,check=True);port=int(p.stdout.strip());own=[SER,'tcp:'+str(port),REMOTE];assert own in forwarding() and own not in before
  legacy=Legacy.__new__(Legacy);Legacy.__init__(legacy,log,port);listing=legacy.listing();parent=legacy.attach(listing['tabs'][listing['selected']]);save(root/('initial_tabs_'+uuid.uuid4().hex[:8]+'.json'),listing)
  pref=listing.get('preferenceActor')
  if pref:
   save(root/('live_preferences_'+uuid.uuid4().hex[:8]+'.json'),{name:legacy.call(pref,'getBoolPref',lambda p:'value' in p,value=name) for name in ['devtools.debugger.prompt-connection','devtools.debugger.force-local']})
  for spec in chosen:
   out=root/'trials'/(spec['configuration_id']+'_'+uuid.uuid4().hex[:8]);out.mkdir(parents=True)
   result=collect_case(legacy,parent,spec,out,root);results.append(result)
   print(json.dumps(dict(configuration_id=spec['configuration_id'],status=result['status'],action_completed=result['action_completed'],reason=result.get('reason'),path=str(out))),flush=True)
   if result.get('native_cleanup_issue') or result.get('frame_restore_error'):
    raise RuntimeError('Stopped on ambiguous native parent restoration; no guessed input')
 except BaseException as e:save(root/('batch_error_'+uuid.uuid4().hex[:8]+'.json'),dict(error=repr(e),traceback=traceback.format_exc()))
 finally:
  cleanup={}
  if legacy:
   try:cleanup['listener_errors']=legacy.close()
   except Exception as e:cleanup['listener_error']=repr(e)
  if port:
   try:
    if own in forwarding():subprocess.run([ADB,'-s',SER,'forward','--remove','tcp:'+str(port)],check=True,capture_output=True)
    cleanup['final_forwards']=forwarding();cleanup['own_forward_removed']=own not in cleanup['final_forwards'];cleanup['preexisting_preserved']=all(r in cleanup['final_forwards'] for r in before)
   except Exception as e:cleanup['forward_error']=repr(e)
  if server:server.shutdown();server.server_close()
  save(root/('batch_cleanup_'+uuid.uuid4().hex[:8]+'.json'),cleanup);log.close()
  allresults=[]
  for spec in specs:
   records=[json.loads(p.read_text(encoding='utf-8')) for p in sorted((root/'trials').glob(spec['configuration_id']+'_*/result.json'),key=lambda p:p.stat().st_mtime_ns)]
   allresults.append(records[-1] if records else dict(spec,status='SKIPPED',attempted=False,action_completed=False,reason='Not executed in this campaign yet'))
  save(root/'campaign_results.json',allresults)
  fields=['configuration_id','policy_id','status','attempted','action_completed','navigation_result','script_execution','csp_outcome','reason']
  with (root/'campaign_summary.csv').open('w',newline='',encoding='utf-8-sig') as f:
   w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(allresults)
  counts={s:sum(r['status']==s for r in allresults) for s in ['PASS','FAIL','INCONCLUSIVE','SKIPPED']}
  save(root/'counts.json',counts);print('COUNTS',json.dumps(counts),flush=True)
  (root/'campaign_report.md').write_text('# Firefox50 candidate build1 campaign\n\nFinal public release package identity is unconfirmed.\n\nSelected matrix: 52 configurations; original upstream IDs: 42 (a different denominator).\n\n'+json.dumps(counts)+'\n\nSee campaign_summary.csv, campaign_results.json and per-trial raw packets. Missing attribution remains INCONCLUSIVE; unexecuted rows remain SKIPPED.\n',encoding='utf-8')
if __name__=='__main__':main()
