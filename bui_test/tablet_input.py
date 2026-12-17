"""Reusable emulator-console input with kernel and browser witnesses; no touch substitution."""
import argparse, json, re, socket, subprocess, threading, time, traceback, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tablet_night as t

# A live Android 15 InputDispatcher abort was observed; preserve the prototype,
# but do not allow the unvalidated framework path in any new campaign either.
FRAMEWORK_MOUSE_EXPERIMENTAL_ENABLED=False

class Console:
    def __init__(self):
        self.port=int(t.SERIAL.rsplit('-',1)[1])
        self.sock=socket.create_connection(('127.0.0.1',self.port),timeout=5)
        self.banner=self.read()
        self.authentication_required='Authentication required' in self.banner
        self.authenticated=not self.authentication_required
        if self.authentication_required:
            # Never persist the token or the authentication command.
            token=Path('C:/Users/danie/.emulator_console_auth_token').read_text().strip()
            self.sock.sendall(('auth '+token+'\n').encode())
            self.authenticated='OK' in self.read()
        if not self.authenticated:raise RuntimeError('Emulator console authentication failed')
    def read(self):
        data=b''
        while True:
            data+=self.sock.recv(65536)
            if re.search(rb'(?:^|\n)(OK|KO[^\r\n]*)\r?\n',data):return data.decode(errors='replace')
    def send(self,command):
        self.sock.sendall((command+'\n').encode());return dict(command=command,response=self.read())
    def event(self,*events):return self.send('event send '+' '.join(events)+' EV_SYN:0:0')
    def key(self,*keys):
        records=[]
        for key in keys:records.append(self.event('EV_KEY:'+key+':1'))
        time.sleep(.1)
        for key in reversed(keys):records.append(self.event('EV_KEY:'+key+':0'))
        return records
    def button(self,button):
        return [self.event('EV_KEY:BTN_TOOL_MOUSE:1','EV_KEY:'+button+':1'),self.event('EV_KEY:'+button+':0')]
    def close(self):self.sock.close()

PAGE=b'''<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1"><title>Tablet input witness</title>
<style>body{margin:0}a,input{display:block;margin:30px;height:70px;font-size:28px}#pad{height:2600px;background:linear-gradient(white,lightblue)}</style>
<input id="typing" placeholder="Keyboard witness"><a id="link" href="/destination">Native input link</a><div id="pad">Pointer witness area</div>
<script>window.docId=Date.now()+'-'+Math.random();window.events=[];for(const type of ['keydown','keyup','input','pointermove','pointerdown','pointerup','mousedown','mouseup','click','auxclick','contextmenu','wheel'])addEventListener(type,e=>events.push({type,button:e.button,buttons:e.buttons,pointerType:e.pointerType,key:e.key,ctrl:e.ctrlKey,alt:e.altKey,shift:e.shiftKey,trusted:e.isTrusted,x:e.clientX,y:e.clientY,deltaY:e.deltaY,target:e.target.id,value:e.target.value}));</script>'''

def native_mouse(browser,x,y,button=None):
    """OS-level UiAutomator2 mouse-source action; caller must verify browser receipt."""
    from selenium.webdriver.common.actions.action_builder import ActionBuilder
    from selenium.webdriver.common.actions.pointer_input import PointerInput
    d=browser.d;d.switch_to.context('NATIVE_APP')
    try:
        action=ActionBuilder(d,mouse=PointerInput('mouse','tablet-native-mouse'))
        action.pointer_action.move_to_location(x,y)
        if button is not None:
            action.pointer_action.pointer_down(button=button);action.pointer_action.pause(.1);action.pointer_action.pointer_up(button=button)
        action.perform()
    finally:d.switch_to.context(browser.chrome)
    return dict(method='UiAutomator2 native W3C pointerType=mouse',x=x,y=y,button=button)

def framework_mouse(root,x,y,button='move'):
    if not FRAMEWORK_MOUSE_EXPERIMENTAL_ENABLED:
        raise RuntimeError('Experimental framework mouse path disabled after live Android InputDispatcher SIGABRT; use saved prototype evidence for investigation only')
    if (root/'framework_disabled.json').exists():
        raise RuntimeError('Framework mouse injector disabled after recorded Android InputDispatcher crash; see framework_disabled.json')
    jar=root/'tablet-mouse.jar'
    if not jar.exists():raise RuntimeError('Build isolated TabletMouse.java with javac and d8 first')
    remote='/data/local/tmp/tablet-mouse-'+root.name+'.jar'
    # Install no APK, modify no browser package, and preserve the compiled evidence locally.
    push=t.command(t.ADB,'-s',t.SERIAL,'push',str(jar),remote)
    if push['returncode']:raise RuntimeError(str(push))
    result=t.command(t.ADB,'-s',t.SERIAL,'shell','env','CLASSPATH='+remote,'app_process','/system/bin','TabletMouse',str(button),str(x),str(y))
    return dict(method='Android InputManagerGlobal MotionEvent SOURCE_MOUSE (framework injection; not console or kernel)',x=x,y=y,button=button,push=push,injection=result)

def inputs(root):
    out=root/('input_'+uuid.uuid4().hex[:8]);out.mkdir()
    requests=[]
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(dict(path=self.path,time=time.time()))
            self.send_response(200);self.send_header('Content-Type','text/html');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(PAGE)
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('0.0.0.0',8771),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    b=None;c=None;rows=[]
    try:
        c=Console();t.dump(out/'console.json',dict(port=c.port,authentication_required=c.authentication_required,authenticated=c.authenticated,types=c.send('event types'),keys=c.send('event codes EV_KEY'),relative=c.send('event codes EV_REL')))
        b=t.session();d=b.d;t.dump(out/'capabilities.json',d.capabilities)
        url='http://10.0.2.2:8771/'
        def state():
            try:return d.execute_script('return {url:location.href,docId:window.docId,events:window.events,scroll:scrollY,value:document.querySelector("#typing").value,focus:document.activeElement.id}')
            except Exception as e:return dict(error=str(e))
        def capture(name):
            b.snap(out,name)
            (out/(name+'.html')).write_text(d.page_source,encoding='utf-8')
        def attempt(name,fn):
            p=out/name;p.mkdir()
            before=state()
            with (p/'getevent.txt').open('wb') as log:
                proc=subprocess.Popen([t.ADB,'-s',t.SERIAL,'shell','getevent','-lt'],stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
                time.sleep(.4)
                try:injection=fn();time.sleep(1)
                finally:proc.terminate();proc.wait(timeout=5)
            after=state();xml=b.snap(p,'after')
            kernel=(p/'getevent.txt').read_text(errors='replace')
            row=dict(action=name,injection=injection,before=before,after=after,kernel_received=bool(re.search(r'EV_(KEY|REL|ABS)',kernel)),native_xml=xml,evidence_path=str(p))
            t.dump(p/'result.json',row);rows.append(row)
            t.dump(out/'results.json',rows)
            print('INPUT '+name+' '+json.dumps({k:v for k,v in after.items() if k!='events'})+' event_count='+str(len(after.get('events') or [])),flush=True)
        d.get(url)
        capture('baseline')
        # Preparatory focus only; this WebDriver click is not a mouse test.
        d.find_element('css selector','#typing').click()
        attempt('ordinary_text',lambda:c.send('event text tabletproof'))
        attempt('Ctrl_L',lambda:c.key('KEY_LEFTCTRL','KEY_L'))
        # Native Escape cancels address editing; context switch alone does not focus a web document.
        c.key('KEY_ESC');d.get(url+'one');d.get(url+'two')
        attempt('Alt_Left',lambda:c.key('KEY_LEFTALT','KEY_LEFT'))
        attempt('Alt_Right',lambda:c.key('KEY_LEFTALT','KEY_RIGHT'))
        attempt('F5',lambda:c.key('KEY_F5'))
        attempt('Ctrl_F5',lambda:c.key('KEY_LEFTCTRL','KEY_F5'))
        attempt('Ctrl_K',lambda:c.key('KEY_LEFTCTRL','KEY_K'))
        c.key('KEY_ESC')
        attempt('Ctrl_Shift_K',lambda:c.key('KEY_LEFTCTRL','KEY_LEFTSHIFT','KEY_K'))
        c.key('KEY_ESC');d.get(url)
        # Close only a new, campaign-created tab before testing reopen.
        original=d.current_window_handle;d.switch_to.new_window('tab');d.get(url+'reopen');d.close();d.switch_to.window(original)
        attempt('Ctrl_Shift_T',lambda:c.key('KEY_LEFTCTRL','KEY_LEFTSHIFT','KEY_T'))
        d.get(url)
        attempt('pointer_movement',lambda:c.event('EV_KEY:BTN_TOOL_MOUSE:1','EV_REL:REL_X:100','EV_REL:REL_Y:160'))
        for button,label in [('BTN_LEFT','left_click'),('BTN_RIGHT','right_click'),('BTN_MIDDLE','middle_click')]:
            d.get(url)
            # Move against top-left limits, then into page. Movement events remain genuine EV_REL.
            c.event('EV_KEY:BTN_TOOL_MOUSE:1','EV_REL:REL_X:-10000','EV_REL:REL_Y:-10000')
            c.event('EV_REL:REL_X:500','EV_REL:REL_Y:600')
            attempt(label,lambda button=button:c.button(button))
            c.key('KEY_ESC')
        attempt('wheel_numeric_REL_WHEEL',lambda:c.event('EV_REL:8:-1'))
        # Framework key injection is a separately labeled method, not a console/kernel success.
        d.get(url);d.find_element('css selector','#typing').click()
        attempt('android_text',lambda:t.command(t.ADB,'-s',t.SERIAL,'shell','input','keyboard','text','tabletproof'))
        attempt('android_Ctrl_L',lambda:t.command(t.ADB,'-s',t.SERIAL,'shell','input','keycombination','113','40'))
        t.adb('shell','input','keyevent','111');d.get(url+'one');d.get(url+'two')
        for label,codes in [('Alt_Left',['57','21']),('Alt_Right',['57','22']),('F5',['135']),('Ctrl_F5',['113','135']),('Ctrl_K',['113','39']),('Ctrl_Shift_K',['113','59','39'])]:
            attempt('android_'+label,lambda codes=codes:t.command(t.ADB,'-s',t.SERIAL,'shell','input','keycombination',*codes) if len(codes)>1 else t.command(t.ADB,'-s',t.SERIAL,'shell','input','keyevent',*codes))
            t.adb('shell','input','keyevent','111')
        for label,button in [('movement',None),('left',0),('right',2),('middle',1)]:
            d.get(url)
            attempt('uiautomator_mouse_'+label,lambda button=button:native_mouse(b,1000,650,button))
            t.adb('shell','input','keyevent','111')
        t.dump(out/'server_requests.json',requests)
    except Exception as e:
        t.dump(out/'error.json',dict(error=str(e),traceback=traceback.format_exc()))
        print(traceback.format_exc(),flush=True)
    finally:
        if b:
            try:b.close()
            except Exception:pass
        if c:c.close()
        server.shutdown()

def native_probe(root,framework=False):
    out=root/(('framework_mouse_' if framework else 'native_mouse_')+uuid.uuid4().hex[:8]);out.mkdir();b=None
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200);self.send_header('Content-Type','text/html');self.end_headers();self.wfile.write(PAGE)
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('0.0.0.0',8771),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        b=t.session();d=b.d;t.dump(out/'capabilities.json',d.capabilities)
        jobs=[('movement','move'),('left',1),('right',2),('middle',4),('wheel','wheel')] if framework else [('movement',None),('left',0),('right',2),('middle',1)]
        for label,button in jobs:
            p=out/label;p.mkdir();r=dict(method='Android framework SOURCE_MOUSE' if framework else 'UiAutomator2 native W3C mouse',button=button)
            try:
                d.get('http://10.0.2.2:8771/')
                r['before']=d.execute_script('return {id:docId,events:events}')
                r['injection']=framework_mouse(root,1000,900,button) if framework else native_mouse(b,1000,650,button)
                time.sleep(.8)
                r['after']=d.execute_script('return {id:docId,events:events}')
                b.snap(p,'after');t.adb('shell','input','keyevent','111')
            except Exception as e:r.update(error=str(e),traceback=traceback.format_exc())
            t.dump(p/'result.json',r);print('NATIVE_MOUSE '+label+' '+json.dumps(r.get('after',r.get('error'))),flush=True)
    finally:
        if b:b.close()
        server.shutdown()

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True,type=Path);ap.add_argument('--native-only',action='store_true');ap.add_argument('--framework-only',action='store_true');args=ap.parse_args();t.verify()
    if args.native_only or args.framework_only:native_probe(args.root.resolve(),args.framework_only)
    else:inputs(args.root.resolve())
