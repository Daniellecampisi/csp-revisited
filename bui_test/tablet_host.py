"""Inspect and exercise a verified tablet emulator window via the Windows keyboard path."""
import argparse, ctypes, json, subprocess, threading, time, traceback, uuid
from ctypes import wintypes as w
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import tablet_night as t
from tablet_input import PAGE

user=ctypes.WinDLL('user32',use_last_error=True)
user.GetWindowTextLengthW.argtypes=[w.HWND]
user.GetWindowTextW.argtypes=[w.HWND,w.LPWSTR,ctypes.c_int]
user.IsWindowVisible.argtypes=[w.HWND]
user.GetForegroundWindow.restype=w.HWND
user.SetForegroundWindow.argtypes=[w.HWND]
CALLBACK=ctypes.WINFUNCTYPE(w.BOOL,w.HWND,w.LPARAM)

def windows():
    found=[]
    def visit(hwnd,param):
        n=user.GetWindowTextLengthW(hwnd);text=ctypes.create_unicode_buffer(n+1);user.GetWindowTextW(hwnd,text,n+1)
        if user.IsWindowVisible(hwnd) and ('emulator' in text.value.lower() or 'tablet' in text.value.lower()):
            found.append(dict(hwnd=int(hwnd),title=text.value))
        return True
    user.EnumWindows(CALLBACK(visit),0)
    return found

class MOUSE(ctypes.Structure):
    _fields_=[('dx',w.LONG),('dy',w.LONG),('mouseData',w.DWORD),('dwFlags',w.DWORD),('time',w.DWORD),('dwExtraInfo',ctypes.c_size_t)]
class KEY(ctypes.Structure):
    _fields_=[('wVk',w.WORD),('wScan',w.WORD),('dwFlags',w.DWORD),('time',w.DWORD),('dwExtraInfo',ctypes.c_size_t)]
class UNION(ctypes.Union):
    _fields_=[('mi',MOUSE),('ki',KEY)]
class INPUT(ctypes.Structure):
    _anonymous_=('u',)
    _fields_=[('type',w.DWORD),('u',UNION)]
user.SendInput.argtypes=[w.UINT,ctypes.POINTER(INPUT),ctypes.c_int]

def chord(hwnd,keys):
    user.SetForegroundWindow(hwnd);time.sleep(.3)
    if user.GetForegroundWindow()!=hwnd:raise RuntimeError('Verified emulator window could not receive foreground focus; no host keys sent')
    emitted=[]
    try:
        for key in keys:
            value=INPUT(type=1,ki=KEY(wVk=key));assert user.SendInput(1,ctypes.byref(value),ctypes.sizeof(INPUT))==1
            emitted.append(key);time.sleep(.06)
    finally:
        for key in reversed(emitted):
            value=INPUT(type=1,ki=KEY(wVk=key,dwFlags=2));user.SendInput(1,ctypes.byref(value),ctypes.sizeof(INPUT));time.sleep(.04)
    return dict(method='Windows SendInput to verified foreground emulator',keys=keys,hwnd=hwnd)

def probe(root,only=None):
    out=root/('host_keyboard_'+uuid.uuid4().hex[:8]);out.mkdir()
    found=windows();t.dump(out/'windows.json',found)
    matches=[item for item in found if t.AVD in item['title'] or ('Android Emulator' in item['title'] and t.SERIAL.split('-')[-1] in item['title'])]
    if len(matches)!=1:
        t.dump(out/'error.json',dict(error='Could not uniquely identify tablet host window; no input sent',windows=found));return
    hwnd=matches[0]['hwnd']
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200);self.send_header('Content-Type','text/html');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(PAGE)
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('0.0.0.0',8771),Handler);threading.Thread(target=server.serve_forever,daemon=True).start();b=None
    try:
        b=t.session();d=b.d;url='http://10.0.2.2:8771/'
        def state():return d.execute_script('return {url:location.href,id:docId,events:events,focus:document.activeElement.id,value:document.querySelector("#typing").value}')
        for name,keys in [('ordinary_H',[0x48]),('Ctrl_L',[0x11,0x4c]),('Alt_Left',[0x12,0x25]),('Alt_Right',[0x12,0x27]),('F5',[0x74]),('Ctrl_F5',[0x11,0x74]),('Ctrl_K',[0x11,0x4b]),('Ctrl_Shift_K',[0x11,0x10,0x4b])]:
            if only and name not in only:continue
            p=out/name;p.mkdir();r=dict(method='Windows host keyboard forwarding')
            kernel=(p/'getevent.txt').open('wb');proc=subprocess.Popen([t.ADB,'-s',t.SERIAL,'shell','getevent','-lt'],stdout=kernel,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                d.get(url+'one');d.get(url+'two');d.find_element('css selector','#typing').click()
                if name=='Alt_Right':
                    chord(hwnd,[0x12,0x25]);time.sleep(.5)
                    if not d.current_url.endswith('/one'):raise RuntimeError('Forward precondition not established: native Alt+Left did not return to /one')
                r['before']=state();r['injection']=chord(hwnd,keys);time.sleep(1)
                r['after']=state();b.snap(p,'after')
                chord(hwnd,[0x1b])
            except Exception as e:r.update(error=str(e),traceback=traceback.format_exc())
            finally:proc.terminate();proc.wait(timeout=5);kernel.close()
            t.dump(p/'result.json',r);print('HOST_KEY '+name+' '+json.dumps({k:v for k,v in r.get('after',r).items() if k!='events'}),flush=True)
        # Reopen setup stalled the real ChromeDriver; preserve that trial, but do
        # not repeat its close/reopen path in this reusable default probe.
    finally:
        if b:b.close()
        server.shutdown()

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);ap.add_argument('--inspect-only',action='store_true');ap.add_argument('--only',nargs='*');args=ap.parse_args();t.verify()
    if args.inspect_only:
        found=windows();t.dump(args.root/'host_emulator_windows.json',found);print(json.dumps(found))
    else:probe(args.root.resolve(),args.only)
