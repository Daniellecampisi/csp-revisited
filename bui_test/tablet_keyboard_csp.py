"""Supplemental F5 experiments using the unchanged mobile reload identity/CSP oracle."""
import argparse, hashlib, json, time, traceback, uuid
from pathlib import Path
import tablet_night as t

def run(root,only=None):
    suite=t.configure_existing()
    import run_mobile_interactions as mobile
    for spec in suite.load_matrix():
        if spec['browser']!='chrome' or spec['existing_interaction']!='pull_refresh':continue
        if only and 'supplemental_F5_'+spec['policy_id'] not in only:continue
        out=root/'keyboard_csp'/('F5_'+spec['policy_id']+'__'+uuid.uuid4().hex[:8]);out.mkdir(parents=True)
        b=None;original_touch=mobile.touch;actual=[]
        def keyboard_instead_of_pull(d,x,y,end=None):
            if end is None:return original_touch(d,x,y,end)
            result=t.command(t.ADB,'-s',t.SERIAL,'shell','input','keyboard','keyevent','KEYCODE_F5')
            actual.append(dict(actual_method='Android framework keyboard F5',command=result,unused_reused_touch_geometry=dict(start=[x,y],end=end)))
            t.dump(out/'actual_input.json',actual)
        try:
            b=t.session();b.d.switch_to.context('NATIVE_APP')
            t.dump(out/'capabilities.json',b.d.capabilities)
            mobile.touch=keyboard_instead_of_pull
            r=suite.mobile_case(b.d,spec,out)
            r.update(configuration_id='supplemental_F5_'+spec['policy_id'],canonical_source_configuration_id=spec['configuration_id'],
                actual_interaction='Android framework keyboard F5',input_records=actual,denominator='supplemental; excluded from canonical 52',
                oracle='unchanged mobile_case document replacement + before/after connection_verdict')
        except Exception as e:r=dict(configuration_id='supplemental_F5_'+spec['policy_id'],status='ERROR',reason=str(e),exception=traceback.format_exc(),actual_input=actual)
        finally:
            mobile.touch=original_touch
            if b:
                try:b.snap(out,'final');b.close()
                except Exception:pass
        t.dump(out/'result.json',r);print('KEYBOARD_CSP '+r['configuration_id']+' '+r['status'],flush=True)
    host_proofs=[json.loads(p.read_text()) for p in root.glob('host_keyboard_*/Alt_Left/result.json')]
    if (not only or 'supplemental_host_Alt_Left_B0' in only) and any(r.get('before',{}).get('url','').endswith('/two') and r.get('after',{}).get('url','').endswith('/one') for r in host_proofs):
        from tablet_host import windows,chord
        matches=[w for w in windows() if t.AVD in w['title']]
        out=root/'keyboard_csp'/('host_Alt_Left_B0__'+uuid.uuid4().hex[:8]);out.mkdir(parents=True)
        b=None;port=None;original_adb=suite.adb;records=[]
        def keyboard_back(*args):
            if args==('shell','input','keyevent','4'):
                if len(matches)!=1:raise RuntimeError('Verified tablet window unavailable')
                record=chord(matches[0]['hwnd'],[0x12,0x25]);records.append(record);t.dump(out/'actual_input.json',records);return ''
            return original_adb(*args)
        try:
            spec=next(s for s in suite.load_matrix() if s['configuration_id']=='chrome_B_native_back_B0')
            b=t.session();port=t.adb('forward','tcp:0','localabstract:chrome_devtools_remote').strip()
            t.dump(out/'capabilities.json',b.d.capabilities)
            suite.adb=keyboard_back
            r=suite.content_case(b,spec,out,port)
            r.update(configuration_id='supplemental_host_Alt_Left_B0',canonical_source_configuration_id=spec['configuration_id'],
                actual_interaction='Windows host Alt+Left forwarded to Android Chrome',input_records=records,
                denominator='supplemental; excluded from canonical 52',oracle='unchanged B0 before/after blocked inline-script probes')
        except Exception as e:r=dict(configuration_id='supplemental_host_Alt_Left_B0',status='ERROR',reason=str(e),exception=traceback.format_exc(),actual_input=records)
        finally:
            suite.adb=original_adb
            if b:
                try:b.snap(out,'final');b.close()
                except Exception:pass
            if port:t.adb('forward','--remove','tcp:'+port)
        t.dump(out/'result.json',r);print('KEYBOARD_CSP '+r['configuration_id']+' '+r['status'],flush=True)
    forward_proofs=[json.loads(p.read_text()) for p in root.glob('host_keyboard_*/Alt_Right/result.json')]
    if (not only or 'supplemental_host_Alt_Right_B0' in only) and any(r.get('before',{}).get('url','').endswith('/one') and r.get('after',{}).get('url','').endswith('/two') for r in forward_proofs):
        from tablet_host import windows,chord
        from csp_completion import probe_inline
        from browser_final import DOC
        matches=[w for w in windows() if t.AVD in w['title']]
        out=root/'keyboard_csp'/('host_Alt_Right_B0__'+uuid.uuid4().hex[:8]);out.mkdir(parents=True);b=None
        r=dict(configuration_id='supplemental_host_Alt_Right_B0',actual_interaction='Windows host Alt+Right after native backward-history preparation',denominator='supplemental; excluded from canonical 52',input_records=[])
        try:
            assert len(matches)==1
            b=t.session();d=b.d;t.dump(out/'capabilities.json',d.capabilities)
            protected=suite.BASE+'/expansion/regression/back_start.html';plain=suite.BASE+'/expansion/regression/back_second.html'
            fixture=t.HERE/'Regression Tests/HTML/back_start.html'
            r.update(fixture=str(fixture),fixture_sha256=hashlib.sha256(fixture.read_bytes()).hexdigest(),csp="script-src 'none';",delivery='existing fixture meta CSP')
            body,headers=suite.get(protected.replace(suite.BASE,suite.HOST));r.update(response_headers=headers,delivered_sha256=hashlib.sha256(body).hexdigest())
            d.get(plain);d.get(protected);r['before']=json.loads(d.execute_script('return '+DOC));r['before_probe']=probe_inline(d);b.snap(out,'before')
            r['input_records'].append(chord(matches[0]['hwnd'],[0x12,0x25]));suite.wait(lambda:d.current_url==plain)
            r['input_records'].append(chord(matches[0]['hwnd'],[0x12,0x27]));suite.wait(lambda:d.current_url==protected)
            r['after']=json.loads(d.execute_script('return '+DOC));r['after_probe']=probe_inline(d)
            r['status']='PASS' if r['before_probe']['blocked'] and r['after_probe']['blocked'] else 'FAIL' if r['after_probe']['executed'] else 'INCONCLUSIVE'
            r['oracle']='unchanged B0 condition: before/after blocked inline-script probes after verified destination'
            r['browser_logs']=d.get_log('browser');b.snap(out,'after')
        except Exception as e:r.update(status='ERROR',reason=str(e),exception=traceback.format_exc())
        finally:
            if b:
                try:b.close()
                except Exception:pass
        t.dump(out/'result.json',r);print('KEYBOARD_CSP '+r['configuration_id']+' '+r['status'],flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True,type=Path);ap.add_argument('--only',nargs='*');args=ap.parse_args();t.verify();run(args.root.resolve(),args.only)
