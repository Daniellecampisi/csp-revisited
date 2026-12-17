"""One M4 native retry with explicit page/tray states; never starts GeckoDriver."""
from pathlib import Path
import json
import re
import time
import uuid
import xml.etree.ElementTree as ET
from urllib.parse import urlencode
import csp_expansion as c
import run_mobile_interactions as m

def document(tree):
    ids=[re.search(r'Document:\s*([0-9a-f-]{36})',n.get('text','')) for n in tree.iter()]
    values={v[1] for v in ids if v}
    return next(iter(values)) if len(values)==1 else None

def is_tray(tree):
    return any(n.get('content-desc')=='Open tabs menu' for n in tree.iter()) and any(n.get('content-desc')=='Add tab' for n in tree.iter())

def view_state(tree, original=None, second=None):
    if is_tray(tree):return 'TAB_TRAY'
    titles={n.get('text') for n in tree.iter() if n.get('class')=='android.webkit.WebView'}
    if original in titles and original is not None and document(tree):return 'ORIGINAL_PAGE'
    if second in titles and second is not None and document(tree):return 'SECOND_PAGE'
    home=any(n.get('content-desc')=='Firefox' or n.get('text')=='All stories' for n in tree.iter())
    return 'NEW_TAB' if home and not document(tree) else 'UNKNOWN'

def tab_count(tree):
    counts={int(v[1]) for n in tree.iter() if (v:=re.search(r'Non-private Tabs Open: (\d+)',n.get('content-desc','')))}
    return next(iter(counts)) if len(counts)==1 else None

def fresh_post_return(observation,probe):
    # Beacon arrival order is not browser execution order.
    return (any(v.get('time',0)>probe['time'] for v in observation['violations']) and
            any(e['type']=='header' and e.get('reason')=='native-probe-button'
                and e.get('time',0)>probe['time'] and e.get('csp')==observation['header']
                for e in observation['events']))

class StateBlocked(RuntimeError):pass
class VerifiedFailure(RuntimeError):pass

def run_once(root, *, driver=None, evidence_dir=None):
    root=Path(root).resolve();out=Path(evidence_dir) if evidence_dir else root/'retry'
    out.mkdir(exist_ok=evidence_dir is not None)
    owns_driver=driver is None
    transitions_path=(root if owns_driver else out)/'transitions.json'
    spec=next(r for r in c.load_matrix() if r['configuration_id']=='firefox_M_tab_switch_M4')
    policy=spec['exact_csp_header'];run=uuid.uuid4().hex
    original='MOBILE tab_switch '+run[:8];second='MOBILE second_tab '+run[:8]
    url=c.BASE+m.PAGE+'?'+urlencode(dict(run_id=run,case_id='tab_switch',configuration_id=spec['configuration_id']))
    transitions=[];d=driver
    result=dict(configuration_id=spec['configuration_id'],browser='firefox',run_id=run,exact_csp_header=policy,fixture_sha256=spec['fixture_hash'],status='INCONCLUSIVE',single_measurement_retry=True)
    def records(case=None):
        params=dict(run_id=run)
        if case:params['case_id']=case
        return json.loads(c.get(c.HOST+'/api/events?'+urlencode(params))[0])
    def observe(doc):
        rows=records('tab_switch');events=[e for e in m.browser_events(rows) if e['documentId']==doc]
        responses=[json.loads(e['body_text']) for e in rows if e['event_type']=='mobile_response' and e['method']=='GET' and json.loads(e['body_text']).get('document_id')==doc]
        return dict(document_id=doc,header=responses[-1]['response_headers'].get('Content-Security-Policy') if responses else None,
            nonce_ran=any(e['type']=='nonce-start' for e in events),header_checked=any(e['type']=='header' and e.get('csp')==policy for e in events),
            violations=[e for e in events if e['type']=='violation' and e.get('disposition')=='enforce' and e.get('effectiveDirective')=='connect-src' and '/mobile-experiments/blocked?' in e.get('blockedURI','') and e.get('documentURI')==url and m.normalize(e.get('originalPolicy',''))==m.normalize(policy)],
            blocked_arrivals=[e for e in rows if e['event_type']=='mobile_blocked'],events=events)
    def ready(o):return o['header']==policy and o['nonce_ran'] and o['header_checked'] and o['violations']
    def capture(name,expected=None):
        tree=ET.fromstring(m.snap(d,out,name));state=view_state(tree,original,second)
        item=dict(stage=name,state=state,document_id=document(tree),tab_count=tab_count(tree),screenshot=str(out/(name+'.png')),hierarchy=str(out/(name+'.xml')))
        transitions.append(item);c.dump(transitions_path,transitions)
        c.dump(out/(name+'_nodes.json'),[n.attrib for n in tree.iter()])
        if expected and state!=expected:raise StateBlocked('Expected '+expected+'; observed '+state+' at '+name)
        return tree
    def tray(name):
        tree=ET.fromstring(d.page_source)
        if not is_tray(tree):
            if view_state(tree,original,second) not in ['ORIGINAL_PAGE','SECOND_PAGE']:raise StateBlocked('Refused View all tabs outside a verified document')
            m.tray(d,'firefox',out,name+'_action')
        return capture(name,'TAB_TRAY')
    try:
        health=json.loads(c.get(c.HOST+'/health')[0]);assert Path(health['event_db']).resolve()==root/'events.sqlite3'
        if d is None:d=m.session('firefox')
        assert d.capabilities.get('noReset') is True
        c.dump((root if owns_driver else out)/'retry_capabilities.json',d.capabilities)
        d.activate_app('org.mozilla.firefox')
        # The preparation phase must already have returned to an actual page.
        start=ET.fromstring(d.page_source)
        if is_tray(start):capture('unexpected_start_tray');raise StateBlocked('Starting view is TAB_TRAY; not issuing address/navigation commands there')
        m.address(d,'firefox',url)
        initial=c.wait(lambda:next((e for e in m.browser_events(records('tab_switch')) if e['type']=='nonce-start'),None))
        before=c.wait(lambda:(o if ready(o:=observe(initial['documentId'])) else None))
        result['before']=before
        result['user_agent']=initial['userAgent']
        result['browser_delivered_policy_verified']=before['header_checked']
        tree=capture('01_original_page','ORIGINAL_PAGE');assert document(tree)==before['document_id']
        initial_count=tab_count(tree);result['initial_tab_count']=initial_count
        tray('02_tab_tray')
        m.pick(d,lambda n:any(m.text_is(n,t) for t in ['New tab','Add tab']) or n.get('resource-id','').endswith(('/new_tab_button','/new_tab_view')))
        capture('03_new_tab','NEW_TAB')
        m.address(d,'firefox',c.BASE+m.PAGE+'?'+urlencode(dict(run_id=run,case_id='second_tab',configuration_id=spec['configuration_id'])))
        second_start=c.wait(lambda:next((e for e in m.browser_events(records('second_tab')) if e['type']=='nonce-start'),None))
        second_tree=capture('04_second_page','SECOND_PAGE');assert document(second_tree)==second_start['documentId']
        result['second_document_id']=second_start['documentId']
        tree=tray('05_return_to_tab_tray');assert tab_count(tree)==initial_count+1
        # Bounded measured downward correction, only inside the actual tab list.
        for attempt in range(3):
            cards=c.firefox_tab_cards(tree,original)
            if len(cards)>1:raise StateBlocked('Multiple original-card containers')
            if len(cards)==1:break
            viewports=[n for n in tree.iter() if n.get('scrollable')=='true' and any(ch.get('content-desc','').startswith('Close tab ') for ch in n.iter())]
            if len(viewports)!=1:raise StateBlocked('No unique tab-list viewport')
            def boxes(t):
                p={ch:n for n in t.iter() for ch in n};return {n.get('content-desc'):list(map(int,re.findall(r'\d+',p[n].get('bounds','')))) for n in t.iter() if n.get('content-desc','').startswith('Close tab ') and p[n].get('checkable')=='true'}
            old=boxes(tree);b=list(map(int,re.findall(r'\d+',viewports[0].get('bounds'))));x=(b[0]+b[2])//2;y=b[1]+(b[3]-b[1])//3;delta=min(360,(b[3]-b[1])//5)
            m.touch(d,x,y,(x,y+delta));tree=capture('05_downward_correction_'+str(attempt),'TAB_TRAY');new=boxes(tree)
            movement={key:new[key][1]-old[key][1] for key in old.keys()&new.keys()}
            c.dump(out/('swipe_'+str(attempt)+'.json'),dict(viewport=b,start=[x,y],end=[x,y+delta],card_y_changes=movement))
            if not any(v>0 for v in movement.values()):raise StateBlocked('Downward correction did not move cards downward; stopped')
        cards=c.firefox_tab_cards(tree,original)
        if len(cards)!=1:raise StateBlocked('Original not uniquely selectable after measured corrections')
        capture('06_before_original_selection','TAB_TRAY')
        c.dump(out/'selected_card.json',dict(title=original,card=cards[0].attrib,children=[n.attrib for n in cards[0].iter()],point=m.center(cards[0])))
        m.touch(d,*m.center(cards[0]))
        # Exactly one selection tap. Poll state, never tap View all tabs or retry selection.
        end=time.monotonic()+8
        while time.monotonic()<end:
            t=ET.fromstring(d.page_source)
            if not is_tray(t):break
            time.sleep(.3)
        tree=capture('07_after_original_selection')
        if is_tray(tree):raise StateBlocked('Selection remained in TAB_TRAY; no repeated selection attempted')
        if view_state(tree,original,second)!='ORIGINAL_PAGE' or document(tree)!=before['document_id']:raise VerifiedFailure('Wrong document selected or original document identity changed')
        if tab_count(tree)!=initial_count+1:raise VerifiedFailure('Tab count changed unexpectedly')
        offset=max(e['id'] for e in records('tab_switch'))
        m.pick(d,lambda n:n.get('resource-id')=='mobile-probe')
        probe=c.wait(lambda:next((e for e in reversed(m.browser_events(records('tab_switch'))) if e['type']=='probe' and e.get('reason')=='native-probe-button' and e['event_id']>offset),None))
        after=c.wait(lambda:(o if ready(o:=observe(probe['documentId'])) and fresh_post_return(o,probe) else None))
        result['post_return_probe']=probe
        result['after']=after;result['document_preserved']=before['document_id']==after['document_id']
        if before['blocked_arrivals'] or after['blocked_arrivals']:raise VerifiedFailure('Blocked fetch reached collector')
        capture('08_original_page_post_csp','ORIGINAL_PAGE')
        result.update(status='PASS',fresh_post_return_violation_verified=True,tab_tray_disappeared=True)
    except VerifiedFailure as e:result.update(status='FAIL',reason=str(e))
    except Exception as e:
        import traceback
        result.update(status='INCONCLUSIVE',reason=str(e),traceback=traceback.format_exc())
        if d:
            try:capture('stopped_state')
            except Exception:pass
    finally:
        c.dump((root/'result.json') if owns_driver else (out/'state_result.json'),result)
        try:c.dump(out/'server_events.json',records())
        except Exception:pass
        if d and owns_driver:d.quit()
    return result

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',required=True,type=Path)
    args=parser.parse_args()
    print(json.dumps(run_once(args.root),indent=2))
