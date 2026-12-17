"""Offline, evidence-based export. Never modifies raw campaign attempts."""
import argparse, collections, csv, datetime, hashlib, json, re, shutil
from pathlib import Path
from urllib.parse import parse_qs,urlsplit
from firefox50_campaign import verdict

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);args=ap.parse_args();root=args.root.resolve()
 out=root/'audited';out.mkdir(exist_ok=False)
 specs=json.loads((root/'selected_matrix.json').read_text(encoding='utf-8'))
 packets={};rows=[];attempts=[]
 for p in (root/'trials').glob('*/result.json'):
  r=json.loads(p.read_text(encoding='utf-8'));r['evidence_directory']=str(p.parent);r['_mtime']=p.stat().st_mtime_ns;attempts.append(r)
 assert len({s['configuration_id'] for s in specs})==52
 scenario_records=[]
 corpus=Path(__file__).parent/'corpus/upstream_original/scenarios'
 for category in ['data','blob']:
  for p in (corpus/category).glob('*.json'):
   r=json.loads(p.read_text(encoding='utf-8-sig'));url=urlsplit(r['corpus']);query=parse_qs(url.query)
   scenario_records.append(dict(id=p.stem,category=category,template=url.path.rsplit('/',1)[-1],policy=query.get('csp',[''])[0]))
 for spec in specs:
  candidates=[r for r in attempts if r['configuration_id']==spec['configuration_id']]
  assert candidates,'Selected row silently omitted: '+spec['configuration_id']
  r=dict(max(candidates,key=lambda r:r['_mtime']));r.pop('_mtime')
  r['initial_record_status']=r['status'];r['initial_record_reason']=r.get('reason');r['initial_record_scenario_id']=r.get('scenario_id')
  r['audit_notes']=[];pol=r['policy_id'];child=r.get('child_document') or {};href=r.get('target_href')
  # Correct metadata from exact original scenario/template/policy matches;
  # synthesized matrix controls have no invented original scenario identifier.
  template=Path(spec['fixture_id']).stem
  normalize=lambda p:re.sub(r'\s+',' ',p).strip()
  matches=[s['id'] for s in scenario_records if s['template']==template and normalize(s['policy'])==normalize(spec['exact_csp_header'])]
  r['source_scenario_ids']=matches;r['scenario_id']=matches[0] if len(matches)==1 else None
  r['scenario_mapping_note']='Exact upstream template and whitespace-normalized CSP match' if matches else 'Selected matrix-derived configuration; no exact original scenario/policy match'
  if r.get('action_completed') and r.get('child_payload_verified'):
   scripts=child.get('scripts',[]);text=scripts[0]['text'] if len(scripts)==1 else ''
   exact=[]
   for e in r.get('browser_errors',[]):
    line=e.get('lineText','');prefix=line[:-3] if line.endswith('...') else line
    # Child parser line1, unique creator URL, exact child source prefix;
    # original bootstrap is multiline and was already completed before input.
    if (prefix and text.startswith(prefix) and e.get('category')=='CSP' and not e.get('warning')
        and e.get('sourceName')==r.get('parent_url') and e.get('lineNumber')==1
        and re.search(r'(script-src|default-src)',str(e.get('errorMessage','')))):
     exact.append(e)
   if exact:
    r['audit_script_block_evidence']=exact
    r['audit_notes'].append('Firefox50 policy-owning parent sourceName is linked to the exact verified child parser script by line1 and lineText; no innerWindowID invented.')
    r['script_execution']='BLOCKED_VERIFIED';r['csp_outcome']='SCRIPT_BLOCK_VERIFIED'
    r['status']=verdict(pol,True,True,exact,[],[],False,[])
    r['reason']='Exact child parser script blocked under creator policy; compared with preserved selected expectation'
   # Positive execution witness can be an exception emitted from the unique
   # blob script itself. This does not by itself attribute a source-less CSP message.
   execution=[e for e in r.get('browser_errors',[]) if e.get('sourceName')==href and e.get('exception') and e.get('lineNumber')==1 and 'NetworkError' in str(e.get('errorMessage','')) and text.startswith('fetch(')]
   if execution and not exact:
    r['audit_execution_evidence']=execution;r['script_execution']='EXECUTED_VERIFIED'
    r['audit_notes'].append('Original unique blob script reached fetch; source-less external-target CSP diagnostic remains insufficiently attributed for final verdict.')
  if pol.startswith('M'):
   errors=r.get('bootstrap_errors',[])
   syntax=[e for e in errors if e.get('sourceName')==r.get('parent_url') and 'SyntaxError' in str(e.get('errorMessage',''))]
   blocks=[e for e in errors if e.get('sourceName')==r.get('parent_url') and e.get('category')=='CSP' and not e.get('warning')]
   r['reason']='Unchanged fixture bootstrap failed before native action: '+('source-attributed SyntaxError at optional chaining/spread' if syntax else 'source-attributed CSP bootstrap block' if blocks else 'required telemetry not established')
   r['bootstrap_failure_evidence']=syntax or blocks;r['instrumentation_limitation']=True
  if pol=='J0' and r.get('action_completed') and not r.get('parent_before',{}).get('scripts'):
   blocks=[e for e in r.get('browser_errors',[]) if e.get('sourceName')==r.get('parent_url') and e.get('category')=='CSP' and not e.get('warning') and "script-src 'none'" in str(e.get('errorMessage',''))]
   if blocks:
    r['audit_script_block_evidence']=blocks;r['status']='PASS';r['script_execution']='BLOCKED_VERIFIED';r['csp_outcome']='SCRIPT_BLOCK_VERIFIED'
    r['reason']='Sole JavaScript anchor physically tapped; script-free fixture and unique source-attributed script-src enforcement message'
  if r['status'] in ['PASS','FAIL']:
   assert r.get('action_completed') and r.get('delivered_policy_verified'),r['configuration_id']
  raw=Path(r['evidence_directory'])/'rdp_packets.json';assert raw.is_file()
  r['raw_rdp_packet_file']=str(raw);r['candidate_build_provenance']=json.loads((root/'provenance.json').read_text())
  (out/(r['configuration_id']+'.json')).write_text(json.dumps(r,indent=2,ensure_ascii=False),encoding='utf-8');rows.append(r)
 counts=dict(collections.Counter(r['status'] for r in rows))
 for s in ['PASS','FAIL','INCONCLUSIVE','SKIPPED']:counts.setdefault(s,0)
 counts.update(selected=52,unique_attempted=sum(r.get('attempted',False) for r in rows),physical_actions_completed=sum(r.get('action_completed',False) for r in rows),raw_attempts=len(attempts))
 (out/'campaign_results.json').write_text(json.dumps(rows,indent=2,ensure_ascii=False),encoding='utf-8')
 (out/'counts.json').write_text(json.dumps(counts,indent=2),encoding='utf-8')
 fields=['configuration_id','scenario_id','policy_id','category','status','initial_record_status','attempted','action_completed','navigation_result','script_execution','csp_outcome','reason','evidence_directory','raw_rdp_packet_file']
 def csvwrite(name,items):
  with (out/name).open('w',newline='',encoding='utf-8-sig') as f:
   w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(items)
 csvwrite('campaign_summary.csv',rows);csvwrite('failed_or_incomplete.csv',[r for r in rows if r['status']!='PASS']);csvwrite('all_attempts.csv',attempts)
 report=['# Firefox50 candidate build1 historical campaign','',
 'This is Mozilla50.1.0 candidate build1 (2015458076, build20161207183602), not confirmed final-release Firefox50.1.0.','',
 'Selected source: review/csp_expansion_final_validation/corrected_matrix.csv: 52 Firefox configurations, including 42 content configurations previously skipped by the original runner. The 42 original BUIzz scenario IDs (21 data/21 blob) are a separate denominator.','',
 '## Results','',json.dumps(counts),'',
 'All selected configurations had fixture/precondition attempts. Native input completed only where action_completed is true. Loading a fixture is not counted as completing its native action.','',
 'PASS/FAIL compare the unchanged selected modern expectations. Historical directive-support differences must not be presented as a newly discovered CSP bypass. Data frame navigation and script execution are recorded separately from CSP outcome.','',
 '## Evidence and limitations','',
 '- Raw attempts and original verdicts are preserved. This offline audit uses exact configuration IDs (D1 must not match D10/D11), and documents additional exact child-script/creator-policy correlations. Source-less connect diagnostics for unmarked external destinations remain INCONCLUSIVE even when fetch execution is verified.',
 '- UIAutomator was killed (exit137). Physical ADB taps used read-only element bounds plus screenshot/native-hierarchy verified viewport geometry. No JavaScript click or target URL navigation replaced the measured input.',
 '- Existing named-iframe and real script-element popup setups were retained; target payloads were not directly evaluated. The existing Back regression probe was reused. Parent HTTP navigation and read-only DOM inspection use RDP.',
 '- The 10 native-mobile rows did not reach refresh/tab-switch actions: unchanged bootstrap syntax or policy prerequisites failed. They are INCONCLUSIVE, not browser-policy blocks and not completed tests.',
 '- Per-case packets, cached diagnostics, script identities, exact policies, native screenshots, physical input geometry and browser response headers are in trials/. Global timestamped raw JSONL logs are rdp_*.jsonl. Local server requests/responses are http_raw.jsonl; the campaign-only collector database is events.sqlite3.',
 '- Campaign-created background tabs were preserved; verified native Back returned to the parent when required. No arbitrary tab closure was used. All campaign listener and forwarding cleanup results are in batch_cleanup_*.json.','',
 '## Failed or incomplete configurations','']
 report += [f"- {r['configuration_id']}: {r['status']}: {r.get('reason','')}" for r in rows if r['status']!='PASS']
 (out/'campaign_report.md').write_text('\n'.join(report)+'\n',encoding='utf-8')
 print(json.dumps(counts))
if __name__=='__main__':main()
