"""Read-only audit of saved evidence and canonical configuration accounting."""
import argparse,collections,hashlib,json
from pathlib import Path
import tablet_night as t
import csp_expansion as suite

def audit(root):
    specs={r['configuration_id']:r for r in suite.load_matrix() if r['browser']=='chrome'}
    errors=[];latest={};attempts=[]
    for path in sorted((root/'trials').glob('*/result.json'),key=lambda p:p.stat().st_mtime):
        r=json.loads(path.read_text());cid=r['configuration_id'];attempts.append(r);latest[cid]=r
        if cid not in specs:errors.append(dict(path=str(path),error='Unknown canonical ID'));continue
        spec=specs[cid]
        if r['specification']!=spec:errors.append(dict(path=str(path),error='Specification differs from authoritative matrix'))
        if r['status']=='PASS':
            if not r.get('browser_delivered_policy_verified'):errors.append(dict(path=str(path),error='PASS lacks browser-verified policy'))
            if spec['policy_id'] in {'D4','D5','D7','D9','D11'} and not r.get('execution_witness'):errors.append(dict(path=str(path),error='Positive data PASS lacks script navigation witness'))
            if spec['policy_id'].startswith('M'):
                for stage in ['before','after']:
                    o=r.get(stage,{})
                    if not (o.get('nonce_ran') and o.get('header_checked') and o.get('response_csp_header')==spec['exact_csp_header']):errors.append(dict(path=str(path),error='Mobile PASS lacks attributed '+stage+' policy/execution'))
                if spec['existing_interaction']=='pull_refresh' and r.get('real_reload_verified') is not True:errors.append(dict(path=str(path),error='Refresh PASS lacks document replacement'))
                if spec['existing_interaction']=='tab_switch' and r.get('document_preserved') is not True:errors.append(dict(path=str(path),error='Tab PASS lacks preserved document'))
            for pattern in ['final_native.png','final_native.xml','capabilities.json','logcat.json']:
                if not (path.parent/pattern).exists():errors.append(dict(path=str(path),error='PASS missing '+pattern))
    png_errors=[]
    for path in root.rglob('*.png'):
        if path.read_bytes()[:8]!=b'\x89PNG\r\n\x1a\n':png_errors.append(str(path))
    result=dict(selected=52,unique_attempted=len(latest),raw_attempts=len(attempts),
        final_statuses=collections.Counter(r['status'] for r in latest.values()),raw_statuses=collections.Counter(r['status'] for r in attempts),
        errors=errors,png_errors=png_errors,pending=sorted(set(specs)-set(latest)),oracle_source_sha256=hashlib.sha256((t.HERE/'csp_expansion.py').read_bytes()).hexdigest(),
        document_oracle_sha256=hashlib.sha256((t.HERE/'src/mobile_bui/document_oracle.py').read_bytes()).hexdigest())
    t.dump(root/'evidence_audit.json',result);print(json.dumps(result,indent=2))
    return not errors and not png_errors

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True,type=Path);args=ap.parse_args();raise SystemExit(0 if audit(args.root.resolve()) else 1)
