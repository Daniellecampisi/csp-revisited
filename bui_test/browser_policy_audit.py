"""Evidence-derived coverage; scope and denominators are written explicitly."""
import csv
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import parse_qs,urlsplit
sys.path.insert(0,str(Path(__file__).resolve().parent/'src'))
from mobile_bui.corpus import ORIGINAL_ROOT
from mobile_bui.scenario_loader import parse_scenario,sha256_file

def normalized_policy(value):
    # Lexical whitespace normalization only. Not a claim of full CSP semantic equivalence.
    return ';'.join(' '.join(x.split()) for x in (value or '').split(';') if x.strip())

def config_key(fixture,policy,activation,delivery='response-header'):
    return hashlib.sha256(json.dumps([fixture,normalized_policy(policy),activation,delivery]).encode()).hexdigest()[:16]

def is_csp_observation(row):
    return (row['oracle_status']=='CONSISTENT' and row['execution_status'] in {'PASS','OBSERVED'}
            and bool(row['exact_csp']) and row['classification']!='permissive control')

def write_csv(path,rows):
    if not rows:return
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w',encoding='utf-8-sig',newline='') as f:w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)

def main(root):
    root=Path(root);project=Path(__file__).resolve().parent;rows=[]
    def add(case,source_hash,variant_hash,policy,browser,activation,status,oracle,classification,evidence,scope,observed='',version='',delivery='response-header'):
        browser={'Android Chrome':'chrome','Android Firefox':'firefox'}.get(browser,browser)
        match=re.search(r'(?:Firefox|Chrome)/([\d.]+)',str(version))
        if match:version=match.group(1)
        activation={'android-target-blank':'anchor target=_blank','native-new-window':'native new-window menu',
            'android_chrome_native_long_press_open_in_new_tab':'native new-tab menu',
            'android_chrome_native_long_press_open_in_new_window':'native new-window menu'}.get(activation,activation)
        rows.append(dict(scenario_id=case,original_fixture_sha256=source_hash,executed_fixture_variant_sha256=variant_hash,
            exact_csp=policy or '',policy_id=hashlib.sha256(normalized_policy(policy).encode()).hexdigest()[:12],
            policy_delivery=delivery,
            policy_role='permissive control only' if classification=='permissive control' else 'input creator/header or regression-meta policy; child inheritance is an experimental question',
            directives_present=';'.join(x.strip().split()[0] for x in (policy or '').split(';') if x.strip()),
            directives_actually_observed=observed,nonce_restriction=bool(re.search(r"'nonce-",policy or '')),
            hash_restriction=bool(re.search(r"'sha(?:256|384|512)-",policy or '')),browser=browser,browser_version=version,tested_platform='Android emulator; Windows automation host',
            untested_policy_features='; '.join(x for token,x in [("unsafe-eval","eval behavior not asserted"),("strict-dynamic","transitive dynamic-script trust not asserted"),("script-src-attr","attribute-handler behavior not asserted")] if token in (policy or '')),
            interaction=activation,classification=classification,execution_status=status,oracle_status=oracle,
            fixture_policy_activation_id=config_key(source_hash,policy,activation,delivery),
            concrete_variant_configuration_id=config_key(variant_hash,policy,activation,delivery),evidence_path=str(evidence),evidence_scope=scope))
    # Preserve raw historical declarations; do not silently upgrade them to current protocol results.
    excluded_non_live=[]
    for p in sorted((project/'results/raw').glob('*.json')):
        d=json.loads(p.read_text());activation=d.get('interaction_mode') or d.get('android_mapping') or d.get('interaction_source_title','unknown')
        if d.get('result_origin')!='live_device':excluded_non_live.append(str(p));continue
        if activation=='native':activation='native new-tab menu' if d.get('interaction_source_title')=='Open link in new tab' else d.get('interaction_source_title',activation)
        observed=('connect-src' if d.get('source_set')=='blob' else 'script-src') if d.get('oracle_status')=='CONSISTENT' else ''
        if d.get('record_type')=='POSITIVE_CONTROL':classification='permissive control'
        else:classification='adapted local fixture; native action only if documented'
        add(d['case_id'],d.get('original_html_sha256',''),d.get('adapted_html_sha256',''),d.get('response_csp_header') or d.get('csp'),d.get('tested_browser','unknown'),activation,d.get('execution_status'),d.get('oracle_status'),classification,p,'historical raw declaration; preserve original fidelity flags',observed,d.get('environment',{}).get('browser_version',''))
        rows[-1]['served_response_sha256']=d.get('environment',{}).get('served_html_sha256','')
    completion=project/'results/firefox/completion_096c297e-a8ed-4a92-ba6e-0c51f8f2e0fa'
    for p in sorted((completion/'trials').glob('*/result.json')):
        d=json.loads(p.read_text());orig=d.get('original_fixture_sha256') or d.get('fixture_sha256','');activation='anchor target=_blank' if not d['case_id'].startswith('regression') else 'native Back' if d['case_id']=='regression_back' else 'native javascript new-tab menu'
        add(d['case_id'],orig,d.get('fixture_sha256',''),d.get('csp'),d['browser'],activation,d['execution_status'],d['oracle_status'],'original regression' if d['case_id']=='regression_back' else 'adapted' if d['case_id'].startswith('24') else 'unsupported',p,'prior reviewed completion campaign','connect-src' if d['case_id'].startswith('24') and d['oracle_status']=='CONSISTENT' else 'script-src' if d['oracle_status']=='CONSISTENT' else '',d.get('user_agent',''),delivery='meta' if d['case_id'].startswith('regression_') else 'response-header')
        rows[-1]['served_response_sha256']=d.get('served_sha256','')
    alternatives=project/'results/firefox/alternatives_331a13a9-bc13-450b-8cfe-bc99ad65a419'
    for p in sorted(alternatives.glob('*_*/result.json')):
        d=json.loads(p.read_text())
        for method,v in d['methods'].items():
            activation={'anchor':'anchor target=_blank','popup':'synchronous user popup','frame':'anchor into named iframe','ordinary_tap':'ordinary javascript anchor'}.get(method,method)
            control=method=='permissive_control'
            classification='permissive control' if control else 'adapted' if d['kind']=='blob' else 'supplemental added-header diagnostic' if d['kind']=='javascript' else 'supplemental; not original interaction'
            add(d['kind']+'_'+d['template'],d['fixture_sha256'],v.get('control_fixture_sha256',d['fixture_sha256']),"script-src 'unsafe-inline';" if control else d['csp'],'firefox',activation,v['status'],v['oracle_status'],classification,p.parent/method,'prior targeted alternatives; permissive copies are controls, not CSP coverage','connect-src' if d['kind']=='blob' and v['oracle_status']=='CONSISTENT' else 'script-src' if v['oracle_status']=='CONSISTENT' else '',d.get('user_agent',''),delivery='meta' if control else 'meta+response-header' if d['kind']=='javascript' else 'response-header')
            rows[-1]['served_response_sha256']=v.get('control_fixture_sha256',d['fixture_sha256'])
    for p in sorted([*root.glob('chrome_*/result.json'),*root.glob('firefox_*/result.json')]):
        d=json.loads(p.read_text())
        for v in d.get('trials',[]):
            fixture=v['fixture'];method=v['method'];src=Path(v.get('fixture_path',''));source_hash=sha256_file(src) if src.is_file() else v.get('fixture_sha256','')
            activation={'anchor':'anchor target=_blank','popup':'synchronous user popup','frame':'anchor into named iframe','ordinary':'ordinary javascript anchor','menu':'native javascript new-tab menu' if fixture=='javascript' else 'native new-window menu' if fixture=='blob' else 'HTTPS new-tab control'}.get(method,method)
            classification='supplemental' if fixture in {'data3','data8','blob3','javascript'} else 'adapted' if method in {'anchor','popup'} else 'unsupported' if not v.get('requested_action_available',False) else 'native attempted'
            if method.startswith('permissive'):classification='permissive control'
            observed='connect-src' if fixture=='blob' and v['oracle_status']=='CONSISTENT' else 'script-src-elem' if fixture in {'data3','data8','blob3'} and v['oracle_status']=='CONSISTENT' else 'script-src' if v['oracle_status']=='CONSISTENT' else ''
            delivery=v.get('policy_delivery') or ('meta' if method.startswith('permissive') else 'meta+response-header' if fixture=='javascript' else 'response-header')
            if fixture=='javascript' and delivery=='meta+response-header':classification='supplemental added-header diagnostic'
            add(v.get('case_id') or fixture,source_hash,v.get('fixture_sha256',''),"script-src 'unsafe-inline';" if method.startswith('permissive') else v.get('policy'),d['browser'],activation,v['status'],v['oracle_status'],classification,p.parent/(fixture+'_'+method),'current focused campaign',observed,v.get('user_agent',''),delivery=delivery)
            rows[-1]['served_response_sha256']=v.get('fixture_sha256','')
    # Unsupported source inventory is separate from executions and cannot enlarge the executed denominator.
    inventory=[]
    for kind in ['blob','data']:
        for p in sorted((ORIGINAL_ROOT/'scenarios'/kind).glob('*.json')):
            s=parse_scenario(p,kind);fixture=ORIGINAL_ROOT/'html'/(s.template_id+'.html');inventory.append(dict(scenario_id=s.case_id,source_fixture=str(fixture),fixture_sha256=sha256_file(fixture),exact_csp=s.csp,source_action=s.primary_action.title,source_browser=s.source_browser,source_json=str(p),source_configuration_id=config_key(sha256_file(fixture),s.csp,s.primary_action.title)))
    policies=[];source_cells=set();html_hashes={p.stem:sha256_file(p) for p in (ORIGINAL_ROOT/'html').glob('sep_*.html')}
    for i in range(21):
        p=ORIGINAL_ROOT/'csp_test_lists'/f'csp-test-list-{i}.txt';line=p.read_text(encoding='utf-8-sig').splitlines()[0];policy=parse_qs(urlsplit(line).query)['csp'][0]
        per_index=set();templates=set()
        for source in [p,p.with_name(f'csp-test-list-need-mouse-{i}.txt')]:
            for original_url in source.read_text(encoding='utf-8-sig').splitlines():
                u=urlsplit(original_url.strip().lstrip('\ufeff'));values=parse_qs(u.query).get('csp',[])
                if not values:continue
                normalized=normalized_policy(values[0]);template=Path(u.path).name
                per_index.add(normalized);templates.add(template)
                if template in html_hashes:source_cells.add((html_hashes[template],normalized))
        assert per_index=={normalized_policy(policy)},f'Policy varies within original index {i}'
        policies.append(dict(index=i,exact_policy=policy,normalized_policy=normalized_policy(policy),source_path=str(p),sha256=sha256_file(p),nonce="'nonce-" in policy,hash=bool(re.search(r"'sha(?:256|384|512)-",policy)),source_templates=len(templates)))
    valid=[r for r in rows if is_csp_observation(r)]
    first={};concrete={}
    for r in rows:
        key=(r['browser'],r['fixture_policy_activation_id']);r['first_observed_configuration_row']=key not in first;first[key]=True
        r['repeated_source_id_does_not_add_configuration']=not r['first_observed_configuration_row']
    executed_policies={normalized_policy(r['exact_csp']) for r in valid};available={p['normalized_policy'] for p in policies};matching=executed_policies&available
    touched={(r['original_fixture_sha256'],normalized_policy(r['exact_csp'])) for r in valid}&source_cells
    exact_touched={(r['original_fixture_sha256'],normalized_policy(r['exact_csp'])) for r in valid if r['original_fixture_sha256']==r['executed_fixture_variant_sha256']}&source_cells
    for p in policies:p['has_csp_verdict_in_audited_evidence']=p['normalized_policy'] in executed_policies
    summary=dict(scope='35 legacy raw records, all prior completion trials, previous targeted alternatives, and this final focused campaign; smoke/load-only diagnostics excluded from CSP success.',
        inventory_source_ids=len(inventory),manifest_entries=json.loads((project/'corpus/manifest.json').read_text())['copied_file_count'],
        distinct_imported_fixture_policy_source_action_configs=len({r['source_configuration_id'] for r in inventory}),
        evidence_rows=len(rows),excluded_records_without_live_device_origin=excluded_non_live,valid_csp_observation_rows=len(valid),distinct_executed_policy_strings=len(executed_policies),
        distinct_policy_string_and_delivery_configs=len({(normalized_policy(r['exact_csp']),r['policy_delivery']) for r in valid}),
        distinct_fixture_policy_activation_configs=len({r['fixture_policy_activation_id'] for r in valid}),
        distinct_concrete_fixture_variant_policy_activation_configs=len({r['concrete_variant_configuration_id'] for r in valid}),
        distinct_configs_by_browser={b:len({r['fixture_policy_activation_id'] for r in valid if r['browser']==b}) for b in ['chrome','firefox']},
        matching_original_21_policies=len(matching),matching_original_21_percent=round(100*len(matching)/21,2),
        matching_original_21_by_browser={b:len({normalized_policy(r['exact_csp']) for r in valid if r['browser']==b}&available) for b in ['chrome','firefox']},
        corpus_html_file_count=len(html_hashes),distinct_corpus_html_hashes=len(set(html_hashes.values())),nominal_source_fixture_id_header_cells=len(html_hashes)*21,
        available_source_fixture_header_cells=len(source_cells),source_fixture_header_cells_with_verdict=len(touched),
        source_fixture_header_cells_with_byte_identical_html=len(exact_touched),
        selected_source_cell_percent=round(100*len(touched)/len(source_cells),4),
        matched_fixture_policy_activation_configs=len({r['fixture_policy_activation_id'] for r in valid if r['browser']=='chrome'}&{r['fixture_policy_activation_id'] for r in valid if r['browser']=='firefox'}),
        sandbox_configurations_with_verdict=len({r['fixture_policy_activation_id'] for r in valid if 'sandbox' in r['directives_present'].split(';')}),
        frame_ancestors_configurations_with_verdict=len({r['fixture_policy_activation_id'] for r in valid if 'frame-ancestors' in r['directives_present'].split(';')}),
        hash_restriction_configurations_with_verdict=len({r['fixture_policy_activation_id'] for r in valid if r['hash_restriction']}),
        limitations='Policy strings normalized only for whitespace. Directives present are distinct from directives actually exercised. Iframe use does not constitute frame-ancestors coverage. No reproduction claim for the paper 80,651 scenarios per browser.')
    write_csv(root/'policy_coverage.csv',rows);write_csv(root/'source_inventory.csv',inventory);write_csv(root/'available_policies.csv',policies)
    (root/'policy_coverage_summary.json').write_text(json.dumps(summary,indent=2));print(json.dumps(summary,indent=2))
if __name__=='__main__':main(sys.argv[1])
