import json
import sys
import re
from bs4 import BeautifulSoup

def parse_csp_string(csp_str):
    """Parses a raw CSP string into a directive dictionary"""
    directives = {}
    if not csp_str:
        return directives
    
    raw_directives = csp_str.split(';')
    for raw_dir in raw_directives:
        tokens = raw_dir.strip().split()
        if not tokens:
            continue
        
        dir_name = tokens[0].lower()
        dir_values = tokens[1:]
        directives[dir_name] = dir_values
        
    return directives

def normalize_directive_values(values):
    """Replaces dynamic nonces and hashes with generic placeholders"""
    normalized = []
    for val in values:
        if val.startswith("'nonce-"):
            normalized.append("'nonce-...'")
        elif re.match(r"^'sha(256|384|512)-", val):
            normalized.append("'sha-...'")
        else:
            normalized.append(val)
    return normalized

def evaluate_csp_metrics(parsed_csp):
    """Evaluates CSP directives against security metrics"""
    script_src = parsed_csp.get('script-src', parsed_csp.get('default-src', []))
    
    return {
        'has_script_restriction': 'script-src' in parsed_csp or 'default-src' in parsed_csp,
        'has_tls_enforcement': 'upgrade-insecure-requests' in parsed_csp or 'block-all-mixed-content' in parsed_csp,
        'has_framing_control': 'frame-ancestors' in parsed_csp,
        'allows_unsafe_inline': "'unsafe-inline'" in script_src,
        'allows_unsafe_eval': "'unsafe-eval'" in script_src,
        'uses_strict_dynamic': "'strict-dynamic'" in script_src,
        'uses_nonces': any(val.startswith("'nonce-") for val in script_src),
        'uses_hashes': any(re.match(r"^'sha(256|384|512)-", val) for val in script_src),
        'wildcard_whitelisting': '*' in script_src or 'https:' in script_src
    }


def analyze_har_file(har_file_path):
    """Loads HAR file, isolates the main document response, and extracts CSPs."""
    with open(har_file_path, 'r', encoding='utf-8') as f:
        har_data = json.load(f)

    entries = har_data['log']['entries']
    
    main_entry = None
    for entry in entries:
        mime_type = entry['response']['content'].get('mimeType', '').lower()
        if 'text/html' in mime_type and entry['response']['status'] == 200:
            main_entry = entry
            break
    main_entry = None
    
    for entry in entries:
        status = entry['response'].get('status', 0)
        mime_type = entry['response']['content'].get('mimeType', '').lower()
        
        ct_header = next((h['value'].lower() for h in entry['response']['headers'] if h['name'].lower() == 'content-type'), '')
        
        if status == 200 and ('html' in mime_type or 'html' in ct_header):
            main_entry = entry
            break

    if not main_entry:
        print("No successful HTML document response found in HAR file.")
        return

    print(f"Analyzing Main URL: {main_entry['request']['url']}\n" + "="*50)

    headers = {h['name'].lower(): h['value'] for h in main_entry['response']['headers']}
    
    raw_csps = []
    if 'content-security-policy' in headers:
        raw_csps.append(('Header (Enforced)', headers['content-security-policy']))
    if 'content-security-policy-report-only' in headers:
        raw_csps.append(('Header (Report-Only)', headers['content-security-policy-report-only']))

    body_text = main_entry['response']['content'].get('text', '')
    if body_text:
        soup = BeautifulSoup(body_text, 'html.parser')
        for meta in soup.find_all('meta'):
            if meta.get('http-equiv', '').lower() == 'content-security-policy':
                raw_csps.append(('HTML <meta> Tag', meta.get('content', '')))

    if not raw_csps:
        print("No CSP directives detected on this page.")
        return

    for source, raw_csp in raw_csps:
        print(f"\nSource: {source}")
        print(f"Raw CSP: {raw_csp}")
        
        parsed = parse_csp_string(raw_csp)
        metrics = evaluate_csp_metrics(parsed)
        
        print("\nParsed Directives:")
        for k, v in parsed.items():
            print(f"  {k}: {normalize_directive_values(v)}")
            
        print("\nEvaluated Metrics:")
        for metric, status in metrics.items():
            print(f"  {metric}: {status}")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python parse.py <path_to_har_file>")
    else:
        analyze_har_file(sys.argv[1])