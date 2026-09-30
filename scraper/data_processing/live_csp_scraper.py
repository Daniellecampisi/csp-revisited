import requests
import csv
import re

def parse_csp_string(csp_str):
    directives = {}
    if not csp_str: return directives
    for raw_dir in csp_str.split(';'):
        tokens = raw_dir.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    return directives

def evaluate_csp_metrics(parsed_csp):
    script_src = parsed_csp.get('script-src', parsed_csp.get('default-src', []))
    return {
        'has_script_restriction': 'script-src' in parsed_csp or 'default-src' in parsed_csp,
        'has_tls_enforcement': 'upgrade-insecure-requests' in parsed_csp or 'block-all-mixed-content' in parsed_csp,
        'has_framing_control': 'frame-ancestors' in parsed_csp,
        'allows_unsafe_inline': "'unsafe-inline'" in script_src,
        'allows_unsafe_eval': "'unsafe-eval'" in script_src,
        'uses_strict_dynamic': "'strict-dynamic'" in script_src,
        'uses_nonces': any(val.startswith("'nonce-") for val in script_src),
        'uses_hashes': any(re.match(r"^'sha(256|384|512)-", val) for val in script_src)
    }

test_domains = []
with open('tranco_top_10000.csv', mode='r', encoding='utf-8') as f:
    reader = csv.reader(f)
    for i, row in enumerate(reader):
        if i >= 10000:  # Change this to 10000 later
            break
        test_domains.append(row[1])

headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'}

for domain in test_domains:
    url = f"https://{domain}"
    try:
        # 5-second timeout is critical for bulk scraping
        response = requests.get(url, headers=headers, timeout=5, allow_redirects=True)
        resp_headers = response.headers
        
        raw_csp = resp_headers.get('Content-Security-Policy', resp_headers.get('X-Content-Security-Policy', ''))
        raw_csp_report = resp_headers.get('Content-Security-Policy-Report-Only', '')
        
        if raw_csp or raw_csp_report:
            parsed = parse_csp_string(raw_csp if raw_csp else raw_csp_report)
            metrics = evaluate_csp_metrics(parsed)
            
            row = {
                "domain": domain,
                "url_resolved": response.url,
                "raw_csp": raw_csp,
                "raw_csp_report_only": raw_csp_report,
                "is_report_only": bool(raw_csp_report and not raw_csp)
            }
            row.update(metrics)
            records_data.append(row)
            print(f"[SUCCESS] CSP found for {domain}")
        else:
            print(f"[NONE] No CSP for {domain}")
            
    except requests.RequestException as e:
        print(f"[ERROR] Failed to fetch {domain}: {e}")

if records_data:
    with open("tranco_csp_test.csv", mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=records_data[0].keys())
        writer.writeheader()
        writer.writerows(records_data)