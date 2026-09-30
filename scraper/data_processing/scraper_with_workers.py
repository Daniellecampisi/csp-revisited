import requests
import csv
import re
import concurrent.futures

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

def process_domain(domain):
    url = f"https://{domain}"
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
    try:
        # 5-second timeout prevents workers from hanging on dead sites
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
            print(f"[SUCCESS] CSP found for {domain}")
            return row
        else:
            print(f"[NONE] No CSP for {domain}")
            return None
            
    except requests.RequestException:
        print(f"[ERROR] Failed to fetch {domain}")
        return None

if __name__ == '__main__':
    domains_to_scrape = []
    
    # 1. Read Domains from Tranco CSV (Ensure 'tranco_list.csv' matches your filename)
    with open('tranco/tranco_top_10000.csv', mode='r', encoding='utf-8') as f:
        reader = csv.reader(f)
        for i, row in enumerate(reader):
            if i >= 10000:  # CHANGE THIS TO 10000 FOR TONIGHT'S FINAL RUN
                break
            domains_to_scrape.append(row[1])

    records_data = []
    
    # 2. Run with Multiple Workers (25 threads is optimal for a standard laptop connection)
    print(f"Starting scrape for {len(domains_to_scrape)} domains...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as executor:
        # Submit all domains to the thread pool
        futures = {executor.submit(process_domain, d): d for d in domains_to_scrape}
        
        # As each domain finishes, capture the result
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                records_data.append(result)

    # 3. Write Data to Output CSV
    if records_data:
        with open("tranco_csp_test.csv", mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=records_data[0].keys())
            writer.writeheader()
            writer.writerows(records_data)
        print(f"\nSaved {len(records_data)} CSP records to tranco_csp_test.csv")