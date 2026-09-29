import glob
import csv
import re
from warcio.archiveiterator import ArchiveIterator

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

warc_files = glob.glob("./src/test_output/**/*.warc*", recursive=True)
records_data = []

# Legacy and modern headers used historically
csp_headers = [
    'Content-Security-Policy',
    'X-Content-Security-Policy', 
    'X-WebKit-CSP'
]

for warc_path in warc_files:
    with open(warc_path, 'rb') as stream:
        for record in ArchiveIterator(stream):
            if record.rec_type == 'response':
                url = record.rec_headers.get_header('WARC-Target-URI') or ""
                headers = record.http_headers
                
                if headers and "text/html" in (headers.get_header('Content-Type') or "").lower():
                    raw_csp = next((headers.get_header(h) for h in csp_headers if headers.get_header(h)), "")
                    raw_csp_report = headers.get_header('Content-Security-Policy-Report-Only') or ""
                    
                    if raw_csp or raw_csp_report:
                        parsed = parse_csp_string(raw_csp if raw_csp else raw_csp_report)
                        metrics = evaluate_csp_metrics(parsed)
                        
                        row = {
                            "url": url,
                            "raw_csp": raw_csp,
                            "raw_csp_report_only": raw_csp_report,
                            "is_report_only": bool(raw_csp_report and not raw_csp)
                        }
                        row.update(metrics)
                        records_data.append(row)

if records_data:
    csv_out = "csp_results_batch.csv"
    with open(csv_out, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=records_data[0].keys())
        writer.writeheader()
        writer.writerows(records_data)
    print(f"Extracted {len(records_data)} HTML records with CSPs to {csv_out}")
else:
    print("No CSP records found.")