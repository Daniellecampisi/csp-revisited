import os
import json
import csv
import re
import argparse
from pathlib import Path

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

def extract_csp_from_har(har_path, domain_folder_name):
    """Parses a HAR file to find the CSP of the main document."""
    try:
        with open(har_path, 'r', encoding='utf-8', errors='ignore') as f:
            har_data = json.load(f)
            
        entries = har_data.get('log', {}).get('entries', [])
        if not entries:
            return None

        # The first entry is typically the main document request
        for entry in entries:
            response = entry.get('response', {})
            headers = response.get('headers', [])
            
            raw_csp = ""
            raw_csp_report = ""
            
            for header in headers:
                name = header.get('name', '').lower()
                value = header.get('value', '')
                
                if name in ['content-security-policy', 'x-content-security-policy']:
                    raw_csp = value
                elif name == 'content-security-policy-report-only':
                    raw_csp_report = value
            
            # If we found any CSP on the main document, stop looking and process it
            if raw_csp or raw_csp_report:
                parsed = parse_csp_string(raw_csp if raw_csp else raw_csp_report)
                metrics = evaluate_csp_metrics(parsed)
                
                row = {
                    "domain": domain_folder_name.split('_', 1)[-1], # extracts 'linkedin.com' from 'https_linkedin.com'
                    "url_resolved": entry.get('request', {}).get('url', ''),
                    "raw_csp": raw_csp,
                    "raw_csp_report_only": raw_csp_report,
                    "is_report_only": bool(raw_csp_report and not raw_csp)
                }
                row.update(metrics)
                return row
                
        return None # No CSP found in the main document headers
    except Exception as e:
        print(f"[ERROR] Failed to parse HAR for {domain_folder_name}: {e}")
        return None

def main():
    parser = argparse.ArgumentParser(description="Extract CSP data from a directory of generated HAR files.")
    parser.add_argument('--target-dir', type=str, required=True, help="Path to the timestamped output directory (e.g., output/2026-10-06_143000)")
    parser.add_argument('--output-csv', type=str, default="tranco_csp_test.csv", help="Name of the output CSV file")
    args = parser.parse_args()

    target_dir = Path(args.target_dir)
    if not target_dir.exists() or not target_dir.is_dir():
        print(f"[ERROR] Directory not found: {target_dir}")
        return

    records_data = []
    
    print(f"Scanning directory {target_dir} for HAR files...")
    
    # Iterate through all the scheme_hostname folders created by main.py
    for folder in target_dir.iterdir():
        if folder.is_dir():
            har_path = folder / "har.json"
            if har_path.exists():
                result = extract_csp_from_har(har_path, folder.name)
                if result:
                    records_data.append(result)
                    print(f"[SUCCESS] Extracted CSP for {folder.name}")
                else:
                    print(f"[NONE] No CSP found in HAR for {folder.name}")
            else:
                print(f"[ERROR] Missing har.json in {folder.name}")

    if records_data:
        with open(args.output_csv, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=records_data[0].keys())
            writer.writeheader()
            writer.writerows(records_data)
        print(f"\nSaved {len(records_data)} CSP records to {args.output_csv}")
    else:
        print("\nNo CSP data found to save.")

if __name__ == '__main__':
    main()