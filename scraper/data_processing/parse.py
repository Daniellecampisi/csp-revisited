import os
import glob
import csv
from warcio.archiveiterator import ArchiveIterator

warc_files = glob.glob("./src/test_output/**/*.warc*", recursive=True)
warc_files = [f for f in warc_files if f.endswith('.warc') or f.endswith('.warc.gz')]

csv_out = "csp_results.csv"
txt_out = "csp_summary.txt"

records_data = []

for warc_path in warc_files:
    with open(warc_path, 'rb') as stream:
        for record in ArchiveIterator(stream):
            if record.rec_type == 'response':
                url = record.rec_headers.get_header('WARC-Target-URI') or ""
                headers = record.http_headers
                
                if headers:
                    csp = headers.get_header('Content-Security-Policy') or ""
                    csp_report = headers.get_header('Content-Security-Policy-Report-Only') or ""
                    content_type = headers.get_header('Content-Type') or ""
                    
                    is_html = "text/html" in content_type.lower()
                    
                    if csp or csp_report or is_html:
                        records_data.append({
                            "url": url,
                            "is_html": is_html,
                            "csp": csp,
                            "csp_report_only": csp_report,
                            "content_type": content_type
                        })

#csv
with open(csv_out, mode='w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=["url", "is_html", "csp", "csp_report_only", "content_type"])
    writer.writeheader()
    writer.writerows(records_data)

#txt
with open(txt_out, mode='w', encoding='utf-8') as f:
    f.write(f"Parsed {len(warc_files)} WARC file(s).\n")
    f.write(f"Total relevant records extracted: {len(records_data)}\n\n")
    
    for r in records_data:
        f.write(f"URL: {r['url']}\n")
        f.write(f"  Main Document (HTML): {r['is_html']}\n")
        f.write(f"  CSP: {r['csp'] if r['csp'] else 'None'}\n")
        f.write(f"  CSP-Report-Only: {r['csp_report_only'] if r['csp_report_only'] else 'None'}\n")
        f.write("-" * 60 + "\n")

print(f"Extraction complete!")
print(f"  - CSV saved to: {csv_out}")
print(f"  - Text report saved to: {txt_out}")