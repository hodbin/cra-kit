"""Trim the recorded EUVD dumps in a vuln cache to the CVEs that the recorded
OSV/NVD answers mention, so the committed test data stays small.

The full dumps are tens of thousands of rows. After trimming, the cached
body is no longer what the server sent: only rows for CVEs that appear in
the other recorded answers are kept (all columns unchanged).

Usage: python3 -I tools/trim_euvd_cache.py <cache-dir>
"""

import csv
import io
import json
import re
import sys
from pathlib import Path

MAPPING = "https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping"
KEV = "https://euvdservices.enisa.europa.eu/api/kev/dump"

cache = Path(sys.argv[1])
records = {p: json.loads(p.read_text()) for p in sorted(cache.glob("*.json"))}
cves = set()
for rec in records.values():
    if rec["request"]["url"] not in (MAPPING, KEV):
        cves |= set(re.findall(r"CVE-\d{4}-\d{4,}", json.dumps(rec["body"])))

for path, rec in records.items():
    url = rec["request"]["url"]
    if url == MAPPING:
        rows = list(csv.DictReader(io.StringIO(rec["body"]["text"])))
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(rows[0].keys()), lineterminator="\n")
        writer.writeheader()
        kept = [r for r in rows if r.get("cve_id", "").strip() in cves]
        writer.writerows(kept)
        rec["body"] = {"text": out.getvalue()}
        rec["trimmed"] = f"{len(kept)} of {len(rows)} rows kept (tools/trim_euvd_cache.py)"
    elif url == KEV:
        kept = [e for e in rec["body"] if e.get("cveId") in cves]
        rec["trimmed"] = (
            f"{len(kept)} of {len(rec['body'])} entries kept (tools/trim_euvd_cache.py)"
        )
        rec["body"] = kept
    else:
        continue
    path.write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
    print(path.name, rec["trimmed"])
