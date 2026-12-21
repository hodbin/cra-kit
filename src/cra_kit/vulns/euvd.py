"""ENISA EUVD, for enrichment only.

EUVD has no CPE/PURL lookup and its product search is free text, so it is not
used for matching. Two daily dumps are downloaded instead (no component data
leaves the machine): the CVE-to-EUVD id mapping and the consolidated Known
Exploited Vulnerabilities list (CISA KEV and EU KEV). Commission guidance
C/2026/6013, point 233, names the European vulnerability database as a
source of "known" vulnerabilities.
"""

from __future__ import annotations

import csv
import io

from cra_kit.vulns.fetch import Fetcher, FetchError, OfflineMiss
from cra_kit.vulns.model import Finding, SourceResult, SourceStatus

MAPPING_URL = "https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping"
KEV_URL = "https://euvdservices.enisa.europa.eu/api/kev/dump"


def load(fetcher: Fetcher) -> tuple[SourceResult, dict[str, str], dict[str, dict]]:
    result = SourceResult("euvd", SourceStatus.OK, queries=[MAPPING_URL, KEV_URL])
    try:
        mapping_resp = fetcher.get(MAPPING_URL)
        kev_resp = fetcher.get(KEV_URL)
    except OfflineMiss:
        result.status, result.reason = SourceStatus.OFFLINE_MISS, "euvd:offline-not-cached"
        return result, {}, {}
    except FetchError as exc:
        result.status, result.reason, result.detail = SourceStatus.ERROR, "euvd:error", str(exc)
        return result, {}, {}
    if mapping_resp.status != 200 or kev_resp.status != 200:
        result.status, result.reason = SourceStatus.ERROR, "euvd:error"
        result.detail = f"HTTP {mapping_resp.status}/{kev_resp.status}"
        return result, {}, {}
    result.fetched_at = min(mapping_resp.fetched_at, kev_resp.fetched_at)

    text = mapping_resp.body["text"] if isinstance(mapping_resp.body, dict) else ""
    mapping = {
        row["cve_id"].strip(): row["euvd_id"].strip()
        for row in csv.DictReader(io.StringIO(text))
        if row.get("cve_id") and row.get("euvd_id")
    }
    kev = {
        entry["cveId"]: {
            "sources": sorted(entry.get("sources", [])),
            "date_added": entry.get("dateAdded"),
        }
        for entry in (kev_resp.body if isinstance(kev_resp.body, list) else [])
        if entry.get("cveId")
    }
    result.count = len(mapping)
    return result, mapping, kev


def enrich(findings: list[Finding], mapping: dict[str, str], kev: dict[str, dict]) -> None:
    for f in findings:
        if f.cve:
            f.euvd_id = mapping.get(f.cve)
            f.kev = kev.get(f.cve)
