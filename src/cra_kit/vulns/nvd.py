"""NVD CVE API 2.0, queried by CPE name.

NVD answers a CPE that is not in its dictionary with "200, 0 results", which
would look like "no vulnerabilities". So the CPE API is asked first whether
part:vendor:product:version exists; if not, the result is
"cpe-not-in-dictionary". Rate limits (NVD developer pages): 5 requests per
rolling 30 s without a key, 50 with one; NVD asks for a pause of about six
seconds between requests. The key (CRA_KIT_NVD_API_KEY) goes in the
`apiKey` header and is never cached.
"""

from __future__ import annotations

import os
import re
from urllib.parse import urlencode

from cra_kit.vulns.fetch import Fetcher, FetchError, OfflineMiss
from cra_kit.vulns.model import Finding, SourceResult, SourceStatus, Target

CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE_API = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
HOST = "services.nvd.nist.gov"
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
KEY_ENV = "CRA_KIT_NVD_API_KEY"


def min_interval() -> float:
    return 0.6 if os.environ.get(KEY_ENV) else 6.0


def _headers() -> dict:
    key = os.environ.get(KEY_ENV)
    return {"apiKey": key} if key else {}


def _fields(cpe: str) -> list[str]:
    return re.split(r"(?<!\\):", cpe)


def _cvss(metrics: dict) -> list[dict]:
    out = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        primary = [e for e in entries if e.get("type") == "Primary"] or entries[:1]
        for e in primary:
            data = e.get("cvssData", {})
            out.append(
                {
                    "source": "nvd",
                    "type": key.removeprefix("cvssMetric"),
                    "vector": data.get("vectorString"),
                    "base_score": data.get("baseScore"),
                    "scored_by": e.get("source"),
                }
            )
    return out


def _finding(item: dict) -> Finding:
    cve = item["cve"]
    summary = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    return Finding(
        id=cve["id"],
        sources={"nvd"},
        summary=summary,
        published=cve.get("published"),
        cvss=_cvss(cve.get("metrics", {})),
        urls=[f"https://nvd.nist.gov/vuln/detail/{cve['id']}"],
    )


def planned(target: Target) -> tuple[str | None, str | None]:
    """(CPE that would be sent, None) or (None, reason code)."""
    if not target.cpe:
        return None, "nvd:no-cpe"
    fields = _fields(target.cpe)
    if len(fields) < 6 or fields[5] in ("*", "-", ""):
        return None, "nvd:cpe-without-version"
    return target.cpe, None


def query(fetcher: Fetcher, target: Target) -> tuple[SourceResult, list[Finding]]:
    cpe, reason = planned(target)
    if cpe is None:
        return SourceResult("nvd", SourceStatus.NOT_APPLICABLE, reason=reason), []
    fields = _fields(target.cpe)

    result = SourceResult("nvd", SourceStatus.OK)
    match = ":".join(fields[:6])
    findings: list[Finding] = []
    try:
        result.queries.append(f"CPE dictionary {match}")
        resp = fetcher.get(f"{CPE_API}?{urlencode({'cpeMatchString': match})}", _headers())
        if resp.status != 200:
            raise FetchError(f"HTTP {resp.status}")
        result.fetched_at = resp.fetched_at
        if not resp.body.get("totalResults"):
            result.status = SourceStatus.NOT_IN_DICTIONARY
            result.reason = "nvd:cpe-not-in-dictionary"
            return result, []

        result.queries.append(f"cpeName {target.cpe}")
        start, total = 0, None
        while total is None or start < total:
            params = {"cpeName": target.cpe}
            if start:
                params["startIndex"] = start
            resp = fetcher.get(f"{CVE_API}?{urlencode(params)}", _headers())
            if resp.status != 200:
                raise FetchError(f"HTTP {resp.status}")
            result.fetched_at = max(result.fetched_at, resp.fetched_at)
            items = resp.body.get("vulnerabilities", [])
            findings += [_finding(i) for i in items]
            total = resp.body.get("totalResults", 0)
            start += len(items)
            if not items:
                break
    except OfflineMiss:
        return SourceResult(
            "nvd", SourceStatus.OFFLINE_MISS, result.queries, reason="nvd:offline-not-cached"
        ), findings
    except FetchError as exc:
        return SourceResult(
            "nvd", SourceStatus.ERROR, result.queries, reason="nvd:error", detail=str(exc)
        ), findings
    result.count = len(findings)
    return result, findings
