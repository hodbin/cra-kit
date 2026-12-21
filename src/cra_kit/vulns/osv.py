"""OSV.dev, queried by public git repository URL and release tag (GIT ecosystem).

Only pkg:github/gitlab/bitbucket PURLs with a release version are queried,
and only for repositories known to be public: identities declared by Zephyr's
module.yml (west-spdx) or by the user (cra-components.yaml), or listed in
public_repos.py. A PURL that cra-kit derived for any other repository (a
customer's own submodule on github.com, say) is never sent (rule 3);
OSV's purl queries return nothing for these types, commit queries are not
sent (CLAUDE.md rule 3), and nothing is searched by name. OSV matches the
repository URL case-sensitively, so the URL is sent as written and in lower
case. Data licences differ per OSV source (many are CC-BY 4.0); each finding
keeps its OSV URL for attribution.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from cra_kit.vulns.fetch import Fetcher, FetchError, OfflineMiss
from cra_kit.vulns.model import Finding, SourceResult, SourceStatus, Target
from cra_kit.vulns.public_repos import is_known_public

API = "https://api.osv.dev/v1/query"
_HOSTS = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}
_PURL = re.compile(r"^pkg:(?P<type>[^/]+)/(?P<ns>[^/]+)/(?P<name>[^@?#/]+)(@(?P<ver>[^?#]+))?")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")


def repo_queries(target: Target) -> tuple[list[tuple[str, str]], str | None]:
    """(repo URL, tag) pairs to send, or a reason code why there are none."""
    if not target.purl:
        return [], "osv:no-purl"
    m = _PURL.match(target.purl)
    if not m or m.group("type").lower() not in _HOSTS:
        return [], "osv:purl-type-unsupported"
    tag = unquote(m.group("ver") or "")
    if not tag:
        return [], "osv:no-version"
    if _COMMIT.match(tag):
        return [], "osv:commit-version"
    owner, repo = unquote(m.group("ns")), unquote(m.group("name"))
    declared = target.identity_source in ("west-spdx", "cra-components")
    if not declared and not is_known_public(owner, repo):
        return [], "osv:repo-not-known-public"
    host = _HOSTS[m.group("type").lower()]
    url = f"https://{host}/{owner}/{repo}"
    urls = {url, url.lower()}
    # The download location keeps the original case of a derived (lower-cased) PURL.
    loc = re.match(r"^(?:git\+)?(https://[^@]+?)(\.git)?(@.*)?$", target.download_location or "")
    if loc and loc.group(1).lower() == url.lower():
        urls.add(loc.group(1))
    return [(u, tag) for u in sorted(urls)], None


def _finding(vuln: dict) -> Finding:
    cvss = [
        {"source": "osv", "type": s.get("type"), "vector": s.get("score")}
        for s in vuln.get("severity", [])
    ]
    return Finding(
        id=vuln["id"],
        aliases=set(vuln.get("aliases", [])),
        sources={"osv"},
        summary=vuln.get("summary") or (vuln.get("details") or "")[:500] or None,
        published=vuln.get("published"),
        cvss=cvss,
        urls=[f"https://osv.dev/vulnerability/{vuln['id']}"],
    )


def query(fetcher: Fetcher, target: Target) -> tuple[SourceResult, list[Finding]]:
    pairs, reason = repo_queries(target)
    if not pairs:
        return SourceResult("osv", SourceStatus.NOT_APPLICABLE, reason=reason), []
    result = SourceResult("osv", SourceStatus.OK)
    findings: dict[str, Finding] = {}
    for url, tag in pairs:
        result.queries.append(f"GIT {url} @ {tag}")
        token = None
        while True:
            payload = {"package": {"name": url, "ecosystem": "GIT"}, "version": tag}
            if token:
                payload["page_token"] = token
            try:
                resp = fetcher.post(API, payload)
            except OfflineMiss:
                return SourceResult(
                    "osv",
                    SourceStatus.OFFLINE_MISS,
                    result.queries,
                    reason="osv:offline-not-cached",
                ), list(findings.values())
            except FetchError as exc:
                return SourceResult(
                    "osv", SourceStatus.ERROR, result.queries, reason="osv:error", detail=str(exc)
                ), list(findings.values())
            if resp.status != 200:
                return SourceResult(
                    "osv",
                    SourceStatus.ERROR,
                    result.queries,
                    reason="osv:error",
                    detail=f"HTTP {resp.status}",
                ), list(findings.values())
            result.fetched_at = max(filter(None, [result.fetched_at, resp.fetched_at]))
            for vuln in resp.body.get("vulns", []):
                f = _finding(vuln)
                if f.id in findings:
                    findings[f.id].merge(f)
                else:
                    findings[f.id] = f
            token = resp.body.get("next_page_token")
            if not token:
                break
    result.count = len(findings)
    return result, list(findings.values())
