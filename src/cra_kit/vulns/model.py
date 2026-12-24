"""Results of `cra-kit vulns`."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class SourceStatus(StrEnum):
    OK = "ok"  # query sent (or served from cache) and answered
    NOT_APPLICABLE = "not-applicable"  # the component has no identifier for this source
    NOT_IN_DICTIONARY = "cpe-not-in-dictionary"  # NVD would answer 0 silently
    OFFLINE_MISS = "offline-not-cached"
    ERROR = "error"


class ComponentStatus(StrEnum):
    LISTED = "listed"  # at least one record; applicability is for the manufacturer to check
    NO_RECORDS = "no-records"  # every applicable query ran and found nothing (not proof)
    UNMATCHED = "unmatched"  # no query could be made
    INCOMPLETE = "incomplete"  # some queries ran, others could not or failed


@dataclass
class SourceResult:
    source: str
    status: SourceStatus
    queries: list[str] = field(default_factory=list)
    count: int = 0
    fetched_at: str | None = None
    reason: str | None = None  # reason code when not OK
    detail: str | None = None  # error text

    def to_dict(self) -> dict:
        return {
            "status": str(self.status),
            "queries": self.queries,
            "count": self.count,
            "fetched_at": self.fetched_at,
            "reason": self.reason,
            "detail": self.detail,
        }


@dataclass
class Finding:
    id: str
    aliases: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    summary: str | None = None
    published: str | None = None
    cvss: list[dict] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    euvd_id: str | None = None
    kev: dict | None = None

    @property
    def cve(self) -> str | None:
        if self.id.startswith("CVE-"):
            return self.id
        return next((a for a in sorted(self.aliases) if a.startswith("CVE-")), None)

    def merge(self, other: Finding) -> None:
        self.aliases |= other.aliases | ({other.id} - {self.id})
        self.sources |= other.sources
        self.summary = self.summary or other.summary
        self.published = self.published or other.published
        self.cvss += [c for c in other.cvss if c not in self.cvss]
        self.urls += [u for u in other.urls if u not in self.urls]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "aliases": sorted(self.aliases - {self.id}),
            "sources": sorted(self.sources),
            "summary": self.summary,
            "published": self.published,
            "cvss": self.cvss,
            "urls": self.urls,
            "euvd_id": self.euvd_id,
            "kev": self.kev,
        }


@dataclass
class Target:
    """A component as read from the SBOM."""

    spdx_id: str
    name: str
    version: str | None
    purl: str | None
    cpe: str | None
    download_location: str | None
    usage: str | None
    identity_source: str | None = None  # cra-kit SBOMs only: where the PURL came from


@dataclass
class ComponentResult:
    target: Target
    sources: dict[str, SourceResult]
    findings: list[Finding]

    @property
    def status(self) -> ComponentStatus:
        """`no-records` needs a successful NVD query: OSV's GIT-by-tag lookup also
        answers 0 for libraries it does not index, so an OSV zero alone proves
        nothing."""
        results = list(self.sources.values())
        if self.findings:
            return ComponentStatus.LISTED
        nvd = self.sources.get("nvd")
        if (
            nvd is not None
            and nvd.status == SourceStatus.OK
            and all(r.status in (SourceStatus.OK, SourceStatus.NOT_APPLICABLE) for r in results)
        ):
            return ComponentStatus.NO_RECORDS
        ran = (SourceStatus.OK, SourceStatus.ERROR, SourceStatus.OFFLINE_MISS)
        if any(r.status in ran for r in results):
            return ComponentStatus.INCOMPLETE
        return ComponentStatus.UNMATCHED

    @property
    def lookup_complete(self) -> bool:
        """False when a source failed or was not cached: the list may be partial."""
        failed = (SourceStatus.ERROR, SourceStatus.OFFLINE_MISS)
        return not any(r.status in failed for r in self.sources.values())

    @property
    def reasons(self) -> list[str]:
        return sorted(r.reason for r in self.sources.values() if r.reason)

    def to_dict(self) -> dict:
        t = self.target
        return {
            "name": t.name,
            "spdx_id": t.spdx_id,
            "version": t.version,
            "purl": t.purl,
            "cpe": t.cpe,
            "usage": t.usage,
            "status": str(self.status),
            "lookup_complete": self.lookup_complete,
            "reasons": self.reasons,
            "sources": {name: r.to_dict() for name, r in sorted(self.sources.items())},
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda f: f.id)],
        }
