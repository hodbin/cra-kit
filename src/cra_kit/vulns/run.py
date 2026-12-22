"""Assemble the `cra-kit vulns` result."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

from cra_kit.vulns import euvd, nvd, osv
from cra_kit.vulns.fetch import Fetcher
from cra_kit.vulns.model import ComponentResult, ComponentStatus, Finding, SourceStatus
from cra_kit.vulns.sbom_input import read_sbom

SOURCES = ("nvd", "osv", "euvd")
FORMAT_VERSION = 0


def _key(f: Finding) -> str:
    return f.cve or f.id


def _dedupe(findings: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for f in findings:
        key = _key(f)
        if key in merged:
            merged[key].merge(f)
        else:
            if f.cve and f.id != f.cve:  # an OSV GHSA record with a CVE alias
                f.aliases.add(f.id)
                f.id = f.cve
            merged[key] = f
    return list(merged.values())


def _generated() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = datetime.fromtimestamp(int(epoch), tz=UTC) if epoch else datetime.now(tz=UTC)
    return when.replace(microsecond=0).isoformat()


def run(sbom: Path, fetcher: Fetcher, sources: tuple[str, ...] = SOURCES) -> dict:
    info, targets = read_sbom(sbom)
    euvd_result, mapping, kev = euvd.load(fetcher) if "euvd" in sources else (None, {}, {})

    components = []
    for target in targets:
        results, found = {}, []
        for name, module in (("nvd", nvd), ("osv", osv)):
            if name in sources:
                results[name], items = module.query(fetcher, target)
                found += items
        findings = _dedupe(found)
        euvd.enrich(findings, mapping, kev)
        components.append(ComponentResult(target, results, findings))

    statuses = [c.status for c in components]
    unique = {_key(f) for c in components for f in c.findings}
    return {
        "format": "cra-kit-vulns",
        "format_version": FORMAT_VERSION,
        "generated": _generated(),
        "sbom": info,
        "sources": {
            "nvd": {"api": nvd.CVE_API, "notice": nvd.NOTICE},
            "osv": {
                "api": osv.API,
                "notice": "OSV data comes from several databases with their own licences "
                "(many CC-BY 4.0); see each record's OSV page.",
            },
            "euvd": {
                "api": [euvd.MAPPING_URL, euvd.KEV_URL],
                "result": euvd_result.to_dict() if euvd_result else None,
            },
        },
        "summary": {
            "components": len(components),
            **{str(s): statuses.count(s) for s in ComponentStatus},
            "unique_records": len(unique),
            # None, not 0, when the KEV dump was not read: a zero would look like "none listed".
            "kev_listed": (
                len({_key(f) for c in components for f in c.findings if f.kev})
                if euvd_result is not None and euvd_result.status == SourceStatus.OK
                else None
            ),
        },
        "components": [c.to_dict() for c in components],
    }
