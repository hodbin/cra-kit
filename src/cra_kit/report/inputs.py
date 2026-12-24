"""Report inputs and the checks that they belong together."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from cra_kit.errors import CraKitError
from cra_kit.i18n import t


class ReportInputError(CraKitError):
    pass


@dataclass
class InputFile:
    kind: str  # sbom | vulns | assessment
    path: Path
    sha256: str
    data: dict


@dataclass
class Inputs:
    sbom: InputFile | None = None
    vulns: InputFile | None = None
    assessment: InputFile | None = None
    triage: object | None = None  # cra_kit.triage.file.Triage
    triage_file: InputFile | None = None
    warnings: list[tuple[str, dict]] = field(default_factory=list)  # (i18n key, params)

    @property
    def files(self) -> list[InputFile]:
        return [f for f in (self.sbom, self.vulns, self.assessment, self.triage_file) if f]


def _load(kind: str, path: Path | None, expected_format: str | None) -> InputFile | None:
    if path is None:
        return None
    raw = path.read_bytes()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ReportInputError(t("error_report_input", path=path, kind=kind)) from exc
    if expected_format and data.get("format") != expected_format:
        raise ReportInputError(t("error_report_input", path=path, kind=kind))
    if kind == "sbom" and not str(data.get("spdxVersion", "")).startswith("SPDX-2."):
        raise ReportInputError(t("error_report_input", path=path, kind=kind))
    return InputFile(kind, path, hashlib.sha256(raw).hexdigest(), data)


def sbom_product(sbom: dict) -> dict | None:
    described = {
        r["relatedSpdxElement"]
        for r in sbom.get("relationships", [])
        if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES"
    }
    root = next((p for p in sbom.get("packages", []) if p["SPDXID"] in described), None)
    return {"name": root.get("name"), "version": root.get("versionInfo")} if root else None


def load_vulns(path: Path) -> dict:
    return _load("vulns", path, "cra-kit-vulns").data


def load_inputs(
    sbom: Path | None,
    vulns: Path | None,
    assessment: Path | None,
    triage: Path | None = None,
) -> Inputs:
    if not (sbom or vulns or assessment):
        raise ReportInputError(t("error_report_no_input"))
    inputs = Inputs(
        sbom=_load("sbom", sbom, None),
        vulns=_load("vulns", vulns, "cra-kit-vulns"),
        assessment=_load("assessment", assessment, "cra-kit-assessment"),
    )
    if triage is not None:
        from cra_kit.triage import file as triage_file

        if inputs.vulns is None:
            raise ReportInputError(t("error_triage_needs_vulns"))
        inputs.triage = triage_file.load(triage)
        raw = triage.read_bytes()
        inputs.triage_file = InputFile("triage", triage, hashlib.sha256(raw).hexdigest(), {})
    # The lookup must have been run on this very SBOM.
    if inputs.sbom and inputs.vulns:
        recorded = inputs.vulns.data.get("sbom", {}).get("sha256")
        if recorded != inputs.sbom.sha256:
            inputs.warnings.append(("warn_report_vulns_other_sbom", {}))
    products = {}
    if inputs.sbom:
        products["sbom"] = sbom_product(inputs.sbom.data)
    if inputs.vulns:
        products["vulns"] = inputs.vulns.data.get("sbom", {}).get("product")
    if inputs.assessment:
        products["assessment"] = inputs.assessment.data.get("product")
    if inputs.triage is not None:
        products["triage"] = inputs.triage.product
    named = {
        k: (str(v.get("name")), str(v.get("version")))
        for k, v in products.items()
        if v and v.get("name")
    }
    if len(set(named.values())) > 1:
        detail = "; ".join(f"{k}: {n} {v}" for k, (n, v) in sorted(named.items()))
        inputs.warnings.append(("warn_report_product_mismatch", {"detail": detail}))
    if inputs.assessment and not (inputs.assessment.data.get("product") or {}).get("name"):
        inputs.warnings.append(("warn_report_assessment_no_product", {}))
    if inputs.assessment:
        from cra_kit.assess.questionnaire import load_questionnaire

        current = load_questionnaire()
        used = inputs.assessment.data.get("questionnaire", {})
        if used.get("sha256") != current.sha256:
            inputs.warnings.append(
                (
                    "warn_report_questionnaire_changed",
                    {"then": used.get("version"), "now": current.version},
                )
            )
        given = inputs.assessment.data.get("answers_given_for") or {}
        if given.get("questionnaire_changed_since"):
            inputs.warnings.append(
                ("warn_questionnaire_changed", {"version": given.get("questionnaire_version")})
            )
    return inputs


def product_of(inputs: Inputs) -> dict:
    for f in (inputs.assessment, inputs.sbom):
        if f is None:
            continue
        p = f.data.get("product") if f.kind == "assessment" else sbom_product(f.data)
        if p and p.get("name"):
            return p
    if inputs.vulns:
        return inputs.vulns.data.get("sbom", {}).get("product") or {}
    return {}


_COMMENT = re.compile(r"cra-kit:([a-z-]+)=(\S+)")


def sbom_components(sbom: dict) -> list[dict]:
    described = {
        r["relatedSpdxElement"]
        for r in sbom.get("relationships", [])
        if r.get("relationshipType") == "DESCRIBES"
    }
    out = []
    for p in sbom.get("packages", []):
        if p["SPDXID"] in described:
            continue
        refs = {r["referenceType"]: r["referenceLocator"] for r in p.get("externalRefs", [])}
        meta = dict(_COMMENT.findall(p.get("comment", "")))
        out.append(
            {
                "name": p["name"],
                "version": p.get("versionInfo"),
                "purl": refs.get("purl"),
                "cpe": refs.get("cpe23Type"),
                "supplier": None if p.get("supplier") in (None, "NOASSERTION") else p["supplier"],
                "license": None
                if p.get("licenseDeclared") in (None, "NOASSERTION")
                else p["licenseDeclared"],
                "origin": meta.get("origin"),
                "usage": meta.get("usage"),
                "identity_source": meta.get("identity-source"),
            }
        )
    return sorted(out, key=lambda c: c["name"].casefold())
