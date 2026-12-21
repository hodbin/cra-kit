"""`cra-kit sbom` end to end on the Zephyr fixture."""

import json

import pytest
from spdx_tools.spdx.parser.parse_anything import parse_file
from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document
from typer.testing import CliRunner

from cra_kit.cli import app

from helpers import FIXTURES, load_expected

EPOCH = "1767225600"  # 2026-01-01T00:00:00Z


@pytest.fixture
def run_sbom(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", EPOCH)
    monkeypatch.setenv("CRA_KIT_LANG", "en")

    def run(name="out.spdx.json"):
        out = tmp_path / name
        result = CliRunner().invoke(app, ["sbom", str(FIXTURES / "zephyr-sample"), "-o", str(out)])
        assert result.exit_code == 0, result.output
        return out

    return run


def packages_by_name(doc):
    return {p["name"]: p for p in doc["packages"]}


def test_output_passes_spdx_tools_validation(run_sbom):
    out = run_sbom()
    document = parse_file(str(out))
    assert validate_full_spdx_document(document) == []


def test_packages_match_expected_components(run_sbom):
    doc = json.loads(run_sbom().read_text())
    expected = load_expected("zephyr-sample")
    pkgs = packages_by_name(doc)
    assert set(pkgs) == {expected["product"]["name"]} | {c["name"] for c in expected["components"]}
    for comp in expected["components"]:
        pkg = pkgs[comp["name"]]
        assert pkg["versionInfo"] == comp["version"]
        refs = {r["referenceType"]: r["referenceLocator"] for r in pkg.get("externalRefs", [])}
        assert refs.get("purl") == comp["purl"]
        assert refs.get("cpe23Type") == comp["cpe"]


def test_root_package_describes_firmware(run_sbom):
    doc = json.loads(run_sbom().read_text())
    root = packages_by_name(doc)["sample-sensor"]
    assert root["versionInfo"] == "1.0.0"
    assert root["supplier"] == "Organization: Example Devices Ltd."
    assert root["primaryPackagePurpose"] == "FIRMWARE"
    rels = {
        (r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"])
        for r in doc["relationships"]
    }
    assert ("SPDXRef-DOCUMENT", "DESCRIBES", root["SPDXID"]) in rels
    for pkg in doc["packages"]:
        if pkg is not root:
            assert (root["SPDXID"], "CONTAINS", pkg["SPDXID"]) in rels


def test_usage_status_is_recorded_per_component(run_sbom):
    doc = json.loads(run_sbom().read_text())
    for pkg in doc["packages"]:
        if pkg["name"] != "sample-sensor":
            assert "cra-kit:usage=" in pkg["comment"]


def test_output_is_deterministic(run_sbom):
    first = run_sbom("a.json").read_bytes()
    second = run_sbom("b.json").read_bytes()
    assert first == second
    assert json.loads(first)["creationInfo"]["created"] == "2026-01-01T00:00:00Z"


def test_edge_cases_produce_valid_spdx(tmp_path, monkeypatch):
    """Unknown version, no supplier, no identity, LicenseRef: still valid and still listed."""
    from cra_kit.model import Component, IdentitySource, Origin, Product, Project, Usage
    from cra_kit.sbom.spdx import write_spdx_json

    monkeypatch.setenv("SOURCE_DATE_EPOCH", EPOCH)
    project = Project(
        project_type="test",
        product=Product("p", "1", "M"),
        components=[
            Component(
                name="no-version",
                origin=Origin.CRA_COMPONENTS,
                usage=Usage.USER_DECLARED,
                identity_source=IdentitySource.NONE,
                license_declared="LicenseRef-Vendor-Proprietary",
            ),
            Component(
                name="no-version",
                origin=Origin.CRA_COMPONENTS,
                usage=Usage.USER_DECLARED,
                identity_source=IdentitySource.NONE,
            ),
        ],
    )
    out = tmp_path / "edge.spdx.json"
    write_spdx_json(project, out)
    assert validate_full_spdx_document(parse_file(str(out))) == []
    doc = json.loads(out.read_text())
    components = [p for p in doc["packages"] if p["name"] == "no-version"]
    assert len(components) == 2
    assert all("versionInfo" not in p for p in components)
    assert all("cra-kit:version=unknown" in p["comment"] for p in components)
    assert len({p["SPDXID"] for p in components}) == 2
    assert doc["hasExtractedLicensingInfos"][0]["licenseId"] == "LicenseRef-Vendor-Proprietary"


def test_cpe_from_the_table_is_marked(run_sbom):
    doc = json.loads(run_sbom().read_text())
    cjson = packages_by_name(doc)["cJSON"]
    assert "cra-kit:cpe-source=table" in cjson["comment"]
    assert "cra-kit:cpe-source" not in packages_by_name(doc)["mbedtls"]["comment"]
