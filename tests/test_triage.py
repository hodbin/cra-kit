"""Triage: the manufacturer's recorded decision per listed vulnerability record.

Counts below were worked out by hand: the zephyr-sample lookup lists 6 (cJSON)
+ 1 (mbedtls) + 61 (zephyr) = 68 records; the sample file decides three of
them and holds one decision for a record that is not listed.
"""

import json
import re

import pytest
import yaml
from typer.testing import CliRunner

from cra_kit.cli import app
from cra_kit.triage import file as triage_file
from cra_kit.triage.openvex import to_openvex

from helpers import FIXTURES, TESTS

CACHE = TESTS / "data" / "vuln-cache"
SAMPLE = TESTS / "data" / "triage" / "sample-triage.yaml"
SCHEMAS = TESTS / "data" / "schemas"


def cli(*args):
    return CliRunner().invoke(app, [str(a) for a in args])


@pytest.fixture
def vulns(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    monkeypatch.setenv("CRA_KIT_LANG", "en")
    sbom = tmp_path / "z.spdx.json"
    assert cli("sbom", FIXTURES / "zephyr-sample", "-o", sbom).exit_code == 0
    out = tmp_path / "z.vulns.json"
    assert cli("vulns", sbom, "--offline", "--cache-dir", CACHE, "-o", out).exit_code == 0
    return out


def test_summary_counts(vulns):
    result = triage_file.apply(json.loads(vulns.read_text()), triage_file.load(SAMPLE))
    assert result.counts == {
        "not_assessed": 65,
        "under_investigation": 1,
        "not_affected": 1,
        "affected": 1,
        "fixed": 0,
    }
    assert [(d["component"], d["id"]) for d in result.stale] == [("zephyr", "CVE-1999-0001")]
    assert result.decision("mbedtls", "CVE-2025-66442")["justification"] == (
        "vulnerable_code_not_present"
    )


def test_sync_adds_every_listed_record_and_keeps_decisions(vulns, tmp_path):
    path = tmp_path / "cra-triage.yaml"
    path.write_text(SAMPLE.read_text())
    result = cli("triage", vulns, "--triage", path)
    assert result.exit_code == 0, result.output
    data = yaml.safe_load(path.read_text())
    assert len(data["decisions"]) == 69  # 68 listed + 1 stale, none lost
    by_key = {(d["component"], d["id"]): d for d in data["decisions"]}
    assert by_key[("cJSON", "CVE-2025-57052")]["action_statement"].startswith("Update cJSON")
    new = by_key[("zephyr", "CVE-2025-1673")]
    assert new["status"] == "not_assessed"
    assert new["info"]["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2025-1673"
    assert "65 not assessed" in result.output and "1 decision(s) for records" in result.output
    # A second run changes nothing.
    before = path.read_text()
    assert cli("triage", vulns, "--triage", path).exit_code == 0
    assert path.read_text() == before


def test_new_file_starts_with_everything_not_assessed(vulns, tmp_path):
    path = tmp_path / "new.yaml"
    assert cli("triage", vulns, "--triage", path).exit_code == 0
    data = yaml.safe_load(path.read_text())
    assert {d["status"] for d in data["decisions"]} == {"not_assessed"}
    assert data["product"] == {"name": "sample-sensor", "version": "1.0.0"}


@pytest.mark.parametrize(
    "decision, message",
    [
        ({"status": "not_affected"}, "justification or an impact_statement"),
        ({"status": "not_affected", "justification": "because"}, "justification must be one of"),
        ({"status": "affected"}, "action_statement"),
        ({"status": "safe"}, "status must be one of"),
        ({"status": "fixed", "colour": "red"}, "unknown field"),
    ],
)
def test_invalid_decisions_are_rejected(tmp_path, decision, message):
    path = tmp_path / "t.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "format": "cra-kit-triage",
                "decisions": [{"id": "CVE-2025-1", "component": "x", **decision}],
            }
        )
    )
    with pytest.raises(triage_file.TriageError, match=message):
        triage_file.load(path)


def test_openvex_export_is_valid_and_holds_only_decided_records(vulns, tmp_path):
    from jsonschema import Draft202012Validator

    out = tmp_path / "product.openvex.json"
    result = cli("triage", vulns, "--triage", SAMPLE, "--no-sync", "--vex", out)
    assert result.exit_code == 0, result.output
    doc = json.loads(out.read_text())
    schema = json.loads((SCHEMAS / "openvex_json_schema.json").read_text())
    assert list(Draft202012Validator(schema).iter_errors(doc)) == []
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert doc["author"] == "Example Devices Ltd."
    by_name = {s["vulnerability"]["name"]: s for s in doc["statements"]}
    assert set(by_name) == {"CVE-2025-66442", "CVE-2025-57052", "CVE-2025-10456"}
    mbed = by_name["CVE-2025-66442"]
    assert mbed["status"] == "not_affected"
    assert mbed["justification"] == "vulnerable_code_not_present"
    sub = mbed["products"][0]["subcomponents"][0]["identifiers"]
    assert sub == {
        "purl": "pkg:github/Mbed-TLS/mbedtls@v3.6.5",
        "cpe23": "cpe:2.3:a:arm:mbed_tls:3.6.5:*:*:*:*:*:*:*",
    }
    assert by_name["CVE-2025-57052"]["action_statement"].startswith("Update cJSON")
    # Deterministic.
    assert to_openvex(json.loads(vulns.read_text()), triage_file.load(SAMPLE)) == doc


def test_vex_export_needs_an_author(vulns, tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text(SAMPLE.read_text().replace("author: Example Devices Ltd.\n", ""))
    result = cli("triage", vulns, "--triage", path, "--no-sync", "--vex", tmp_path / "v.json")
    assert result.exit_code == 1 and "author" in result.output


def test_report_shows_the_manufacturers_decisions(vulns, tmp_path):
    sbom = vulns.with_name("z.spdx.json")
    out = tmp_path / "report"
    result = cli("report", "--sbom", sbom, "--vulns", vulns, "--triage", SAMPLE, "-o", out)
    assert result.exit_code == 0, result.output
    en = (out / "sample-sensor-1.0.0-report.en.md").read_text()
    tr = (out / "sample-sensor-1.0.0-report.tr.md").read_text()
    row = next(line for line in en.splitlines() if "[CVE-2025-66442]" in line)
    assert "stated by the manufacturer: not affected (vulnerable code not present)" in row
    assert "Only SHA-256 is built" in row
    assert sum("| not assessed |" in line for line in en.splitlines()) == 65
    assert "65 not assessed" in en and "1 stated as not affected" in en
    assert "CVE-1999-0001" in en  # the stale decision is reported, not dropped
    assert "üreticinin beyanı: etkilenmiyor" in tr
    assert not re.search(r"\bcompliant\b", en)


def test_report_without_triage_says_no_decisions_were_recorded(vulns, tmp_path):
    sbom = vulns.with_name("z.spdx.json")
    out = tmp_path / "report"
    assert cli("report", "--sbom", sbom, "--vulns", vulns, "-o", out).exit_code == 0
    en = (out / "sample-sensor-1.0.0-report.en.md").read_text()
    assert "No triage file was provided" in en
