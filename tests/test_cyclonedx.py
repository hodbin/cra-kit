"""CycloneDX 1.6 output, validated against the official JSON schema."""

import json

import pytest
from typer.testing import CliRunner

from cra_kit.cli import app

from helpers import FIXTURES, TESTS, load_expected

SCHEMAS = TESTS / "data" / "schemas"
NAMES = ["zephyr-sample", "freertos-cmake-sample", "baremetal-make-sample"]


def validator():
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    def load(name):
        return json.loads((SCHEMAS / name).read_text())

    bom = load("bom-1.6.schema.json")
    registry = Registry().with_resources(
        [
            (
                "http://cyclonedx.org/schema/spdx.schema.json",
                Resource.from_contents(load("spdx.schema.json")),
            ),
            (
                "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                Resource.from_contents(load("jsf-0.82.schema.json")),
            ),
        ]
    )
    return Draft7Validator(bom, registry=registry)


@pytest.fixture
def bom(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    monkeypatch.setenv("CRA_KIT_LANG", "en")

    def make(name, out="bom.cdx.json"):
        path = tmp_path / out
        result = CliRunner().invoke(
            app, ["sbom", str(FIXTURES / name), "--format", "cyclonedx", "-o", str(path)]
        )
        assert result.exit_code == 0, result.output
        return json.loads(path.read_text())

    return make


def test_the_validator_rejects_an_invalid_bom():
    errors = list(
        validator().iter_errors(
            {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "x"}]}
        )
    )
    assert errors  # a component needs a type


@pytest.mark.parametrize("name", NAMES)
def test_valid_against_the_official_schema(bom, name):
    assert [e.message for e in validator().iter_errors(bom(name))] == []


@pytest.mark.parametrize("name", NAMES)
def test_components_match_the_hand_written_expectation(bom, name):
    doc = bom(name)
    expected = load_expected(name)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    root = doc["metadata"]["component"]
    assert (root["type"], root["name"], root["version"]) == (
        "firmware",
        expected["product"]["name"],
        expected["product"]["version"],
    )
    assert doc["metadata"]["manufacturer"]["name"] == expected["product"]["manufacturer"]
    by_name = {c["name"]: c for c in doc["components"]}
    assert set(by_name) == {c["name"] for c in expected["components"]}
    for exp in expected["components"]:
        got = by_name[exp["name"]]
        assert got.get("version") == exp["version"]
        assert got.get("purl") == exp["purl"]
        assert got.get("cpe") == exp["cpe"]
        props = {p["name"]: p["value"] for p in got["properties"]}
        assert props["cra-kit:usage"] == exp["usage"]
        assert props["cra-kit:origin"] == exp["origin"]
        if exp["license_declared"]:
            assert got["licenses"] == [{"expression": exp["license_declared"]}]
    [deps] = doc["dependencies"]
    assert deps["ref"] == root["bom-ref"]
    assert sorted(deps["dependsOn"]) == sorted(c["bom-ref"] for c in doc["components"])


def test_deterministic_and_default_file_name(bom, tmp_path, monkeypatch):
    assert bom("zephyr-sample", "a.json") == bom("zephyr-sample", "b.json")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app, ["sbom", str(FIXTURES / "zephyr-sample"), "--format", "cyclonedx"]
    )
    assert result.exit_code == 0 and (tmp_path / "sample-sensor-1.0.0.cdx.json").is_file()


def test_unknown_format_is_refused(tmp_path):
    result = CliRunner().invoke(
        app, ["sbom", str(FIXTURES / "zephyr-sample"), "--format", "xml", "-o", str(tmp_path / "o")]
    )
    assert result.exit_code == 1 and "spdx, cyclonedx" in result.output
