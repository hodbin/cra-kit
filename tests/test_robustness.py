"""Bad input must give a clear message and exit code 1, never a traceback.

Found by running the CLI on malformed files and unusual project layouts.
"""

import json
import shutil

import pytest
from typer.testing import CliRunner

from cra_kit.cli import app

from helpers import FIXTURES, TESTS

CACHE = TESTS / "data" / "vuln-cache"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("CRA_KIT_LANG", "en")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")


def run(*args, **kw):
    return CliRunner().invoke(app, [str(a) for a in args], **kw)


def clean_failure(result, *needles):
    assert result.exit_code == 1, result.output
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(
        result.exception
    )
    assert "Traceback" not in result.output
    for needle in needles:
        assert needle in result.output, result.output


@pytest.fixture
def project(tmp_path):
    def make(name="baremetal-make-sample"):
        dst = tmp_path / "project"
        shutil.copytree(FIXTURES / name, dst)
        return dst

    return make


def edit(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))


@pytest.mark.parametrize(
    "old, new, needles",
    [
        ("license: Apache-2.0", 'license: "Apache 2 or so"', ["CMSIS", "license"]),
        (
            "download_location: https://github.com/cjlano/tinyprintf",
            'download_location: "internal fork of tinyprintf"',
            ["tinyprintf", "download_location"],
        ),
        (
            "purl: pkg:github/arm-software/cmsis_5@5.9.0",
            'cpe: "cpe:2.3:garbage"',
            ["CMSIS", "cpe"],
        ),
    ],
)
def test_invalid_cra_components_values_name_the_component_and_field(
    project, tmp_path, old, new, needles
):
    root = project()
    edit(root / "cra-components.yaml", old, new)
    clean_failure(run("sbom", root, "-o", tmp_path / "o.json"), "cra-components.yaml", *needles)
    assert not (tmp_path / "o.json").exists()


def test_broken_cra_kit_yaml(project, tmp_path):
    root = project()
    (root / "cra-kit.yaml").write_text("product: {name: a\n  version: [")
    clean_failure(run("sbom", root, "-o", tmp_path / "o.json"), "cra-kit.yaml")


def test_default_output_name_is_a_safe_file_name(project, tmp_path, monkeypatch):
    root = project()
    (root / "cra-kit.yaml").write_text(
        'product: {name: "ac/dc meter", version: "1.0", manufacturer: M}\n'
    )
    monkeypatch.chdir(tmp_path)
    result = run("sbom", root)
    assert result.exit_code == 0, result.output
    assert (tmp_path / "ac-dc-meter-1.0.spdx.json").is_file()


def test_version_that_cannot_be_a_cpe_gets_no_cpe(tmp_path):
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / "freertos-cmake-sample", root)
    (root / "cra-components.yaml").write_text(
        'schema_version: 0\ncomponents:\n  - name: lwip\n    version: "2.2.0 (patched)"\n'
    )
    out = tmp_path / "o.json"
    result = run("sbom", root, "-o", out)
    assert result.exit_code == 0, result.output
    lwip = next(p for p in json.loads(out.read_text())["packages"] if p["name"] == "lwip")
    assert lwip["versionInfo"] == "2.2.0 (patched)"
    assert "externalRefs" not in lwip


def test_vulns_rejects_files_that_are_not_spdx(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    clean_failure(run("vulns", bad, "--offline", "--cache-dir", CACHE), "bad.json")
    other = tmp_path / "other.json"
    other.write_text('{"a": 1}')
    clean_failure(run("vulns", other, "--offline", "--cache-dir", CACHE), "SPDX")
    assert not (tmp_path / "other.json.vulns.json").exists()


@pytest.mark.parametrize(
    "text",
    ["format: cra-kit-answers\nanswers: [1,2\n", "format: cra-kit-answers\nanswers: [1, 2]\n"],
)
def test_malformed_answers(tmp_path, text):
    path = tmp_path / "a.yaml"
    path.write_text(text)
    clean_failure(run("assess", "--answers", path), "a.yaml")


def test_report_rejects_a_non_json_input(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    clean_failure(run("report", "--sbom", bad, "-o", tmp_path / "out"), "bad.json")
