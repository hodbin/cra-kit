"""`cra-kit init`: starting files for a project.

Expected candidates were read off the fixture trees by hand: directories
under the usual third-party containers that hold C sources and that cra-kit
does not already detect.
"""

import shutil

import pytest
import yaml
from typer.testing import CliRunner

from cra_kit.cli import app
from cra_kit.detect.candidates import find_candidates
from cra_kit.detect.manifest import load_components

from helpers import FIXTURES

OPTS = ["--name", "sample", "--product-version", "1.0", "--manufacturer", "Example Ltd."]


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("CRA_KIT_LANG", "en")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")


@pytest.fixture
def bare(tmp_path):
    def make(name):
        dst = tmp_path / "project"
        shutil.copytree(FIXTURES / name, dst)
        (dst / "cra-kit.yaml").unlink()
        (dst / "cra-components.yaml").unlink()
        return dst

    return make


@pytest.mark.parametrize(
    "fixture, expected",
    [
        ("baremetal-make-sample", ["Middlewares/tinyprintf"]),
        ("freertos-cmake-sample", ["vendor/acme-sensor"]),
        ("zephyr-sample", ["src/third_party/cjson"]),
    ],
)
def test_candidates(bare, fixture, expected):
    assert find_candidates(bare(fixture)) == expected


def test_init_writes_both_files_and_sbom_then_works(bare, tmp_path):
    root = bare("baremetal-make-sample")
    result = CliRunner().invoke(app, ["init", str(root), *OPTS])
    assert result.exit_code == 0, result.output
    config = yaml.safe_load((root / "cra-kit.yaml").read_text())
    assert config == {
        "product": {"name": "sample", "version": "1.0", "manufacturer": "Example Ltd."}
    }
    [candidate] = load_components(root)
    assert (candidate.name, candidate.path, candidate.version) == (
        "tinyprintf",
        "Middlewares/tinyprintf",
        None,
    )
    text = (root / "cra-components.yaml").read_text()
    assert "#   CMSIS-Core 5.6 (Drivers/CMSIS)" in text  # detected: listed as a comment only
    assert "Makefile" in result.output and "cra-components.yaml" in result.output
    out = tmp_path / "o.spdx.json"
    assert CliRunner().invoke(app, ["sbom", str(root), "-o", str(out)]).exit_code == 0


def test_init_never_overwrites(tmp_path):
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / "freertos-cmake-sample", root)
    before = {n: (root / n).read_text() for n in ("cra-kit.yaml", "cra-components.yaml")}
    result = CliRunner().invoke(app, ["init", str(root), *OPTS])
    assert result.exit_code == 0, result.output
    assert {n: (root / n).read_text() for n in before} == before
    assert "already exists" in result.output
    # vendor/acme-sensor is covered by the existing entry: nothing left to point out.
    assert "not covered" not in result.output


def test_init_points_out_uncovered_candidates_in_an_existing_manifest(tmp_path):
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / "freertos-cmake-sample", root)
    (root / "cra-components.yaml").write_text("schema_version: 0\ncomponents: []\n")
    result = CliRunner().invoke(app, ["init", str(root), *OPTS])
    assert "not covered" in result.output and "vendor/acme-sensor" in result.output


def test_init_asks_for_product_details_when_not_given(bare):
    root = bare("zephyr-sample")
    result = CliRunner().invoke(app, ["init", str(root)], input="sensor\n2.0\nACME\n")
    assert result.exit_code == 0, result.output
    assert yaml.safe_load((root / "cra-kit.yaml").read_text())["product"] == {
        "name": "sensor",
        "version": "2.0",
        "manufacturer": "ACME",
    }
    assert "west spdx" in result.output
