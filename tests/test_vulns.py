"""`cra-kit vulns` against recorded OSV/NVD/EUVD answers (offline, no network)."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cra_kit.cli import app
from cra_kit.vulns.fetch import Fetcher
from cra_kit.vulns.run import run

from helpers import EXPECTED, FIXTURES

CACHE = Path(__file__).parent / "data" / "vuln-cache"
FIXTURE_NAMES = ["zephyr-sample", "freertos-cmake-sample", "baremetal-make-sample"]


@pytest.fixture
def sbom(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    monkeypatch.setenv("CRA_KIT_LANG", "en")

    def make(name):
        out = tmp_path / f"{name}.spdx.json"
        result = CliRunner().invoke(app, ["sbom", str(FIXTURES / name), "-o", str(out)])
        assert result.exit_code == 0, result.output
        return out

    return make


def project(report):
    comps = {}
    for c in report["components"]:
        comps[c["name"]] = {
            "status": c["status"],
            "reasons": c["reasons"],
            "sources": {
                k: {"status": v["status"], "count": v["count"]} for k, v in c["sources"].items()
            },
            "findings": {f["id"]: f for f in c["findings"]},
        }
    return comps


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_matches_hand_written_expectation(sbom, name):
    report = run(sbom(name), Fetcher(CACHE, offline=True))
    expected = json.loads((EXPECTED / "vulns" / f"{name}.json").read_text())
    assert report["summary"] == expected["summary"]
    actual = project(report)
    assert set(actual) == set(expected["components"])
    for comp_name, exp in expected["components"].items():
        got = actual[comp_name]
        assert got["status"] == exp["status"], comp_name
        assert got["reasons"] == exp["reasons"], comp_name
        assert got["sources"] == exp["sources"], comp_name
        if "finding_ids" in exp:
            assert sorted(got["findings"]) == exp["finding_ids"], comp_name
        if "finding_count" in exp:
            assert len(got["findings"]) == exp["finding_count"], comp_name
        for fid, fields in exp.get("findings_include", {}).items():
            for key, value in fields.items():
                assert got["findings"][fid][key] == value, (comp_name, fid, key)


def test_nvd_notice_and_licence_note_are_in_the_output(sbom):
    report = run(sbom("zephyr-sample"), Fetcher(CACHE, offline=True))
    assert report["sources"]["nvd"]["notice"] == (
        "This product uses the NVD API but is not endorsed or certified by the NVD."
    )
    assert "CC-BY 4.0" in report["sources"]["osv"]["notice"]


def test_only_public_identifiers_would_leave_the_machine(sbom):
    """Rule 3: repository URL + tag to OSV, CPE to NVD, two dump URLs to EUVD; nothing else."""
    for name in FIXTURE_NAMES:
        fetcher = Fetcher(CACHE, offline=True)
        run(sbom(name), fetcher)
        sent = json.dumps(fetcher.requests).lower()
        for private in ("acme", "tinyprintf", "sample-", "example devices", "/work/"):
            assert private not in sent, (name, private)
        for method, url, payload in fetcher.requests:
            if "osv.dev" in url:
                assert set(payload) == {"package", "version"}
                assert payload["package"]["ecosystem"] == "GIT"
                assert payload["package"]["name"].startswith(
                    ("https://github.com/", "https://gitlab.com/", "https://bitbucket.org/")
                )
            elif "nvd.nist.gov" in url:
                assert method == "GET" and ("cpeName=cpe" in url or "cpeMatchString=cpe" in url)
            else:
                assert url.startswith("https://euvdservices.enisa.europa.eu/api/")
                assert url.endswith(("/dump/cve-euvd-mapping", "/kev/dump"))


def test_offline_without_cache_is_incomplete_not_clean(sbom, tmp_path):
    report = run(sbom("zephyr-sample"), Fetcher(tmp_path / "empty", offline=True))
    assert {c["status"] for c in report["components"]} == {"incomplete"}
    assert report["sources"]["euvd"]["result"]["status"] == "offline-not-cached"
    assert all("nvd:offline-not-cached" in c["reasons"] for c in report["components"])


def test_output_is_deterministic(sbom):
    path = sbom("freertos-cmake-sample")
    first = run(path, Fetcher(CACHE, offline=True))
    second = run(path, Fetcher(CACHE, offline=True))
    assert first == second
    assert first["generated"] == "2026-01-01T00:00:00+00:00"


def test_cli_writes_report_and_prints_notice(sbom, tmp_path):
    path = sbom("baremetal-make-sample")
    out = tmp_path / "v.json"
    result = CliRunner().invoke(
        app, ["vulns", str(path), "--offline", "--cache-dir", str(CACHE), "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "not endorsed or certified by the NVD" in result.output
    assert "incomplete" in result.output
    assert json.loads(out.read_text())["summary"]["unmatched"] == 1


def test_private_repository_on_a_public_host_is_never_sent(tmp_path, monkeypatch):
    """Rule 3: a customer's own submodule on github.com, pinned at a tag, gets a
    derived PURL; its organisation and repository name must not reach OSV."""
    import shutil
    import subprocess

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    root = tmp_path / "project"
    shutil.copytree(FIXTURES / "freertos-cmake-sample", root)
    with (root / ".gitmodules").open("a") as f:
        f.write(
            '[submodule "vendor/secure-boot"]\n\tpath = vendor/secure-boot\n'
            "\turl = https://github.com/customer-org/secure-boot.git\n"
        )
    sub = root / "vendor" / "secure-boot"
    sub.mkdir(parents=True)
    (sub / "boot.c").write_text("int boot;\n")

    def git(cwd, *args):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
            cwd=cwd,
            check=True,
            capture_output=True,
        )

    git(sub, "init", "-q")
    git(sub, "add", "-A")
    git(sub, "commit", "-q", "-m", "boot")
    git(sub, "tag", "v2.1")
    out = tmp_path / "p.spdx.json"
    result = CliRunner().invoke(app, ["sbom", str(root), "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert "pkg:github/customer-org/secure-boot@v2.1" in out.read_text()

    fetcher = Fetcher(tmp_path / "empty-cache", offline=True)
    report = run(out, fetcher)
    sent = json.dumps(fetcher.requests).lower()
    assert "customer-org" not in sent and "secure-boot" not in sent
    comp = next(c for c in report["components"] if c["name"] == "secure-boot")
    assert "osv:repo-not-known-public" in comp["reasons"]


def test_private_zephyr_fork_is_never_sent(tmp_path, monkeypatch):
    """west derives Zephyr's own PURL from the git remote; a company's private
    fork at a release tag must not reach OSV (rule 3)."""
    import shutil

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    root = tmp_path / "app"
    shutil.copytree(FIXTURES / "zephyr-sample", root)
    for name in ("zephyr.spdx", "modules-deps.spdx"):
        path = root / "build" / "spdx" / name
        path.write_text(
            path.read_text().replace("zephyrproject-rtos/zephyr", "acme-devices/zephyr-fork")
        )
    out = tmp_path / "fork.spdx.json"
    assert CliRunner().invoke(app, ["sbom", str(root), "-o", str(out)]).exit_code == 0
    fetcher = Fetcher(CACHE, offline=True)
    report = run(out, fetcher)
    assert "acme" not in json.dumps(fetcher.requests).lower()
    zephyr = next(c for c in report["components"] if c["name"] == "zephyr")
    assert "osv:repo-not-known-public" in zephyr["reasons"]
    # The module.yml identity of mbed TLS names another repository: declared, still sent.
    assert any("Mbed-TLS/mbedtls" in json.dumps(r) for r in fetcher.requests)


def test_dry_run_lists_what_would_be_sent_and_sends_nothing(sbom, tmp_path):
    path = sbom("freertos-cmake-sample")
    empty = tmp_path / "empty-cache"
    result = CliRunner().invoke(app, ["vulns", str(path), "--dry-run", "--cache-dir", str(empty)])
    assert result.exit_code == 0, result.output
    assert "cpe:2.3:o:amazon:freertos:11.1.0" in result.output
    assert "https://github.com/FreeRTOS/FreeRTOS-Kernel @ V11.1.0" in result.output
    assert "acme-sensor-driver" in result.output and "nothing sent" in result.output
    assert not empty.exists()
    assert not path.with_name("freertos-cmake-sample.vulns.json").exists()


def test_listed_component_with_a_failed_source_is_marked_incomplete(sbom, tmp_path):
    """cJSON has NVD and OSV records; without the OSV answers the list is partial."""
    cache = tmp_path / "cache-without-osv"
    cache.mkdir()
    for p in CACHE.glob("*.json"):
        if "api.osv.dev" not in p.read_text():
            (cache / p.name).write_text(p.read_text())
    report = run(sbom("zephyr-sample"), Fetcher(cache, offline=True))
    cjson = next(c for c in report["components"] if c["name"] == "cJSON")
    assert cjson["status"] == "listed" and cjson["lookup_complete"] is False
    assert report["summary"]["listed_incomplete"] == 3
    complete = run(sbom("zephyr-sample"), Fetcher(CACHE, offline=True))
    assert complete["summary"]["listed_incomplete"] == 0
