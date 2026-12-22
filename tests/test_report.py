"""`cra-kit report` on the Zephyr fixture: SBOM, offline lookup, sample answers.

The facts checked here were written by hand from the inputs (fixture,
recorded answers, sample answers); no output of cra-kit is used as expected
data (CLAUDE.md rule 5).
"""

import json
import re

import pytest
import yaml
from typer.testing import CliRunner

from cra_kit.cli import app
from cra_kit.report import render
from cra_kit.report.inputs import load_inputs

from helpers import FIXTURES, TESTS

CACHE = TESTS / "data" / "vuln-cache"
ANSWERS = TESTS / "data" / "assess" / "sample-answers.yaml"
NVD = "This product uses the NVD API but is not endorsed or certified by the NVD."


def cli(*args):
    result = CliRunner().invoke(app, [str(a) for a in args])
    assert result.exit_code == 0, result.output
    return result


@pytest.fixture
def triple(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    monkeypatch.setenv("CRA_KIT_LANG", "en")

    def make(project="zephyr-sample", answers=ANSWERS):
        sbom = tmp_path / f"{project}.spdx.json"
        cli("sbom", FIXTURES / project, "-o", sbom)
        vulns = tmp_path / f"{project}.vulns.json"
        cli("vulns", sbom, "--offline", "--cache-dir", CACHE, "-o", vulns)
        assessment = tmp_path / f"{project}.assessment.json"
        cli("assess", "--answers", answers, "-o", assessment)
        return sbom, vulns, assessment

    return make


def reports(sbom=None, vulns=None, assessment=None):
    inputs = load_inputs(sbom, vulns, assessment)
    out = {}
    for lang in render.LANGS:
        ctx = render.build_context(inputs, lang)
        out[lang] = {"md": render.render_markdown(ctx), "html": render.render_html(ctx)}
    return out


def section(md, number):
    return md.split(f"## {number}.")[1].split("\n## ")[0]


def test_notices_and_banners_in_every_language_and_format(triple):
    for lang, docs in reports(*triple()).items():
        for text in docs.values():
            assert NVD in text
            assert ("Not legal advice." if lang == "en" else "Hukuki tavsiye değildir.") in text
            assert "0.3-draft" in text  # draft questionnaire banner


def test_gap_and_evidence_lines_carry_their_provision(triple):
    r = reports(*triple())
    gaps_en, gaps_tr = section(r["en"]["md"], 5), section(r["tr"]["md"], 5)
    assert re.search(r"^\| B7 \| Art\. 13\(9\) \|.*\| not answered \|$", gaps_en, re.M)
    assert re.search(r"^\| B7 \| Madde 13\(9\) \|.*\| cevaplanmadı \|$", gaps_tr, re.M)
    assert re.search(
        r"^\| C2/2d \| Annex I, Part I\(2\)\(d\) \|.*\| no evidence yet \|$", gaps_en, re.M
    )
    assert re.search(r"^\| C2/2d \| Ek I, Bölüm I\(2\)\(d\) \|", gaps_tr, re.M)
    for md in (r["en"]["md"], r["tr"]["md"]):
        rows = [
            line
            for n in (4, 5)
            for line in section(md, n).splitlines()
            if re.match(r"^\| [A-G]\d", line)
        ]
        assert rows and all(line.split("|")[2].strip() for line in rows)
    evidence = section(r["en"]["md"], 4)
    assert re.search(
        r"^\| D1 \| Annex I, Part II\(1\) \|.*documented evidence referenced \| "
        r"sample-sensor\.spdx\.json \|",
        evidence,
        re.M,
    )
    assert re.search(r"^\| C2/2g \|.*stated as not applicable \|.*no personal data", evidence, re.M)


def test_all_components_and_all_records_are_listed(triple):
    sbom, vulns, assessment = triple()
    r = reports(sbom, vulns, assessment)
    ids = {f["id"] for c in json.loads(vulns.read_text())["components"] for f in c["findings"]}
    assert len(ids) == 68
    for lang in render.LANGS:
        md = r[lang]["md"]
        for name in ("cJSON", "mbedtls", "zephyr"):
            assert f"| {name} |" in section(md, 6)
        appendix = md.split("## " + ("Appendix" if lang == "en" else "Rapor eki") + " A.")[1]
        assert {i for i in ids if f"[{i}]" in appendix} == ids
    row = next(line for line in r["en"]["md"].splitlines() if "[CVE-2025-66442]" in line)
    assert "| EUVD-2025-209171 | no |" in row
    assert "61 record(s) listed by the sources" in section(r["en"]["md"], 7)
    assert (
        "[CC-BY 4.0](https://github.com/google/osv.dev/blob/master/vulnfeeds/DATA_LICENSE.md)"
        in r["en"]["md"]
    )


def test_never_says_compliant(triple):
    forbidden = re.compile(r"\bcompliant\b|\bcomplies\b|\buyumlu(dur)?\b", re.I)
    for docs in reports(*triple()).values():
        for text in docs.values():
            assert not forbidden.search(text)


def test_user_text_cannot_break_tables_or_inject_html(triple, tmp_path):
    data = yaml.safe_load(ANSWERS.read_text())
    data["answers"]["B1"]["note"] = "a | b\nsecond line <script>alert(1)</script>"
    answers = tmp_path / "evil.yaml"
    answers.write_text(yaml.safe_dump(data, allow_unicode=True))
    r = reports(*triple(answers=answers))
    row = next(line for line in r["en"]["md"].splitlines() if line.startswith("| B1 |"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 7  # six columns
    assert "<script>" not in r["en"]["md"] and "&lt;script&gt;" in row
    assert "<script>" not in r["en"]["html"] and "&lt;script&gt;alert(1)" in r["en"]["html"]


def test_inputs_that_do_not_belong_together_are_flagged(triple):
    zephyr = triple()
    freertos_sbom = triple("freertos-cmake-sample")[0]
    r = reports(freertos_sbom, zephyr[1], zephyr[2])
    assert "made for a different SBOM" in r["en"]["md"]
    assert "describe different products" in r["en"]["md"]
    assert "farklı bir SBOM için yapılmış" in r["tr"]["md"]


def test_missing_inputs_are_said_not_hidden(triple):
    sbom = triple()[0]
    r = reports(sbom=sbom)
    assert "No vulnerability lookup was provided." in r["en"]["md"]
    assert "No assessment was provided" in r["en"]["md"]
    assert "| Vulnerability lookup (cra-kit vulns) | not provided |" in r["en"]["md"]


def test_report_is_deterministic(triple):
    paths = triple()
    assert reports(*paths) == reports(*paths)


def test_rendering_never_fetches():
    with pytest.raises(ValueError, match="does not fetch"):
        render._no_fetch("https://example.invalid/style.css")
    with pytest.raises(ValueError, match="does not fetch"):
        render._no_fetch("file:///etc/passwd")


def test_pdf_without_the_extra_says_how_to_install(triple, monkeypatch, tmp_path):
    import builtins

    real_import = builtins.__import__

    def no_weasyprint(name, *args, **kwargs):
        if name == "weasyprint":
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_weasyprint)
    sbom = triple()[0]
    result = CliRunner().invoke(app, ["report", "--sbom", str(sbom), "--pdf", "-o", str(tmp_path)])
    assert result.exit_code == 1
    assert "pip install 'cra-kit[pdf]'" in result.output


def test_cli_writes_both_languages(triple, tmp_path):
    sbom, vulns, assessment = triple()
    out = tmp_path / "report"
    cli("report", "--sbom", sbom, "--vulns", vulns, "--assessment", assessment, "-o", out)
    names = sorted(p.name for p in out.iterdir())
    assert names == [
        f"sample-sensor-1.0.0-report.{lang}.{ext}"
        for lang in ("en", "tr")
        for ext in ("html", "md")
    ]


@pytest.mark.parametrize("variant", ["euvd-not-requested", "euvd-not-cached"])
def test_kev_is_not_checked_rather_than_no_when_euvd_did_not_run(triple, tmp_path, variant):
    sbom, _, assessment = triple()
    vulns = tmp_path / "partial.vulns.json"
    if variant == "euvd-not-requested":
        cli(
            "vulns",
            sbom,
            "--offline",
            "--cache-dir",
            CACHE,
            "--source",
            "nvd",
            "--source",
            "osv",
            "-o",
            vulns,
        )
    else:
        cache = tmp_path / "cache-without-euvd"
        cache.mkdir()
        for p in CACHE.glob("*.json"):
            if "euvdservices" not in p.read_text():
                (cache / p.name).write_text(p.read_text())
        cli("vulns", sbom, "--offline", "--cache-dir", cache, "-o", vulns)
    assert json.loads(vulns.read_text())["summary"]["kev_listed"] is None
    r = reports(sbom, vulns, assessment)
    row = next(line for line in r["en"]["md"].splitlines() if "[CVE-2025-66442]" in line)
    assert row.endswith("| not checked | not checked |")
    assert "in KEV lists" not in r["en"]["md"]
    assert "KEV listing was not checked" in section(r["en"]["md"], 7)
    assert "kontrol edilmedi" in r["tr"]["md"]


def test_assessment_without_product_cannot_be_matched_and_says_so(triple, tmp_path):
    data = yaml.safe_load(ANSWERS.read_text())
    data["product"] = {"name": None, "version": None}
    answers = tmp_path / "anonymous.yaml"
    answers.write_text(yaml.safe_dump(data, allow_unicode=True))
    r = reports(*triple(answers=answers))
    assert "The assessment names no product" in r["en"]["md"]
    assert "Değerlendirme bir ürün adı içermiyor" in r["tr"]["md"]


def test_questionnaire_changed_after_the_assessment_is_flagged(triple):
    sbom, vulns, assessment = triple()
    data = json.loads(assessment.read_text())
    data["questionnaire"]["sha256"] = "0" * 64
    data["questionnaire"]["version"] = "0.1-draft"
    assessment.write_text(json.dumps(data))
    md = reports(sbom, vulns, assessment)["en"]["md"]
    assert "answered with questionnaire version 0.1-draft" in md


def test_appendix_a_names_its_provision(triple):
    md = reports(*triple())["en"]["md"]
    appendix = md.split("## Appendix A.")[1].split("\n## ")[0]
    assert "Annex I, Part I(2)(a)" in appendix


def test_report_says_when_the_vulnerability_data_was_retrieved(triple):
    """The recorded answers are from 2026-12-21/22; an offline run weeks later
    must not look like today's data."""
    r = reports(*triple())
    assert re.search(
        r"retrieved from the sources between 2026-12-2[12] and 2026-12-2[12]",
        section(r["en"]["md"], 7),
    )
    assert re.search(r"2026-12-2[12] ile 2026-12-2[12] arasında", section(r["tr"]["md"], 7))
