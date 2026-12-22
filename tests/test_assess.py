"""`cra-kit assess`: answers, validation, interactive mode, output rules."""

import json
import re
from importlib import resources
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from cra_kit.assess import engine
from cra_kit.assess.questionnaire import QuestionnaireError, load_questionnaire, parse
from cra_kit.cli import app

from helpers import EXPECTED, TESTS

SAMPLE = TESTS / "data" / "assess" / "sample-answers.yaml"
REFERENCE = Path(__file__).parents[1] / "docs" / "reference"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    monkeypatch.setenv("CRA_KIT_LANG", "en")


def sample():
    return engine.load_answers(SAMPLE)


def test_sample_summary_matches_hand_count():
    q = load_questionnaire()
    assert engine.validate(q, sample()) == []
    report = engine.assess(q, sample())
    expected = json.loads((EXPECTED / "assess" / "sample-summary.json").read_text())
    expected.pop("_comment")
    assert report["summary"] == expected
    gaps = {(g["id"], g["state"]) for g in report["gaps"]}
    assert ("B7", "unanswered") in gaps and ("C2/2d", "none") in gaps
    assert ("B1", "documented") not in gaps


def test_every_answer_keeps_its_citations():
    report = engine.assess(load_questionnaire(), sample())
    c2 = next(a for a in report["answers"] if a["id"] == "C2")
    assert c2["items"][0]["refs"] == ["Annex I, Part I(2)(a)"]
    assert report["questionnaire"]["sources"]["cra"]["file"] == "cra-regulation-2024-2847-en.xhtml"


@pytest.mark.parametrize(
    "patch, message",
    [
        ({"B1": {"answer": "not_applicable", "justification": "x"}}, "not offered"),
        (
            {"F1": {"items": {"3": {"answer": "not_applicable", "justification": "x"}}}},
            "not offered",
        ),
        ({"C2": {"items": {"2g": {"answer": "not_applicable"}}}}, "justification"),
        ({"B3": {"answer": "documented"}}, "evidence reference"),
        ({"Z9": {"answer": "yes"}}, "no such question"),
        ({"A1": {"answer": "maybe"}}, "must be one of"),
        ({"G2": {"answer": ["module-a", "module-h"]}}, "exactly one"),
        ({"A7": {"answer": ["III-I-99"]}}, "must be one of"),
    ],
)
def test_invalid_answers_are_rejected(patch, message):
    data = sample()
    data["answers"].update(patch)
    errors = engine.validate(load_questionnaire(), data)
    assert any(message in e for e in errors), errors


def test_questionnaire_structure_is_checked():
    text = resources.files("cra_kit.assess").joinpath("questionnaire.yaml").read_text("utf-8")
    data = yaml.safe_load(text)
    broken = json.loads(json.dumps(data))
    broken["sections"][1]["questions"][0]["cite"][0]["source"] = "guidance"
    with pytest.raises(QuestionnaireError, match="guidance is see_also"):
        parse(yaml.safe_dump(broken))
    broken = json.loads(json.dumps(data))
    broken["sections"][5]["questions"][0]["items"][2]["not_applicable_allowed"] = True
    with pytest.raises(QuestionnaireError, match="conditional"):
        parse(yaml.safe_dump(broken))
    broken = json.loads(json.dumps(data))
    del broken["sections"][0]["questions"][0]["text"]["tr"]
    with pytest.raises(QuestionnaireError, match="'tr'"):
        parse(yaml.safe_dump(broken))


def test_cited_sources_are_the_files_in_docs_reference():
    sums = dict(
        reversed(line.split()) for line in (REFERENCE / "SHA256SUMS").read_text().splitlines()
    )
    for source in load_questionnaire().sources.values():
        assert sums[source["file"]] == source["sha256"], source["file"]


def test_all_questions_are_drafts_and_the_cli_says_so(tmp_path):
    q = load_questionnaire()
    assert len(q.unapproved) == len(q.questions)
    out = tmp_path / "a.json"
    result = CliRunner().invoke(app, ["assess", "--answers", str(SAMPLE), "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert "DRAFT QUESTIONNAIRE" in result.output
    assert "not legal advice" in result.output
    report = json.loads(out.read_text())
    assert report["questionnaire"]["wording_approved"] is False


def test_output_never_says_compliant(tmp_path):
    """Rule 2. Quotes of the regulation may say 'conformity'; cra-kit's own words never
    say the product is compliant."""
    forbidden = re.compile(r"\bcompliant\b|\buyumlu(dur)?\b", re.I)
    for lang in ("en", "tr"):
        text = resources.files("cra_kit.i18n").joinpath(f"{lang}.yaml").read_text("utf-8")
        assert not forbidden.search(text), lang
    q = load_questionnaire()
    own_words = [q.text[lang] for q in q.questions for lang in q.text]
    own_words += [s.text[lang] for q in q.questions for s in q.items + q.options for lang in s.text]
    assert not any(forbidden.search(w) for w in own_words)
    report = engine.assess(q, sample())
    assert not forbidden.search(json.dumps(report["notice"]) + json.dumps(report["summary"]))


def test_report_is_deterministic():
    q = load_questionnaire()
    assert engine.assess(q, sample()) == engine.assess(q, sample())


def complete_answers(q):
    answers = {}
    for question in q.questions:
        if question.type == "statement" or question.type == "choice":
            answers[question.id] = {"answer": "unsure"}
        elif question.type == "evidence":
            answers[question.id] = {"answer": "unknown"}
        else:
            answers[question.id] = {"items": {i.id: {"answer": "unknown"} for i in question.items}}
    return answers


def test_interactive_resumes_and_saves(tmp_path, monkeypatch):
    monkeypatch.setenv("CRA_KIT_LANG", "tr")
    q = load_questionnaire()
    data = engine.empty_answers(q)
    data["product"] = {"name": "sample-sensor", "version": "1.0.0"}
    data["answers"] = complete_answers(q)
    del data["answers"]["B7"]
    del data["answers"]["F1"]["items"]["3"]
    path = tmp_path / "answers.yaml"
    engine.save_answers(path, data)
    # B7: 1 = documented, evidence, empty note; F1/3: 2 = partial, evidence, a note.
    keys = "1\nupdate-archive.md\n\n2\nmanual-v1.pdf\nserial on label only\n"
    result = CliRunner().invoke(app, ["assess", "-i", "--answers", str(path)], input=keys)
    assert result.exit_code == 0, result.output
    assert "resmi metin" in result.output and "(çeviri)" in result.output
    saved = engine.load_answers(path)["answers"]
    assert saved["B7"] == {"answer": "documented", "evidence": ["update-archive.md"]}
    assert saved["F1"]["items"]["3"] == {
        "answer": "partial",
        "evidence": ["manual-v1.pdf"],
        "note": "serial on label only",
    }
    assert "A1" in saved  # earlier answers kept


def test_not_applicable_messages_name_art_13_4_only_where_it_is_the_basis():
    q = load_questionnaire()
    data = sample()
    data["answers"]["C2"]["items"]["2g"] = {"answer": "not_applicable"}
    data["answers"]["F1"]["items"]["9"] = {"answer": "not_applicable"}
    errors = engine.validate(q, data)
    c2 = next(e for e in errors if e.startswith("C2/2g"))
    f1 = next(e for e in errors if e.startswith("F1/9"))
    assert "Art. 13(4)" in c2
    assert "Art. 13(4)" not in f1


def test_changed_questionnaire_is_reported(tmp_path):
    data = sample()
    data["questionnaire_sha256"] = "0" * 64
    path = tmp_path / "answers.yaml"
    engine.save_answers(path, data)
    result = CliRunner().invoke(app, ["assess", "--answers", str(path), "-o", str(tmp_path / "a")])
    assert result.exit_code == 0
    assert "questionnaire has changed" in result.output
    report = json.loads((tmp_path / "a").read_text())
    assert report["answers_given_for"]["questionnaire_changed_since"] is True


def test_interactive_asks_for_the_product_when_missing(tmp_path, monkeypatch):
    q = load_questionnaire()
    data = engine.empty_answers(q)
    data["answers"] = complete_answers(q)
    path = tmp_path / "answers.yaml"
    engine.save_answers(path, data)
    result = CliRunner().invoke(
        app, ["assess", "-i", "--answers", str(path)], input="sample-sensor\n1.0.0\n"
    )
    assert result.exit_code == 0, result.output
    assert engine.load_answers(path)["product"] == {"name": "sample-sensor", "version": "1.0.0"}


def test_tool_notes_are_kept_apart_from_the_requirement_text():
    """What cra-kit can attach is not part of the Regulation's requirement."""
    q = load_questionnaire()
    d1 = q.question("D1")
    item = next(i for i in q.question("C2").items if i.id == "2a")
    for obj in (d1, item):
        assert "cra-kit" not in obj.text["en"] and "cra-kit" not in obj.text["tr"]
        assert "cra-kit" in obj.tool_note["en"] and "cra-kit" in obj.tool_note["tr"]
    review = (TESTS.parent / "docs" / "questionnaire-review.md").read_text()
    assert "cra-kit note (not from the Regulation)" in review
