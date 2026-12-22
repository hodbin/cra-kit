"""Every citation in the questionnaire must be real and must sit exactly
where its label says (CLAUDE.md rule 1)."""

import re

import pytest
from reference_text import cited_text, element_ids, normalize

from cra_kit.assess.questionnaire import load_questionnaire

MIN_QUOTE = 12  # normalised characters; "8. Boot managers" is a whole Annex III point
Q = load_questionnaire()


def all_citations():
    for question in Q.questions:
        for kind in ("cite", "see_also"):
            for c in getattr(question, kind):
                yield f"{question.id}:{kind}", question, c
        for c in question.not_applicable_basis:
            yield f"{question.id}:na-basis", question, c
        for sub in question.items + question.options:
            for kind in ("cite", "see_also"):
                for c in getattr(sub, kind):
                    yield f"{question.id}/{sub.id}:{kind}", question, c


CITATIONS = list(all_citations())


@pytest.mark.parametrize("where, question, citation", CITATIONS, ids=[w for w, *_ in CITATIONS])
def test_quote_sits_where_the_label_says(where, question, citation):
    text = cited_text(citation)
    assert text is not None, f"{where}: '{citation.ref}' does not resolve with {citation.element}"
    quote = normalize(citation.quote)
    assert len(quote) >= MIN_QUOTE, f"{where}: quote too short to anchor"
    assert quote in text, f"{where}: quote not in {citation.ref}"


def test_guidance_is_never_the_requirement():
    for where, _, citation in CITATIONS:
        if citation.source == "guidance":
            assert where.endswith(":see_also"), where


CITED = {c.ref for w, _, c in CITATIONS if w.endswith(":cite")}


@pytest.mark.parametrize(
    "ref",
    [f"Annex I, Part I(2)({c})" for c in "abcdefghijklm"]
    + ["Annex I, Part I(1)"]
    + [f"Annex I, Part II({n})" for n in range(1, 9)]
    + [f"Annex II, {n}" for n in ["1", "2", "3", "4", "5", "6", "7", "9"]]
    + [f"Annex II, 8({c})" for c in "abcdef"]
    + [f"Annex VII, {n}" for n in ["1(a)", "1(b)", "1(c)", "1(d)", "2(a)", "2(b)", "2(c)"]]
    + [f"Annex VII, {n}" for n in range(3, 9)],
)
def test_every_annex_point_is_asked(ref):
    """The questionnaire's own 'do not hide': no point may be left out silently."""
    assert ref in CITED


def test_annex_iii_and_iv_categories_are_all_offered():
    refs = {c.ref for _, _, c in CITATIONS}
    assert sum(1 for r in refs if re.fullmatch(r"Annex III, Class I, \d+", r)) == 19
    assert sum(1 for r in refs if re.fullmatch(r"Annex III, Class II, \d+", r)) == 4
    assert sum(1 for r in refs if re.fullmatch(r"Annex IV, \d+", r)) == 3


@pytest.mark.parametrize("article", [13, 14])
def test_article_paragraphs_are_cited_or_listed_as_not_asked(article):
    ids = sorted(i for i in element_ids("cra") if re.fullmatch(rf"{article:03d}\.\d{{3}}", i))
    cited = set()
    for _, _, c in CITATIONS:
        m = re.search(rf"Art\. {article}\((\d+)\)(?:-\((\d+)\))?", c.ref)
        if m:
            last = int(m.group(2) or m.group(1))
            cited |= {f"{article:03d}.{p:03d}" for p in range(int(m.group(1)), last + 1)}
    listed = set(Q.not_asked.get("cra", []))
    assert listed.isdisjoint(cited)
    assert [i for i in ids if i not in cited and i not in listed] == []


DURATION = re.compile(r"\b(\d+)\s*(hours?|days?|years?|months?)\b", re.I)


@pytest.mark.parametrize("question", Q.questions, ids=[q.id for q in Q.questions])
def test_numbers_in_question_text_come_from_the_quotes(question):
    quotes = " ".join(c.quote for c in question.cite)
    for number, unit in DURATION.findall(question.text["en"]):
        assert re.search(rf"\b{number}\s*{unit[:3]}", quotes, re.I), f"{number} {unit}"
    for sub in [question, *question.items, *question.options]:
        assert re.findall(r"\d+", sub.text["en"]) == re.findall(r"\d+", sub.text["tr"]), sub.id


def test_turkish_text_uses_ek_and_bolum():
    """The user's terminology: 'Ek' for Annex and 'Bölüm' for Part in Turkish."""
    texts = [s.title["tr"] for s in Q.sections] + [s.note["tr"] for s in Q.sections if s.note]
    for question in Q.questions:
        texts.append(question.text["tr"])
        texts += [sub.text["tr"] for sub in question.items + question.options]
    offending = [t for t in texts if re.search(r"\bAnnex\b|\bPart\b", t)]
    assert offending == []


def test_english_text_never_uses_the_turkish_terms():
    texts = [s.title["en"] for s in Q.sections] + [s.note["en"] for s in Q.sections if s.note]
    for question in Q.questions:
        texts.append(question.text["en"])
        texts += [sub.text["en"] for sub in question.items + question.options]
    assert [t for t in texts if re.search(r"\bEk\b|Bölüm|Sınıf", t)] == []
