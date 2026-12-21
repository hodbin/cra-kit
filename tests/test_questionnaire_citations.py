"""Every citation in the questionnaire must be real (CLAUDE.md rule 1)."""

import re

import pytest
from reference_text import element_text, normalize

from cra_kit.assess.questionnaire import load_questionnaire

MIN_QUOTE = 12  # normalised characters; "8. Boot managers" is a whole Annex III point


def all_citations():
    q = load_questionnaire()
    for question in q.questions:
        for kind in ("cite", "see_also"):
            for c in getattr(question, kind):
                yield f"{question.id}:{kind}", c
        for c in question.not_applicable_basis:
            yield f"{question.id}:na-basis", c
        for sub in question.items + question.options:
            for kind in ("cite", "see_also"):
                for c in getattr(sub, kind):
                    yield f"{question.id}/{sub.id}:{kind}", c


CITATIONS = list(all_citations())


@pytest.mark.parametrize("where, citation", CITATIONS, ids=[w for w, _ in CITATIONS])
def test_quote_occurs_in_the_cited_element(where, citation):
    text = element_text(citation.source, citation.element)
    assert text is not None, f"{where}: no element {citation.element} in {citation.source}"
    quote = normalize(citation.quote)
    assert len(quote) >= MIN_QUOTE, f"{where}: quote too short to anchor"
    assert quote in text, f"{where}: quote not found in {citation.source} {citation.element}"


def test_guidance_is_never_the_requirement():
    for where, citation in CITATIONS:
        if citation.source == "guidance":
            assert where.endswith(":see_also"), where


ANNEX_I_POINTS = [f"Annex I, Part I(2)({c})" for c in "abcdefghijklm"] + [
    "Annex I, Part I(1)",
    *(f"Annex I, Part II({n})" for n in range(1, 9)),
]


@pytest.mark.parametrize("ref", ANNEX_I_POINTS)
def test_every_annex_i_point_is_asked(ref):
    """The questionnaire's own 'do not hide': no Annex I point may be left out silently."""
    cited = {c.ref for w, c in CITATIONS if w.endswith(":cite")}
    assert ref in cited


def test_annex_ii_and_vii_points_are_all_asked():
    cited = {c.ref for w, c in CITATIONS if w.endswith(":cite")}
    for n in [
        "1",
        "2",
        "3",
        "4",
        "5",
        "6",
        "7",
        "8(a)",
        "8(b)",
        "8(c)",
        "8(d)",
        "8(e)",
        "8(f)",
        "9",
    ]:
        assert f"Annex II, {n}" in cited
    for n in ["1(a)", "1(b)", "1(c)", "1(d)", "2(a)", "2(b)", "2(c)", "3", "4", "5", "6", "7", "8"]:
        assert f"Annex VII, {n}" in cited


def test_annex_iii_and_iv_categories_are_all_offered():
    cited = {c.ref for w, c in CITATIONS}
    assert sum(1 for r in cited if re.match(r"Annex III, Class I, \d+$", r)) == 19
    assert sum(1 for r in cited if re.match(r"Annex III, Class II, \d+$", r)) == 4
    assert sum(1 for r in cited if re.match(r"Annex IV, \d+$", r)) == 3
