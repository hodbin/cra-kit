"""Load and check the questionnaire (questionnaire.yaml, package data).

The checks here are structural. That every quote really occurs in the cited
official text is checked by the test suite against docs/reference/.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from importlib import resources

import yaml

from cra_kit.errors import CraKitError

TYPES = ("statement", "choice", "evidence", "evidence_checklist")
REQUIREMENT_SOURCES = ("cra", "ir")
SOURCES = (*REQUIREMENT_SOURCES, "guidance")
LANGS = ("en", "tr")
# Item-level "not applicable" needs a conditional in the cited text itself.
_CONDITIONAL = re.compile(r"\b(where applicable|where the|if the|where available)\b", re.I)


class QuestionnaireError(CraKitError):
    pass


@dataclass(frozen=True)
class Citation:
    source: str
    ref: str
    element: str
    quote: str


@dataclass
class Sub:
    """A checklist item or a choice option."""

    id: str
    text: dict[str, str]
    cite: list[Citation]
    see_also: list[Citation] = field(default_factory=list)
    not_applicable_allowed: bool = False
    tool_note: dict[str, str] | None = None  # cra-kit's own hint, not from the Regulation


@dataclass
class Question:
    id: str
    section: str
    type: str
    approved: bool
    text: dict[str, str]
    cite: list[Citation]
    see_also: list[Citation] = field(default_factory=list)
    items: list[Sub] = field(default_factory=list)
    options: list[Sub] = field(default_factory=list)
    multiple: bool = False
    not_applicable_basis: list[Citation] = field(default_factory=list)
    tool_note: dict[str, str] | None = None  # cra-kit's own hint, not from the Regulation

    @property
    def not_applicable_allowed(self) -> bool:
        return bool(self.not_applicable_basis)

    def item_allows_not_applicable(self, item: Sub) -> bool:
        return self.not_applicable_allowed or item.not_applicable_allowed


@dataclass
class Section:
    id: str
    title: dict[str, str]
    note: dict[str, str] | None
    questions: list[Question]


@dataclass
class Questionnaire:
    version: str
    sha256: str
    sections: list[Section]
    sources: dict[str, dict] = field(default_factory=dict)
    not_asked: dict[str, list[str]] = field(default_factory=dict)

    @property
    def questions(self) -> list[Question]:
        return [q for s in self.sections for q in s.questions]

    def question(self, qid: str) -> Question | None:
        return next((q for q in self.questions if q.id == qid), None)

    @property
    def unapproved(self) -> list[str]:
        return [q.id for q in self.questions if not q.approved]


def _fail(where: str, message: str) -> QuestionnaireError:
    return QuestionnaireError(f"questionnaire {where}: {message}")


def _text(raw, where: str) -> dict[str, str]:
    if not isinstance(raw, dict) or any(not str(raw.get(lang) or "").strip() for lang in LANGS):
        raise _fail(where, "text needs non-empty 'en' and 'tr'")
    return {lang: str(raw[lang]).strip() for lang in LANGS}


def _citations(raw, where: str, requirement: bool) -> list[Citation]:
    out = []
    for c in raw or []:
        if not all(isinstance(c.get(k), str) and c[k].strip() for k in Citation.__annotations__):
            raise _fail(where, "citation needs source, ref, element and quote")
        allowed = REQUIREMENT_SOURCES if requirement else SOURCES
        if c["source"] not in allowed:
            raise _fail(where, f"source {c['source']!r} not allowed here (guidance is see_also)")
        out.append(Citation(c["source"], c["ref"], str(c["element"]), c["quote"]))
    if requirement and not out:
        raise _fail(where, "needs at least one citation of the regulation")
    return out


def _subs(raw, where: str) -> list[Sub]:
    subs, seen = [], set()
    for s in raw or []:
        sid = str(s.get("id", ""))
        if not sid or sid in seen:
            raise _fail(where, f"missing or duplicate id {sid!r}")
        seen.add(sid)
        sub = Sub(
            id=sid,
            text=_text(s.get("text"), f"{where}/{sid}"),
            cite=_citations(s.get("cite"), f"{where}/{sid}", requirement=True),
            see_also=_citations(s.get("see_also"), f"{where}/{sid}", requirement=False),
            not_applicable_allowed=bool(s.get("not_applicable_allowed", False)),
            tool_note=_text(s["tool_note"], f"{where}/{sid}") if s.get("tool_note") else None,
        )
        if sub.not_applicable_allowed and not any(_CONDITIONAL.search(c.quote) for c in sub.cite):
            raise _fail(f"{where}/{sid}", "'not applicable' needs a conditional in the cited text")
        subs.append(sub)
    return subs


def parse(text: str) -> Questionnaire:
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or data.get("format") != "cra-kit-questionnaire":
        raise _fail("", "not a cra-kit questionnaire")
    if data.get("schema_version") != 0:
        raise _fail("", "schema_version must be 0")
    sections, ids = [], set()
    for s in data.get("sections", []):
        questions = []
        for q in s.get("questions", []):
            qid = str(q.get("id", ""))
            if not qid or qid in ids:
                raise _fail(qid, "missing or duplicate question id")
            ids.add(qid)
            qtype = q.get("type")
            if qtype not in TYPES:
                raise _fail(qid, f"type must be one of {', '.join(TYPES)}")
            na = q.get("not_applicable") or {}
            question = Question(
                id=qid,
                section=s["id"],
                type=qtype,
                approved=bool(q.get("approved", False)),
                text=_text(q.get("text"), qid),
                cite=_citations(q.get("cite"), qid, requirement=True),
                see_also=_citations(q.get("see_also"), qid, requirement=False),
                items=_subs(q.get("items"), qid),
                options=_subs(q.get("options"), qid),
                multiple=bool(q.get("multiple", False)),
                not_applicable_basis=_citations(na.get("basis"), qid, requirement=False),
                tool_note=_text(q["tool_note"], qid) if q.get("tool_note") else None,
            )
            if (qtype == "evidence_checklist") != bool(question.items):
                raise _fail(qid, "items are required for, and only for, evidence_checklist")
            if (qtype == "choice") != bool(question.options):
                raise _fail(qid, "options are required for, and only for, choice")
            if qtype in ("statement", "choice") and question.not_applicable_basis:
                raise _fail(qid, "'not applicable' is only for evidence questions")
            questions.append(question)
        sections.append(
            Section(
                id=s["id"],
                title=_text(s.get("title"), s["id"]),
                note=_text(s["note"], s["id"]) if s.get("note") else None,
                questions=questions,
            )
        )
    sources = data.get("sources") or {}
    if set(sources) != set(SOURCES):
        raise _fail("sources", f"must describe exactly {', '.join(SOURCES)}")
    return Questionnaire(
        version=str(data.get("version")),
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        sections=sections,
        sources=sources,
        not_asked={k: [str(i) for i in v] for k, v in (data.get("not_asked") or {}).items()},
    )


def load_questionnaire() -> Questionnaire:
    text = resources.files(__package__).joinpath("questionnaire.yaml").read_text("utf-8")
    return parse(text)
