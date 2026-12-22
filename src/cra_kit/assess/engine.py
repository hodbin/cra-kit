"""Answers file -> assessment.

The assessment records what the manufacturer answered and which evidence
they referenced. It never concludes compliance (CLAUDE.md rule 2): it lists
which evidence exists and which does not ("gaps").
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import yaml

from cra_kit.assess.questionnaire import Question, Questionnaire
from cra_kit.errors import CraKitError
from cra_kit.i18n import t

STATEMENT = ("yes", "no", "unsure")
EVIDENCE = ("documented", "partial", "none", "not_applicable", "unknown")
NEEDS_REFERENCE = ("documented", "partial")
GAP = ("partial", "none", "unknown", "unanswered")
ANSWERS_FORMAT = "cra-kit-answers"


class AnswersError(CraKitError):
    pass


def empty_answers(q: Questionnaire) -> dict:
    return {
        "format": ANSWERS_FORMAT,
        "questionnaire_version": q.version,
        "questionnaire_sha256": q.sha256,
        "product": {"name": None, "version": None},
        "answers": {},
    }


def cites_art13_4(question: Question) -> bool:
    """Art. 13(4) requires a justification only where it is the cited basis (Annex I)."""
    return any(c.ref.startswith("Art. 13(4)") for c in question.not_applicable_basis)


def questionnaire_changed(q: Questionnaire, data: dict) -> bool:
    return data.get("questionnaire_sha256") not in (None, q.sha256)


def load_answers(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise AnswersError(t("error_yaml", path=path, detail=" ".join(str(exc).split()))) from exc
    if not isinstance(data, dict) or data.get("format") != ANSWERS_FORMAT:
        raise AnswersError(t("error_answers_format", path=path))
    if data.get("answers") is None:
        data["answers"] = {}
    if not isinstance(data["answers"], dict):
        raise AnswersError(t("error_answers_structure", path=path))
    product = data.get("product")
    if product is not None and not isinstance(product, dict):
        raise AnswersError(t("error_answers_structure", path=path))
    return data


def save_answers(path: Path, data: dict) -> None:
    text = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=100)
    path.write_text(text, encoding="utf-8")


def _check_evidence(
    record: dict, where: str, na_allowed: bool, errors: list[str], art13_4: bool = False
) -> None:
    answer = record.get("answer")
    if answer not in EVIDENCE:
        errors.append(t("error_answer_value", where=where, allowed=", ".join(EVIDENCE)))
        return
    if answer == "not_applicable":
        if not na_allowed:
            errors.append(t("error_na_not_allowed", where=where))
        elif not str(record.get("justification") or "").strip():
            key = "error_na_justification_art13" if art13_4 else "error_na_justification"
            errors.append(t(key, where=where))
    if answer in NEEDS_REFERENCE and not record.get("evidence"):
        errors.append(t("error_evidence_missing", where=where))


def validate(q: Questionnaire, data: dict) -> list[str]:
    errors = []
    answers = data.get("answers") or {}
    for qid, record in answers.items():
        question = q.question(str(qid))
        if question is None:
            errors.append(t("error_unknown_question", where=qid))
            continue
        if not isinstance(record, dict):
            errors.append(t("error_answer_value", where=qid, allowed="mapping"))
            continue
        if question.type == "statement" and record.get("answer") not in STATEMENT:
            errors.append(t("error_answer_value", where=qid, allowed=", ".join(STATEMENT)))
        elif question.type == "choice":
            value = record.get("answer")
            option_ids = {o.id for o in question.options}
            if value in ("none", "unsure"):
                pass
            elif not isinstance(value, list) or not value or not set(value) <= option_ids:
                allowed = ", ".join([*sorted(option_ids), "none", "unsure"])
                errors.append(t("error_answer_value", where=qid, allowed=allowed))
            elif not question.multiple and len(value) != 1:
                errors.append(t("error_single_choice", where=qid))
        elif question.type == "evidence":
            _check_evidence(
                record, qid, question.not_applicable_allowed, errors, cites_art13_4(question)
            )
        elif question.type == "evidence_checklist":
            items = record.get("items") or {}
            known = {i.id: i for i in question.items}
            for iid, item_record in items.items():
                item = known.get(str(iid))
                if item is None:
                    errors.append(t("error_unknown_question", where=f"{qid}/{iid}"))
                else:
                    na = question.item_allows_not_applicable(item)
                    _check_evidence(
                        item_record or {}, f"{qid}/{iid}", na, errors, cites_art13_4(question)
                    )
    return errors


def _evidence_entry(record: dict | None) -> dict:
    record = record or {}
    return {
        "answer": record.get("answer", "unanswered"),
        "evidence": list(record.get("evidence") or []),
        "justification": record.get("justification"),
        "note": record.get("note"),
    }


def _refs(cites) -> list[str]:
    return [c.ref for c in cites]


def _generated() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = datetime.fromtimestamp(int(epoch), tz=UTC) if epoch else datetime.now(tz=UTC)
    return when.replace(microsecond=0).isoformat()


def assess(q: Questionnaire, data: dict) -> dict:
    answers = data.get("answers") or {}
    entries, gaps = [], []
    counts = dict.fromkeys((*EVIDENCE, "unanswered"), 0)
    statements = {"answered": 0, "unanswered": 0}

    def count(state: str, qid: str, refs: list[str]) -> None:
        counts[state] += 1
        if state in GAP:
            gaps.append({"id": qid, "refs": refs, "state": state})

    for question in q.questions:
        record = answers.get(question.id) or {}
        entry = {
            "id": question.id,
            "section": question.section,
            "type": question.type,
            "refs": _refs(question.cite),
            "approved_wording": question.approved,
            "note": record.get("note"),
        }
        if question.type in ("statement", "choice"):
            value = record.get("answer")
            entry["answer"] = value if value is not None else "unanswered"
            statements["answered" if value is not None else "unanswered"] += 1
            if value is None:
                gaps.append({"id": question.id, "refs": entry["refs"], "state": "unanswered"})
        elif question.type == "evidence":
            entry.update(_evidence_entry(record))
            count(entry["answer"], question.id, entry["refs"])
        else:
            items = record.get("items") or {}
            entry["items"] = []
            for item in question.items:
                item_entry = {"id": item.id, "refs": _refs(item.cite)}
                item_entry.update(_evidence_entry(items.get(item.id)))
                entry["items"].append(item_entry)
                count(item_entry["answer"], f"{question.id}/{item.id}", item_entry["refs"])
        entries.append(entry)

    return {
        "format": "cra-kit-assessment",
        "format_version": 0,
        "generated": _generated(),
        "notice": {"en": t("assess_notice", lang="en"), "tr": t("assess_notice", lang="tr")},
        "questionnaire": {
            "version": q.version,
            "sha256": q.sha256,
            "wording_approved": not q.unapproved,
            "unapproved_questions": len(q.unapproved),
            "sources": q.sources,
        },
        "answers_given_for": {
            "questionnaire_version": data.get("questionnaire_version"),
            "questionnaire_sha256": data.get("questionnaire_sha256"),
            "questionnaire_changed_since": questionnaire_changed(q, data),
        },
        "product": data.get("product"),
        "summary": {"evidence": counts, "statements": statements, "gaps": len(gaps)},
        "answers": entries,
        "gaps": gaps,
    }
