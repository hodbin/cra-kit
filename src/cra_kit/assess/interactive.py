"""Interactive questionnaire. Resumable: answered questions are skipped and
the answers file is saved after every answer."""

from __future__ import annotations

from collections.abc import Callable

import typer

from cra_kit.assess.engine import EVIDENCE, NEEDS_REFERENCE, STATEMENT, cites_art13_4
from cra_kit.assess.questionnaire import Citation, Question, Questionnaire
from cra_kit.i18n import t


def _complete(question: Question, record: dict | None) -> bool:
    if not record:
        return False
    if question.type == "evidence_checklist":
        items = record.get("items") or {}
        return all(i.id in items for i in question.items)
    return "answer" in record


def _show_citations(cites: list[Citation]) -> None:
    for c in cites:
        typer.echo(f'  [{c.ref}] {t("official_text")}: "{c.quote}"')


def _menu(choices: list[tuple[str, str]], prompt: str) -> str:
    for n, (_, label) in enumerate(choices, 1):
        typer.echo(f"  {n}) {label}")
    while True:
        raw = typer.prompt(prompt).strip()
        if raw.isdigit() and 1 <= int(raw) <= len(choices):
            return choices[int(raw) - 1][0]
        typer.echo(t("invalid_choice"))


def _ask_evidence(na_allowed: bool, art13_4: bool = False) -> dict:
    states = [s for s in EVIDENCE if na_allowed or s != "not_applicable"]
    answer = _menu([(s, t(f"evidence_{s}")) for s in states], t("prompt_answer"))
    record: dict = {"answer": answer}
    if answer in NEEDS_REFERENCE:
        while True:
            refs = [r.strip() for r in typer.prompt(t("prompt_evidence")).split(",") if r.strip()]
            if refs:
                record["evidence"] = refs
                break
    if answer == "not_applicable":
        key = "prompt_justification_art13" if art13_4 else "prompt_justification"
        while not record.get("justification"):
            record["justification"] = typer.prompt(t(key)).strip()
    note = typer.prompt(t("prompt_note"), default="", show_default=False).strip()
    if note:
        record["note"] = note
    return record


def _ask_choice(question: Question, lang: str) -> list[str] | str:
    for n, option in enumerate(question.options, 1):
        typer.echo(f"  {n}) {option.text[lang]}  [{option.cite[0].ref}]")
    typer.echo(f"  0) {t('choice_none')}   ?) {t('choice_unsure')}")
    while True:
        raw = typer.prompt(t("prompt_choice_multi" if question.multiple else "prompt_choice"))
        raw = raw.strip()
        if raw == "0":
            return "none"
        if raw == "?":
            return "unsure"
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        valid = bool(parts) and all(
            p.isdigit() and 1 <= int(p) <= len(question.options) for p in parts
        )
        if valid and (question.multiple or len(parts) == 1):
            return [question.options[int(p) - 1].id for p in dict.fromkeys(parts)]
        typer.echo(t("invalid_choice"))


def run(q: Questionnaire, data: dict, save: Callable[[dict], None], lang: str) -> None:
    product = data.get("product") or {}
    if not product.get("name"):
        # The report checks that SBOM, lookup and assessment describe one product.
        data["product"] = {
            "name": typer.prompt(t("prompt_product_name")).strip(),
            "version": typer.prompt(t("prompt_product_version")).strip(),
        }
        save(data)
    answers = data.setdefault("answers", {})
    for section in q.sections:
        pending = [x for x in section.questions if not _complete(x, answers.get(x.id))]
        if not pending:
            continue
        typer.echo(f"\n== {section.title[lang]} ==")
        if section.note:
            typer.echo(section.note[lang])
        for question in pending:
            typer.echo(f"\n{question.id}  " + ", ".join(c.ref for c in question.cite))
            _show_citations(question.cite)
            label = f" ({t('translation_label')})" if lang != "en" else ""
            typer.echo(question.text[lang] + label)
            if question.tool_note:
                typer.echo(f"  ({t('tool_note_label')}: {question.tool_note[lang]})")
            if question.type == "statement":
                answer = _menu([(s, t(f"statement_{s}")) for s in STATEMENT], t("prompt_answer"))
                answers[question.id] = {"answer": answer}
            elif question.type == "choice":
                answers[question.id] = {"answer": _ask_choice(question, lang)}
            elif question.type == "evidence":
                answers[question.id] = _ask_evidence(
                    question.not_applicable_allowed, cites_art13_4(question)
                )
            else:
                record = answers.setdefault(question.id, {"items": {}})
                items = record.setdefault("items", {})
                for item in question.items:
                    if item.id in items:
                        continue
                    typer.echo(f"\n{question.id}/{item.id}  {item.text[lang]}")
                    _show_citations(item.cite)
                    if item.tool_note:
                        typer.echo(f"  ({t('tool_note_label')}: {item.tool_note[lang]})")
                    items[item.id] = _ask_evidence(
                        question.item_allows_not_applicable(item), cites_art13_4(question)
                    )
                    save(data)
            save(data)
