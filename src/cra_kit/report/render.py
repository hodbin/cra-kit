"""Build the report content and render it as Markdown, HTML and PDF.

All wording comes from the i18n catalogs (keys `r_*`), so the Turkish and
English reports have the same structure. Requirement citations come from
the questionnaire (already checked against the official texts), never from
the templates.
"""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime
from importlib import resources

from jinja2 import Environment, FunctionLoader, StrictUndefined
from markupsafe import Markup, escape

from cra_kit import __version__
from cra_kit.assess.questionnaire import Questionnaire, load_questionnaire
from cra_kit.i18n import t
from cra_kit.report.attribution import osv_attribution, osv_record_ids
from cra_kit.report.inputs import Inputs, product_of, sbom_components
from cra_kit.vulns.nvd import NOTICE as NVD_NOTICE

LANGS = ("en", "tr")
_TR_REF = [
    ("Implementing Regulation (EU) 2025/2392", "(AB) 2025/2392 sayılı Uygulama Tüzüğü"),
    ("Art. ", "Madde "),
    ("Annex ", "Ek "),
    ("Part ", "Bölüm "),
    ("Class ", "Sınıf "),
    ("points ", "paragraflar "),
    ("point ", "paragraf "),
]


def ref(text: str, lang: str) -> str:
    if lang == "tr":
        for en, tr in _TR_REF:
            text = text.replace(en, tr)
    return text


def refs(items, lang: str) -> str:
    return "; ".join(ref(r, lang) for r in items)


def _generated() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = datetime.fromtimestamp(int(epoch), tz=UTC) if epoch else datetime.now(tz=UTC)
    return when.replace(microsecond=0).isoformat()


def _labels(lang: str) -> dict[str, str]:
    from cra_kit.i18n import _catalog

    return {k: v for k, v in _catalog(lang).items() if k.startswith("r_")}


def _state(answer: str, lang: str) -> str:
    return t(f"r_state_{answer}", lang=lang)


def _cvss_label(cvss: list[dict]) -> str:
    order = {"V40": "4.0", "V31": "3.1", "V30": "3.0", "V2": "2.0"}
    for kind in order:
        for c in cvss:
            if (
                c.get("source") == "nvd"
                and c.get("type") == kind
                and c.get("base_score") is not None
            ):
                return f"{c['base_score']} (CVSS {order[kind]}, NVD)"
    for c in cvss:
        if c.get("vector"):
            return f"{c['vector']} (OSV)"
    return "–"


def _question_index(q: Questionnaire) -> dict:
    index = {}
    for question in q.questions:
        index[question.id] = question
    return index


def _answer_rows(q: Questionnaire, assessment: dict, lang: str) -> tuple[list, list, list]:
    """(statement rows, evidence sections, gap rows)."""
    index = _question_index(q)
    sections = {s.id: s for s in q.sections}
    statements, evidence, gaps = [], {}, []
    for entry in assessment.get("answers", []):
        question = index.get(entry["id"])
        text = question.text[lang] if question else entry["id"]
        if entry["type"] in ("statement", "choice"):
            value = entry.get("answer")
            if isinstance(value, list):
                options = {o.id: o.text[lang] for o in question.options} if question else {}
                shown = ", ".join(options.get(v, v) for v in value)
            elif value in ("yes", "no", "unsure"):
                shown = t(f"statement_{value}", lang=lang)
            elif value == "none":
                shown = t("choice_none", lang=lang)
            else:
                shown = _state("unanswered", lang)
            statements.append(
                {
                    "id": entry["id"],
                    "section": entry["section"],
                    "refs": refs(entry["refs"], lang),
                    "text": text,
                    "answer": shown,
                    "note": entry.get("note") or "",
                }
            )
            continue
        group = evidence.setdefault(
            entry["section"],
            {
                "title": sections[entry["section"]].title[lang]
                if entry["section"] in sections
                else entry["section"],
                "rows": [],
            },
        )
        units = [(entry["id"], entry, text)]
        if entry["type"] == "evidence_checklist":
            items = {i.id: i for i in question.items} if question else {}
            units = [
                (
                    f"{entry['id']}/{item['id']}",
                    item,
                    items[item["id"]].text[lang] if item["id"] in items else item["id"],
                )
                for item in entry.get("items", [])
            ]
        for uid, unit, utext in units:
            row = {
                "id": uid,
                "refs": refs(unit["refs"], lang),
                "text": utext,
                "state": _state(unit["answer"], lang),
                "answer": unit["answer"],
                "evidence": ", ".join(unit.get("evidence") or []),
                "comment": "; ".join(x for x in (unit.get("justification"), unit.get("note")) if x),
            }
            group["rows"].append(row)
            if unit["answer"] in ("partial", "none", "unknown", "unanswered"):
                gaps.append(row)
    for row in statements:
        if row["answer"] == _state("unanswered", lang):
            gaps.append({**row, "state": row["answer"], "evidence": "", "comment": ""})
    return statements, list(evidence.values()), gaps


def euvd_status(vulns: dict) -> str | None:
    """None when the EUVD dumps were read; otherwise why not."""
    result = vulns.get("sources", {}).get("euvd", {}).get("result")
    if result is None:
        return "not-requested"
    return None if result.get("status") == "ok" else result.get("status")


def _decision_cells(decision: dict | None, lang: str) -> tuple[str, str]:
    """(assessment label, the manufacturer's own words) for one record."""
    if decision is None or decision["status"] == "not_assessed":
        return t("r_triage_not_assessed", lang=lang), ""
    label = t("r_triage_stated", lang=lang, status=t(f"r_vex_{decision['status']}", lang=lang))
    if decision.get("justification"):
        label += f" ({t('r_vexj_' + decision['justification'], lang=lang)})"
    words = [
        decision.get(k)
        for k in ("impact_statement", "action_statement", "status_notes")
        if decision.get(k)
    ]
    who = " ".join(str(x) for x in (decision.get("decided_by"), decision.get("decided_on")) if x)
    if who:
        words.append(f"[{who}]")
    return label, " ".join(words)


def _vuln_rows(vulns: dict, lang: str, applied=None) -> tuple[list, list, list]:
    """(per-component rows, record rows, OSV attributions)."""
    components, records, credits = [], [], {}
    unchecked = t("r_not_checked", lang=lang) if euvd_status(vulns) else None
    for c in vulns.get("components", []):
        reasons = "; ".join(
            t("reason_" + r.replace(":", "_").replace("-", "_"), lang=lang) for r in c["reasons"]
        )
        per_source = ", ".join(
            f"{name.upper()}: "
            + (
                str(r["count"])
                if r["status"] == "ok"
                else t("source_status_" + r["status"].replace("-", "_"), lang=lang)
            )
            for name, r in c["sources"].items()
        )
        status = t("status_" + c["status"].replace("-", "_"), lang=lang, count=len(c["findings"]))
        if c["status"] == "listed" and not c.get("lookup_complete", True):
            status += " " + t("status_listed_incomplete", lang=lang)
        components.append(
            {
                "name": c["name"],
                "version": c.get("version") or "?",
                "status": status,
                "sources": per_source,
                "reasons": reasons,
                "count": len(c["findings"]),
            }
        )
        for f in c["findings"]:
            kev = f.get("kev")
            decision = applied.decision(c["name"], f["id"]) if applied else None
            assessment, words = _decision_cells(decision, lang)
            records.append(
                {
                    "assessment": assessment,
                    "words": words,
                    "component": c["name"],
                    "id": f["id"],
                    "published": (f.get("published") or "")[:10],
                    "cvss": _cvss_label(f.get("cvss", [])),
                    "sources": ", ".join(s.upper() for s in f.get("sources", [])),
                    "euvd": unchecked or f.get("euvd_id") or "–",
                    "kev": unchecked
                    or (", ".join(kev["sources"]) if kev else t("r_no", lang=lang)),
                    "url": (f.get("urls") or [""])[0],
                }
            )
            for record_id in osv_record_ids(f):
                a = osv_attribution(record_id)
                key = record_id.split("-", 1)[0]
                credits[key] = {
                    "prefix": key,
                    "database": a["database"] if a else t("r_osv_unknown_db", lang=lang),
                    "licence": a["licence"] if a else t("r_osv_unknown_licence", lang=lang),
                    "licence_url": a["licence_url"] if a else "",
                }
    return components, records, sorted(credits.values(), key=lambda c: c["prefix"])


def _citation(q: Questionnaire, qid: str, item: str | None, lang: str) -> dict:
    question = q.question(qid)
    cites = question.cite
    if item:
        cites = next(i for i in question.items if i.id == item).cite
    return {
        "refs": refs([c.ref for c in cites], lang),
        "quotes": [(ref(c.ref, lang), c.quote) for c in cites],
    }


def build_context(inputs: Inputs, lang: str) -> dict:
    q = load_questionnaire()
    product = product_of(inputs)
    ctx: dict = {
        "L": _labels(lang),
        "lang": lang,
        "product": product,
        "generated": _generated(),
        "version": __version__,
        "nvd_notice": NVD_NOTICE,
        "warnings": [t(k, lang=lang, **p) for k, p in inputs.warnings],
        "files": [
            {"kind": t(f"r_kind_{f.kind}", lang=lang), "name": f.path.name, "sha256": f.sha256}
            for f in inputs.files
        ],
        "sbom_cite": _citation(q, "D1", None, lang),
        "vulns_cite": _citation(q, "C2", "2a", lang),
        "not_asked": [
            ref(f"Art. {int(i.split('.')[0])}({int(i.split('.')[1])})", lang)
            for i in q.not_asked.get("cra", [])
        ],
        "sources": [
            {"title": s["title"], "file": s["file"], "sha256": s["sha256"]}
            for s in q.sources.values()
        ],
    }
    if inputs.assessment:
        a = inputs.assessment.data
        statements, evidence, gaps = _answer_rows(q, a, lang)
        ctx["assessment"] = {
            "summary": a["summary"],
            "statements": statements,
            "evidence": evidence,
            "gaps": gaps,
            "draft": not a["questionnaire"]["wording_approved"],
            "unapproved": a["questionnaire"]["unapproved_questions"],
            "q_version": a["questionnaire"]["version"],
        }
        quotes = {}
        for question in q.questions:
            for c in [*question.cite, *(c for s in question.items for c in s.cite)]:
                quotes.setdefault(ref(c.ref, lang), c.quote)
        ctx["quotes"] = sorted(quotes.items(), key=lambda kv: _natural(kv[0]))
    else:
        ctx["assessment"] = None
        ctx["quotes"] = []
    ctx["components"] = sbom_components(inputs.sbom.data) if inputs.sbom else None
    if inputs.vulns:
        applied = None
        ctx["triage"] = None
        if inputs.triage is not None:
            from cra_kit.triage import file as triage_file

            applied = triage_file.apply(inputs.vulns.data, inputs.triage)
            stale = []
            for d in applied.stale:
                label, words = _decision_cells(d, lang)
                stale.append(
                    {
                        "component": d["component"],
                        "id": d["id"],
                        "assessment": label,
                        "words": words,
                    }
                )
            ctx["triage"] = {
                "summary": t("r_triage_summary", lang=lang, **applied.counts),
                "stale": stale,
            }
        comps, records, credits = _vuln_rows(inputs.vulns.data, lang, applied)
        ctx["vulns"] = {
            "summary": inputs.vulns.data["summary"],
            "components": comps,
            "records": records,
            "osv_credits": credits,
        }
    else:
        ctx["vulns"] = None
        ctx["triage"] = None

    banners = [
        {"heading": t("r_notice_heading", lang=lang), "text": t("r_notice_legal", lang=lang)}
    ]
    if ctx["assessment"] and ctx["assessment"]["draft"]:
        banners.append(
            {
                "heading": t("r_draft_heading", lang=lang),
                "text": t(
                    "r_draft_text",
                    lang=lang,
                    count=ctx["assessment"]["unapproved"],
                    version=ctx["assessment"]["q_version"],
                ),
            }
        )
    banners += [{"heading": t("r_warning", lang=lang), "text": w} for w in ctx["warnings"]]
    if ctx["vulns"]:
        banners.append({"heading": "NVD", "text": NVD_NOTICE})
    ctx["banners"] = banners
    present = {f.kind for f in inputs.files}
    ctx["missing"] = [
        t(f"r_kind_{k}", lang=lang)
        for k in ("sbom", "vulns", "assessment", "triage")
        if k not in present
    ]
    ctx["states"] = [
        (k, _state(k, lang))
        for k in ("documented", "partial", "none", "not_applicable", "unknown", "unanswered")
    ]
    ctx["vulns_summary"] = ""
    ctx["euvd_note"] = ""
    ctx["vulns_data_date"] = ""
    if inputs.vulns:
        summary = inputs.vulns.data["summary"]
        kev = (
            t("r_kev_count", lang=lang, count=summary["kev_listed"])
            if summary.get("kev_listed") is not None
            else t("r_kev_not_checked", lang=lang)
        )
        ctx["vulns_summary"] = t("r_vulns_summary", lang=lang, **summary) + " " + kev
        dates = sorted(
            r["fetched_at"][:10]
            for c in inputs.vulns.data["components"]
            for r in c["sources"].values()
            if r.get("fetched_at")
        )
        # The lookup may have run offline on cached answers: say how old the data is.
        ctx["vulns_data_date"] = (
            t(
                "r_vulns_data_date",
                lang=lang,
                first=dates[0],
                last=dates[-1],
                run=inputs.vulns.data["generated"][:10],
            )
            if dates
            else t("r_vulns_no_data", lang=lang)
        )
        reason = euvd_status(inputs.vulns.data)
        if reason:
            why = t("r_euvd_reason_" + reason.replace("-", "_"), lang=lang)
            ctx["euvd_note"] = t("r_euvd_not_checked_note", lang=lang, reason=why)
    return ctx


def _natural(text: str):
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", text)]


def md_cell(value) -> str:
    """Keep user text from breaking a Markdown table or injecting HTML."""
    text = str(value if value is not None else "")
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("|", "\\|")
    return re.sub(r"\r?\n", "<br>", text).strip()


def html_lines(value) -> Markup:
    return Markup("<br>").join(escape(str(value or "")).split("\n"))


def _template(name: str) -> str:
    return resources.files(__package__).joinpath("templates", name).read_text("utf-8")


def _env(autoescape: bool) -> Environment:
    env = Environment(
        loader=FunctionLoader(_template),
        autoescape=autoescape,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters["cell"] = md_cell
    env.filters["lines"] = html_lines
    return env


def render_markdown(ctx: dict) -> str:
    text = _env(False).get_template("report.md.j2").render(**ctx)
    return re.sub(r"\n{3,}", "\n\n", text)


def render_html(ctx: dict) -> str:
    return _env(True).get_template("report.html.j2").render(**ctx)


def _no_fetch(url: str, *args, **kwargs):
    """Rendering must not touch the network or the file system."""
    if url.startswith("data:"):
        from weasyprint.urls import default_url_fetcher

        return default_url_fetcher(url)
    raise ValueError(f"cra-kit does not fetch resources while rendering: {url}")


def render_pdf(html: str, path) -> None:
    from weasyprint import HTML  # optional dependency: cra-kit[pdf]

    HTML(string=html, url_fetcher=_no_fetch).write_pdf(str(path))
