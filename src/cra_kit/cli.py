"""Command-line entry point."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from cra_kit import __version__
from cra_kit.errors import CraKitError
from cra_kit.i18n import t

app = typer.Typer(help=t("app_help"), no_args_is_help=True, add_completion=False)


def _version(value: bool) -> None:
    if value:
        typer.echo(f"cra-kit {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    pass


@app.command(help=t("sbom_help"))
def sbom(
    project: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    build_dir: Annotated[Path | None, typer.Option("--build-dir")] = None,
    west_manifest: Annotated[Path | None, typer.Option("--west-manifest", dir_okay=False)] = None,
) -> None:
    from cra_kit.detect import detect_project
    from cra_kit.sbom.spdx import write_spdx_json

    try:
        detected = detect_project(project, build_dir=build_dir, west_manifest=west_manifest)
    except CraKitError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    for warning in detected.warnings:
        typer.echo(warning, err=True)
    out = output or Path(f"{detected.product.name}-{detected.product.version}.spdx.json")
    write_spdx_json(detected, out)
    typer.echo(t("sbom_written", path=out, count=len(detected.components)))


@app.command(help=t("vulns_help"))
def vulns(
    sbom: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    offline: Annotated[bool, typer.Option("--offline", help=t("vulns_offline_help"))] = False,
    cache_dir: Annotated[Path | None, typer.Option("--cache-dir")] = None,
    max_age: Annotated[float, typer.Option("--max-age", help=t("vulns_max_age_help"))] = 24.0,
    source: Annotated[list[str] | None, typer.Option("--source", help="nvd, osv, euvd")] = None,
) -> None:
    import json

    from cra_kit.vulns import nvd
    from cra_kit.vulns.fetch import Fetcher, default_cache_dir
    from cra_kit.vulns.run import SOURCES, run

    sources = tuple(source) if source else SOURCES
    unknown = set(sources) - set(SOURCES)
    if unknown:
        typer.echo(t("error_unknown_source", names=", ".join(sorted(unknown))), err=True)
        raise typer.Exit(code=1)
    fetcher = Fetcher(
        cache_dir or default_cache_dir(),
        offline=offline,
        max_age_hours=max_age,
        min_interval={nvd.HOST: nvd.min_interval()},
    )
    report = run(sbom, fetcher, sources)
    out = output or sbom.with_name(sbom.name.removesuffix(".spdx.json") + ".vulns.json")
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    for comp in report["components"]:
        counts = ", ".join(
            f"{name}: "
            + (
                str(r["count"])
                if r["status"] == "ok"
                else t("source_status_" + r["status"].replace("-", "_"))
            )
            for name, r in comp["sources"].items()
        )
        reasons = "; ".join(
            t("reason_" + r.replace(":", "_").replace("-", "_")) for r in comp["reasons"]
        )
        label = t("status_" + comp["status"].replace("-", "_"), count=len(comp["findings"]))
        line = f"{comp['name']} {comp['version'] or '?'}: {label} [{counts}]"
        typer.echo(line + (f" ({reasons})" if reasons else ""))
    typer.echo(t("vulns_written", path=out, **report["summary"]))
    kev = report["summary"]["kev_listed"]
    typer.echo(t("vulns_kev_count", count=kev) if kev is not None else t("vulns_kev_not_checked"))
    if "nvd" in sources:
        typer.echo(nvd.NOTICE)


@app.command(help=t("assess_help"))
def assess(
    answers: Annotated[Path, typer.Option("--answers", "-a")] = Path("cra-kit-answers.yaml"),
    interactive: Annotated[bool, typer.Option("--interactive", "-i")] = False,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    import json

    from cra_kit.assess import engine
    from cra_kit.assess import interactive as dialog
    from cra_kit.assess.questionnaire import load_questionnaire
    from cra_kit.i18n import current_language

    questionnaire = load_questionnaire()
    if questionnaire.unapproved:
        typer.echo(t("assess_draft_banner", count=len(questionnaire.unapproved)), err=True)
    try:
        if interactive:
            data = (
                engine.load_answers(answers)
                if answers.is_file()
                else engine.empty_answers(questionnaire)
            )
            dialog.run(
                questionnaire,
                data,
                lambda d: engine.save_answers(answers, d),
                current_language(),
            )
            engine.save_answers(answers, data)
        elif not answers.is_file():
            raise engine.AnswersError(t("error_answers_missing", path=answers))
        data = engine.load_answers(answers)
    except CraKitError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    if engine.questionnaire_changed(questionnaire, data):
        typer.echo(
            t("warn_questionnaire_changed", version=data.get("questionnaire_version")), err=True
        )
    errors = engine.validate(questionnaire, data)
    if errors:
        for error in errors:
            typer.echo(error, err=True)
        raise typer.Exit(code=1)
    report = engine.assess(questionnaire, data)
    out = output or answers.with_name(answers.stem + ".assessment.json")
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    typer.echo(
        t(
            "assess_written",
            path=out,
            gaps=report["summary"]["gaps"],
            **report["summary"]["evidence"],
        )
    )
    typer.echo(report["notice"][current_language()])


@app.command(help=t("report_help"))
def report(
    sbom: Annotated[Path | None, typer.Option("--sbom", exists=True, dir_okay=False)] = None,
    vulns: Annotated[Path | None, typer.Option("--vulns", exists=True, dir_okay=False)] = None,
    assessment: Annotated[
        Path | None, typer.Option("--assessment", exists=True, dir_okay=False)
    ] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("."),
    pdf: Annotated[bool, typer.Option("--pdf")] = False,
) -> None:
    from cra_kit.report import render
    from cra_kit.report.inputs import load_inputs, product_of

    if pdf:
        try:
            import weasyprint  # noqa: F401
        except ImportError as exc:
            typer.echo(t("error_pdf_missing"), err=True)
            raise typer.Exit(code=1) from exc
    try:
        inputs = load_inputs(sbom, vulns, assessment)
    except CraKitError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    for key, params in inputs.warnings:
        typer.echo(t(key, **params), err=True)
    product = product_of(inputs)
    stem = "-".join(x for x in (product.get("name"), product.get("version")) if x) or "cra-kit"
    output_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for lang in render.LANGS:
        ctx = render.build_context(inputs, lang)
        md = output_dir / f"{stem}-report.{lang}.md"
        md.write_text(render.render_markdown(ctx), encoding="utf-8")
        html_text = render.render_html(ctx)
        html = output_dir / f"{stem}-report.{lang}.html"
        html.write_text(html_text, encoding="utf-8")
        written += [md, html]
        if pdf:
            pdf_path = output_dir / f"{stem}-report.{lang}.pdf"
            render.render_pdf(html_text, pdf_path)
            written.append(pdf_path)
    typer.echo(t("report_written", files=", ".join(p.name for p in written)))
    typer.echo(t("r_notice_heading") + " " + t("r_notice_legal"))
