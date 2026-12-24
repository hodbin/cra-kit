"""Command-line entry point."""

from __future__ import annotations

import functools
from pathlib import Path
from typing import Annotated

import typer

from cra_kit import __version__
from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.naming import file_stem

app = typer.Typer(help=t("app_help"), no_args_is_help=True, add_completion=False)


def user_errors(command):
    """Problems with the user's files end in one clear line and exit code 1."""

    @functools.wraps(command)
    def wrapper(*args, **kwargs):
        try:
            return command(*args, **kwargs)
        except CraKitError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=1) from exc
        except OSError as exc:
            typer.echo(t("error_file", detail=f"{exc.strerror}: {exc.filename}"), err=True)
            raise typer.Exit(code=1) from exc

    return wrapper


def _version(value: bool) -> None:
    if value:
        typer.echo(f"cra-kit {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    pass


@app.command(help=t("init_help"))
@user_errors
def init(
    project: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    name: Annotated[str | None, typer.Option("--name")] = None,
    product_version: Annotated[str | None, typer.Option("--product-version")] = None,
    manufacturer: Annotated[str | None, typer.Option("--manufacturer")] = None,
) -> None:
    import json

    from cra_kit.config import CONFIG_FILE
    from cra_kit.detect import project_type
    from cra_kit.detect.candidates import find_candidates
    from cra_kit.detect.manifest import MANIFEST_FILE, load_components
    from cra_kit.detect.sources import source_components

    kind = project_type(project)
    typer.echo(t("init_type_" + (kind or "unknown")))

    config = project / CONFIG_FILE
    if config.is_file():
        typer.echo(t("init_exists", path=config))
    else:
        values = {
            "name": name or typer.prompt(t("prompt_product_name")).strip(),
            "version": product_version or typer.prompt(t("prompt_product_version")).strip(),
            "manufacturer": manufacturer or typer.prompt(t("prompt_manufacturer")).strip(),
        }
        lines = ["product:"] + [
            f"  {k}: {json.dumps(v, ensure_ascii=False)}" for k, v in values.items()
        ]
        config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        typer.echo(t("init_written", path=config))

    detected = source_components(project, None)
    manifest = project / MANIFEST_FILE
    if manifest.is_file():
        typer.echo(t("init_exists", path=manifest))
        covered = [c.path for c in detected if c.path]
        covered += [c.path for c in load_components(project) if c.path]
        missing = find_candidates(project, covered)
        if missing:
            typer.echo(t("init_not_covered", paths=", ".join(missing)))
    else:
        candidates = find_candidates(project)
        lines = [t("init_manifest_header").rstrip(), "schema_version: 0"]
        if detected:
            lines.append(t("init_manifest_detected"))
            lines += [f"#   {c.name} {c.version or '?'} ({c.path})" for c in detected]
        lines.append("components:" if candidates else "components: []")
        for path in candidates:
            lines += [
                f"  - name: {json.dumps(Path(path).name)}",
                f"    path: {json.dumps(path)}",
                f"    comment: {json.dumps(t('init_candidate_comment'), ensure_ascii=False)}",
            ]
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        typer.echo(t("init_manifest_written", path=manifest, count=len(candidates)))
    if kind:
        typer.echo(t("init_next_" + kind))


@app.command(help=t("sbom_help"))
@user_errors
def sbom(
    project: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    build_dir: Annotated[Path | None, typer.Option("--build-dir")] = None,
    west_manifest: Annotated[Path | None, typer.Option("--west-manifest", dir_okay=False)] = None,
    sbom_format: Annotated[str, typer.Option("--format", help="spdx, cyclonedx")] = "spdx",
) -> None:
    from cra_kit.detect import detect_project
    from cra_kit.sbom.cyclonedx import write_cyclonedx_json
    from cra_kit.sbom.spdx import write_spdx_json

    if sbom_format not in ("spdx", "cyclonedx"):
        typer.echo(t("error_sbom_format", name=sbom_format), err=True)
        raise typer.Exit(code=1)

    detected = detect_project(project, build_dir=build_dir, west_manifest=west_manifest)
    for warning in detected.warnings:
        typer.echo(warning, err=True)
    stem = file_stem(detected.product.name, detected.product.version)
    if sbom_format == "cyclonedx":
        out = output or Path(f"{stem}.cdx.json")
        write_cyclonedx_json(detected, out)
    else:
        out = output or Path(f"{stem}.spdx.json")
        write_spdx_json(detected, out)
    typer.echo(t("sbom_written", path=out, count=len(detected.components)))


@app.command(help=t("vulns_help"))
@user_errors
def vulns(
    sbom: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    offline: Annotated[bool, typer.Option("--offline", help=t("vulns_offline_help"))] = False,
    cache_dir: Annotated[Path | None, typer.Option("--cache-dir")] = None,
    max_age: Annotated[float, typer.Option("--max-age", help=t("vulns_max_age_help"))] = 24.0,
    source: Annotated[list[str] | None, typer.Option("--source", help="nvd, osv, euvd")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help=t("vulns_dry_run_help"))] = False,
) -> None:
    import json

    from cra_kit.vulns import nvd
    from cra_kit.vulns.fetch import Fetcher, default_cache_dir
    from cra_kit.vulns.run import SOURCES, plan, run

    sources = tuple(source) if source else SOURCES
    unknown = set(sources) - set(SOURCES)
    if unknown:
        typer.echo(t("error_unknown_source", names=", ".join(sorted(unknown))), err=True)
        raise typer.Exit(code=1)
    if dry_run:
        planned = plan(sbom, sources)
        for key, host in (("nvd", nvd.HOST), ("osv", "api.osv.dev")):
            if key in sources:
                typer.echo(t(f"dry_run_{key}", host=host, count=len(planned[key])))
                for item in planned[key]:
                    typer.echo(f"  {item}")
        if "euvd" in sources:
            typer.echo(t("dry_run_euvd", host="euvdservices.enisa.europa.eu"))
        typer.echo(t("dry_run_not_sent", count=len(planned["not_sent"])))
        for name, reasons in planned["not_sent"]:
            text = "; ".join(t("reason_" + r.replace(":", "_").replace("-", "_")) for r in reasons)
            typer.echo(f"  {name}: {text}")
        typer.echo(t("dry_run_footer"))
        return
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
        if comp["status"] == "listed" and not comp["lookup_complete"]:
            label += " " + t("status_listed_incomplete")
        line = f"{comp['name']} {comp['version'] or '?'}: {label} [{counts}]"
        typer.echo(line + (f" ({reasons})" if reasons else ""))
    typer.echo(t("vulns_written", path=out, **report["summary"]))
    kev = report["summary"]["kev_listed"]
    typer.echo(t("vulns_kev_count", count=kev) if kev is not None else t("vulns_kev_not_checked"))
    if "nvd" in sources:
        typer.echo(nvd.NOTICE)


@app.command(help=t("assess_help"))
@user_errors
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


@app.command(help=t("triage_help"))
@user_errors
def triage(
    vulns: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    triage_path: Annotated[Path, typer.Option("--triage", "-t")] = Path("cra-triage.yaml"),
    sync: Annotated[bool, typer.Option("--sync/--no-sync", help=t("triage_sync_help"))] = True,
    vex: Annotated[Path | None, typer.Option("--vex", help=t("triage_vex_help"))] = None,
) -> None:
    import json

    from cra_kit.report.inputs import load_vulns
    from cra_kit.triage import file as triage_file
    from cra_kit.triage.openvex import to_openvex

    lookup = load_vulns(vulns)
    current = triage_file.load(triage_path) if triage_path.is_file() else triage_file.Triage()
    if sync:
        current = triage_file.sync(lookup, current)
        triage_file.save(triage_path, current)
    applied = triage_file.apply(lookup, current)
    typer.echo(t("triage_summary", path=triage_path, **applied.counts))
    if applied.stale:
        typer.echo(t("triage_stale", count=len(applied.stale)))
    if vex:
        document = to_openvex(lookup, current)
        vex.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        typer.echo(t("triage_vex_written", path=vex, count=len(document["statements"])))
    typer.echo(t("triage_notice"))


@app.command(help=t("report_help"))
@user_errors
def report(
    sbom: Annotated[Path | None, typer.Option("--sbom", exists=True, dir_okay=False)] = None,
    vulns: Annotated[Path | None, typer.Option("--vulns", exists=True, dir_okay=False)] = None,
    assessment: Annotated[
        Path | None, typer.Option("--assessment", exists=True, dir_okay=False)
    ] = None,
    triage_path: Annotated[
        Path | None, typer.Option("--triage", exists=True, dir_okay=False)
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
    inputs = load_inputs(sbom, vulns, assessment, triage_path)
    for key, params in inputs.warnings:
        typer.echo(t(key, **params), err=True)
    product = product_of(inputs)
    stem = file_stem(product.get("name"), product.get("version"))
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
