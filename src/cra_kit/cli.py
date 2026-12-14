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
