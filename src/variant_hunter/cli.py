"""Command line entry point."""

from pathlib import Path
from typing import Annotated

import typer

from variant_hunter import __version__
from variant_hunter.config import Config, ConfigError, load_config
from variant_hunter.doctor import run_checks
from variant_hunter.log import setup_logging

app = typer.Typer(no_args_is_help=True, pretty_exceptions_show_locals=False)


def _version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback()
def main(
    ctx: typer.Context,
    config: Annotated[Path | None, typer.Option(help="Path to config.toml")] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    """Find, prove and patch variants of fixed path traversal bugs."""
    setup_logging(verbose)
    try:
        ctx.obj = load_config(config)
    except ConfigError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(2) from error


@app.command()
def doctor(ctx: typer.Context) -> None:
    """Check Python, Docker and Semgrep, and explain how to fix problems."""
    config: Config = ctx.obj
    checks = run_checks(config)
    for check in checks:
        typer.echo(f"{'ok  ' if check.ok else 'FAIL'}  {check.name}: {check.detail}")
        if check.fix:
            typer.echo(f"      {check.fix}")
    if not all(check.ok for check in checks):
        raise typer.Exit(1)
