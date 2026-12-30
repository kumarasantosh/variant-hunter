"""Command line entry point."""

from pathlib import Path
from typing import Annotated

import typer

from variant_hunter import __version__
from variant_hunter.config import Config, ConfigError, load_config
from variant_hunter.doctor import run_checks
from variant_hunter.log import setup_logging
from variant_hunter.models import ProofPlan
from variant_hunter.prove import Verdict
from variant_hunter.prove import prove as run_proof
from variant_hunter.sandbox.docker import DockerSandbox, SandboxError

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


@app.command()
def setup(ctx: typer.Context) -> None:
    """Build the trusted sandbox image. Downloads Python and pinned build tools."""
    config: Config = ctx.obj
    try:
        DockerSandbox(config.sandbox).build_base()
    except SandboxError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    typer.echo(f"Built {config.sandbox.base_image}")


@app.command()
def cleanup(ctx: typer.Context) -> None:
    """Remove leftover containers and target images made by this tool."""
    config: Config = ctx.obj
    containers, images = DockerSandbox(config.sandbox).cleanup()
    typer.echo(f"Removed {containers} containers and {images} images")


@app.command()
def demo(
    ctx: typer.Context,
    source: Annotated[Path, typer.Argument(help="Folder with the package source")],
    plan: Annotated[Path, typer.Argument(help="Proof plan as JSON")],
) -> None:
    """Prove a local package with a proof plan you wrote, without using the database."""
    config: Config = ctx.obj
    sandbox = DockerSandbox(config.sandbox)
    proof = ProofPlan.model_validate_json(plan.read_text(encoding="utf-8"))
    try:
        image = sandbox.build_target(source)
        try:
            result = run_proof(sandbox, image, proof)
        finally:
            sandbox.remove_image(image)
    except SandboxError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(2) from error
    typer.echo(f"{result.verdict}: {result.reason}")
    for number, name in enumerate(result.containers, 1):
        typer.echo(f"  run {number}: container {name[:15]}")
    if result.verdict is not Verdict.PROVEN:
        raise typer.Exit(1)
