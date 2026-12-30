"""Command line entry point."""

import sqlite3
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Annotated

import typer

from variant_hunter import (
    __version__,
    corpus,
    evaluate,
    patches,
    proofs,
    report,
    review,
    scan,
    triage,
    wheels,
)
from variant_hunter.callers import load_units
from variant_hunter.config import Config, ConfigError, load_config
from variant_hunter.db import connect
from variant_hunter.doctor import run_checks
from variant_hunter.http import Client, FetchError
from variant_hunter.ingest import ingest as run_ingest
from variant_hunter.learn import learn_one, learnable, require_dev, safe_code
from variant_hunter.learn import save as save_rule
from variant_hunter.llm import LLM, BudgetExceeded, LLMError, NeedsAnswer, make_llm
from variant_hunter.log import setup_logging
from variant_hunter.models import ProofPlan
from variant_hunter.prove import ProofResult, Verdict
from variant_hunter.prove import prove as run_proof
from variant_hunter.sandbox.docker import DockerSandbox, SandboxError
from variant_hunter.semgrep import SemgrepError

MANIFEST = Path("benchmark/manifest.json")

app = typer.Typer(no_args_is_help=True, pretty_exceptions_show_locals=False)
corpus_app = typer.Typer(no_args_is_help=True, help="Manage the packages to scan")
app.add_typer(corpus_app, name="corpus")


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


@app.command()
def ingest(
    ctx: typer.Context,
    limit: Annotated[int, typer.Option(min=1, max=2000)] = 100,
    cutoff: Annotated[str, typer.Option(help="First publish date that is held out")] = "2026-11-01",
) -> None:
    """Download advisories and the code before and after each fix."""
    config: Config = ctx.obj
    client = Client(config.data_dir / "cache")
    conn = connect(config.db_path)
    try:
        counts = run_ingest(conn, client, config.data_dir / "advisories", MANIFEST, limit, cutoff)
    except (FetchError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    finally:
        conn.close()
    for name, count in counts.most_common():
        typer.echo(f"{count:4}  {name}")


def _llm(config: Config, calls: int, yes: bool) -> LLM:
    """Build the model client. A paid provider needs a clear yes before the first call."""
    try:
        llm = make_llm(config)
    except LLMError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(2) from error
    if config.llm.provider == "claude" and not yes:
        most = min(
            llm.cost(20_000, config.llm.max_output_tokens) * calls, config.llm.run_budget_usd
        )
        typer.echo(f"Up to {calls} calls to {config.llm.model}, about ${most:.2f} at most.")
        typer.confirm("Make these paid calls?", abort=True)
    return llm


@app.command()
def learn(
    ctx: typer.Context,
    advisory: Annotated[str | None, typer.Argument(help="GHSA id. Omit for all")] = None,
    redo: Annotated[bool, typer.Option("--redo", help="Check finished advisories again")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Approve paid API calls")] = False,
) -> None:
    """Turn fixed bugs into Semgrep rules and keep the ones that pass every gate."""
    config: Config = ctx.obj
    conn = connect(config.db_path)
    try:
        if advisory:
            require_dev(conn, advisory)
        wanted = [advisory] if advisory else learnable(conn, redo)
        llm = _llm(config, len(wanted) * 3, yes)
        safe = safe_code(config.data_dir / "safe")
        root = config.data_dir / "advisories"
        counts: Counter[str] = Counter()
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = {item: pool.submit(learn_one, llm, root, item, safe) for item in wanted}
        for item, job in jobs.items():
            try:
                outcome, pattern, rule = job.result()
            except (NeedsAnswer, BudgetExceeded) as error:
                counts["waiting"] += 1
                typer.echo(f"waiting   {item}  {error}")
                continue
            save_rule(conn, outcome, pattern, rule)
            counts[outcome.status] += 1
            typer.echo(f"{outcome.status:9} {item}  attempts={outcome.attempts}  {outcome.reason}")
        typer.echo(", ".join(f"{count} {name}" for name, count in counts.most_common()) or "Done")
    except (LookupError, PermissionError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    finally:
        conn.close()


@corpus_app.command("add")
def corpus_add(
    ctx: typer.Context,
    names: Annotated[list[str] | None, typer.Argument(help="name or name==version")] = None,
    file: Annotated[Path | None, typer.Option("--file", help="One package per line")] = None,
) -> None:
    """Download source packages from PyPI, check their hashes and unpack them safely."""
    config: Config = ctx.obj
    wanted = list(names or [])
    if file:
        lines = file.read_text(encoding="utf-8").splitlines()
        wanted += [line.strip() for line in lines if line.strip() and not line.startswith("#")]
    client = Client(config.data_dir / "cache")
    root = config.data_dir / "corpus"
    conn = connect(config.db_path)
    added = 0
    failed: Counter[str] = Counter()
    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            jobs = {spec: pool.submit(corpus.fetch, client, root, spec) for spec in wanted}
        for spec, job in jobs.items():
            try:
                corpus.save(conn, job.result())
                added += 1
            except corpus.CorpusError as error:
                failed[str(error).partition(":")[0]] += 1
                typer.echo(f"skipped  {spec}  {error}")
    finally:
        conn.close()
    typer.echo(f"{added} packages ready, {failed.total()} skipped {dict(failed) or ''}".rstrip())


@app.command("scan")
def scan_command(
    ctx: typer.Context,
    redo: Annotated[bool, typer.Option("--redo", help="Scan finished packages again")] = False,
) -> None:
    """Run every accepted rule on the corpus. Finished packages are skipped."""
    config: Config = ctx.obj
    client = Client(config.data_dir / "cache")
    conn = connect(config.db_path)
    totals: Counter[str] = Counter()
    try:
        rules = scan.accepted_rules(conn)
        rows = scan.pending(conn, redo)

        def work(name: str, version: str) -> tuple[scan.PackageScan, list[str]]:
            folder = corpus.package_folder(config.data_dir / "corpus", name, version)
            result = scan.scan_package(name, folder, rules)
            return result, scan.known_ids(client, name, version) if result.candidates else []

        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [(row, pool.submit(work, row["name"], row["version"])) for row in rows]
            for row, job in jobs:
                try:
                    result, known = job.result()
                except (SemgrepError, FetchError) as error:
                    totals["failed"] += 1
                    typer.echo(f"failed  {row['name']} {row['version']}  {error}")
                    continue
                totals["new candidates"] += scan.save(conn, row["id"], result, known)
                totals["packages"] += 1
                totals["files"] += result.files
                totals["matches"] += result.matches
                totals["excluded"] += result.excluded
                totals["files with errors"] += result.errors
    except LookupError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    finally:
        conn.close()
    typer.echo(", ".join(f"{count} {name}" for name, count in totals.items()) or "Nothing to scan")


@app.command("triage")
def triage_command(
    ctx: typer.Context,
    finding: Annotated[int | None, typer.Option("--finding", help="One finding id")] = None,
    limit: Annotated[int, typer.Option(min=1)] = 50,
    yes: Annotated[bool, typer.Option("--yes", help="Approve paid API calls")] = False,
) -> None:
    """Judge candidates against the four-part definition. Every claim needs real evidence."""
    config: Config = ctx.obj
    conn = connect(config.db_path)
    counts: Counter[str] = Counter()
    try:
        rows = triage.waiting(conn, limit, finding)
        llm = _llm(config, len(rows), yes)
        for package_id in dict.fromkeys(row["package_id"] for row in rows):
            batch = [row for row in rows if row["package_id"] == package_id]
            root = config.data_dir / "corpus"
            folder = corpus.package_folder(root, batch[0]["package"], batch[0]["version"])
            units = load_units(folder)
            for row in batch:
                try:
                    decision = triage.triage_one(llm, folder, units, row)
                except (NeedsAnswer, BudgetExceeded) as error:
                    counts["waiting"] += 1
                    typer.echo(f"waiting  {row['id']}  {error}")
                    continue
                triage.save(conn, row["id"], decision)
                counts[decision.verdict] += 1
                typer.echo(f"{decision.verdict:11} {row['id']}  {decision.reason}")
    finally:
        conn.close()
    typer.echo(", ".join(f"{count} {name}" for name, count in counts.most_common()) or "Done")


@app.command("prove")
def prove_command(
    ctx: typer.Context,
    finding: Annotated[int | None, typer.Argument(help="Finding id. Omit for all ready")] = None,
    yes: Annotated[bool, typer.Option("--yes", help="Approve paid API calls")] = False,
) -> None:
    """Build a proof in the sandbox for each likely finding and judge it on the host."""
    config: Config = ctx.obj
    conn = connect(config.db_path)
    sandbox = DockerSandbox(config.sandbox)
    counts: Counter[str] = Counter()
    try:
        rows = proofs.to_prove(conn, finding)
        llm = _llm(config, len(rows), yes)
        for row in rows:
            try:
                verdict = _prove_one(config, conn, sandbox, llm, row)
            except (NeedsAnswer, BudgetExceeded) as error:
                counts["waiting"] += 1
                typer.echo(f"waiting  {row['id']}  {error}")
                continue
            counts[verdict] += 1
    except (LookupError, PermissionError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    finally:
        conn.close()
    typer.echo(", ".join(f"{count} {name}" for name, count in counts.most_common()) or "Done")


def _prove_one(
    config: Config,
    conn: "sqlite3.Connection",
    sandbox: DockerSandbox,
    llm: LLM,
    row: "sqlite3.Row",
) -> str:
    """Fetch wheels, build the target, make a plan, run it, and record the verdict."""
    name, version = row["package"], row["version"]
    folder = proofs.corpus_folder(config.data_dir, name, version)
    if not folder.exists():
        typer.echo(f"missing  {row['id']}  source not in corpus: add {name}=={version}", err=True)
        return "missing"
    units = load_units(folder)
    plan = proofs.make_plan(llm, units, row)
    wheel_dir = config.data_dir / "wheels" / f"{name}-{version}"
    try:
        fetched = wheels.fetch(wheel_dir, name, version, config.sandbox.build_timeout_s)
    except wheels.WheelError as error:
        result = ProofResult(Verdict.INCONCLUSIVE, str(error), ())
        proofs.record(conn, row, result)
        typer.echo(f"{result.verdict}  {row['id']}  {name} {version}: {error}")
        return str(result.verdict)
    try:
        image = sandbox.build_target(folder, fetched.paths)
    except SandboxError as error:
        result = ProofResult(Verdict.INCONCLUSIVE, f"build failed: {error}", ())
        proofs.record(conn, row, result)
        typer.echo(f"{result.verdict}  {row['id']}  {name} {version}: build failed")
        return str(result.verdict)
    try:
        result = run_proof(sandbox, image, plan)
    finally:
        sandbox.remove_image(image)
    proofs.record(conn, row, result)
    typer.echo(f"{result.verdict}  {row['id']}  {name} {version}: {result.reason}")
    return str(result.verdict)


@app.command("patch")
def patch_command(
    ctx: typer.Context,
    finding: Annotated[int, typer.Argument(help="Proven finding id to patch")],
    yes: Annotated[bool, typer.Option("--yes", help="Approve paid API calls")] = False,
) -> None:
    """Draft a one-file fix, then verify in the sandbox that it stops every real attack."""
    config: Config = ctx.obj
    conn = connect(config.db_path)
    sandbox = DockerSandbox(config.sandbox)
    try:
        row = patches.to_patch(conn, finding)
        llm = _llm(config, 1, yes)
        verdict = _patch_one(config, conn, sandbox, llm, row)
    except (LookupError, PermissionError, patches.PatchError, SandboxError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    except (NeedsAnswer, BudgetExceeded) as error:
        typer.echo(f"waiting  {finding}  {error}")
        raise typer.Exit(0) from error
    finally:
        conn.close()
    raise typer.Exit(0 if verdict == "patched" else 2)


def _patch_one(
    config: Config,
    conn: "sqlite3.Connection",
    sandbox: DockerSandbox,
    llm: LLM,
    row: "sqlite3.Row",
) -> str:
    name, version = row["package"], row["version"]
    source = proofs.corpus_folder(config.data_dir, name, version)
    if not source.exists():
        typer.echo(f"source not in corpus: add {name}=={version}", err=True)
        return "missing"
    units = load_units(source)
    proof = proofs.make_plan(llm, units, row)
    plan = patches.make_plan(llm, units, row, proof)
    fetched = wheels.fetch(config.data_dir / "wheels" / f"{name}-{version}", name, version)
    patched_source = config.data_dir / "patched" / f"{name}-{version}"
    diff = patches.apply(source, plan, patched_source)
    vuln_image = sandbox.build_target(source, fetched.paths)
    try:
        patched_image = sandbox.build_target(patched_source, fetched.paths)
        try:
            result = patches.verify(sandbox, vuln_image, patched_image, proof, plan, source)
        finally:
            sandbox.remove_image(patched_image)
    finally:
        sandbox.remove_image(vuln_image)
    diff_path = config.data_dir / "patches" / f"{row['id']}.diff"
    diff_path.parent.mkdir(parents=True, exist_ok=True)
    diff_path.write_text(diff + "\n\n# " + plan.explanation + "\n", encoding="utf-8")
    patches.record(conn, row, result, diff_path)
    for outcome in result.outcomes:
        mark = "blocked" if outcome.blocked else "STILL WORKS"
        note = "" if outcome.relevant else " (not reproducible on the vulnerable build)"
        line = f"  {outcome.technique:14} vuln={outcome.vulnerable} patched={outcome.patched}"
        typer.echo(f"{line} {mark}{note}")
    typer.echo(f"tests: {result.tests}")
    typer.echo(f"{'patched' if result.ok else 'patch_failed'}  {row['id']}  {result.reason}")
    typer.echo(f"draft patch: {diff_path}")
    return "patched" if result.ok else "patch_failed"


@app.command("eval")
def eval_command(ctx: typer.Context) -> None:
    """Rule-level held-out eval: do the learned rules flag vulnerable, not fixed, versions?"""
    config: Config = ctx.obj
    conn = connect(config.db_path)
    client = Client(config.data_dir / "cache")
    try:
        learned = scan.accepted_rules(conn)
        baseline = evaluate.BASELINE.read_text(encoding="utf-8")
        chosen, skipped = evaluate.targets(client, conn, config.data_dir)
        if not chosen:
            typer.echo("No held-out packages resolved on PyPI; nothing to evaluate", err=True)
            raise typer.Exit(1)
        learned_flags, baseline_flags, more = evaluate.evaluate_all(
            partial(evaluate.rule_eval, client, config.data_dir), learned, baseline, chosen
        )
        skipped += more
    except (LookupError, SemgrepError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    finally:
        conn.close()
    cards = [
        evaluate.score("learned rules", learned_flags),
        evaluate.score("baseline", baseline_flags),
    ]
    typer.echo(f"Held-out advisories evaluated: {len(learned_flags)}, skipped: {len(skipped)}")
    for card in cards:
        typer.echo(f"  {card.name}")
        for label, band in (
            ("found at the bug", card.detection),
            ("still flagged after the fix", card.still_flagged),
            ("tells old from fixed", card.separated),
        ):
            typer.echo(
                f"    {label:28} {band.hits}/{band.total}"
                f"  {band.rate:.0%} (95% CI {band.low:.0%}-{band.high:.0%})"
            )
    typer.echo("Per advisory: learned old/fixed, baseline old/fixed, learned matches elsewhere")
    for mine, other in zip(learned_flags, baseline_flags, strict=True):
        marks = [mine.vulnerable_hit, mine.fixed_hit, other.vulnerable_hit, other.fixed_hit]
        text = " ".join("yes" if mark else "no " for mark in marks)
        typer.echo(f"  {mine.package:18} {mine.advisory_id}  {text}  {mine.elsewhere}")
    for reason in skipped:
        typer.echo(f"  skipped {reason}")


@app.command("review")
def review_command(
    ctx: typer.Context,
    finding: Annotated[
        int | None, typer.Argument(help="Finding id. Omit to list the queue")
    ] = None,
    approve: Annotated[
        bool, typer.Option("--approve", help="Record approval (needs --reviewer)")
    ] = False,
    reject: Annotated[
        bool, typer.Option("--reject", help="Record rejection (needs --reviewer)")
    ] = False,
    reviewer: Annotated[str, typer.Option("--reviewer", help="Your name, for the audit log")] = "",
    note: Annotated[str, typer.Option("--note", help="A short reason for the decision")] = "",
) -> None:
    """List the ranked review queue, show one finding's evidence, or record a person's decision."""
    config: Config = ctx.obj
    conn = connect(config.db_path)
    try:
        if finding is None:
            items = review.queue(conn)
            typer.echo(f"{len(items)} findings await a person:")
            for item in items:
                row = item.finding
                where = f"{row['package']} {row['version']}"
                typer.echo(f"  {row['id']:4} {row['state']:12} {where}  ({item.reason})")
            return
        row = review.load(conn, finding)
        if approve or reject:
            if approve and reject:
                typer.echo("Choose --approve or --reject, not both", err=True)
                raise typer.Exit(1)
            review.decide(conn, finding, approve, reviewer, note)
            typer.echo(
                f"Recorded: finding {finding} {'approved' if approve else 'rejected'} by {reviewer}"
            )
            return
        typer.echo(review.dossier(conn, row))
        typer.echo("\nThis is the tool's evidence. Approve or reject it yourself:")
        typer.echo(f"  vh review {finding} --approve --reviewer YOU   # or --reject")
    except (LookupError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    finally:
        conn.close()


@app.command("report")
def report_command(
    ctx: typer.Context,
    finding: Annotated[int, typer.Argument(help="Approved finding id")],
    reviewer: Annotated[str, typer.Option("--reviewer", help="Your name, for the audit log")] = "",
) -> None:
    """Write a private draft report for a finding a person has approved."""
    config: Config = ctx.obj
    conn = connect(config.db_path)
    try:
        row = review.load(conn, finding)
        path = report.draft(conn, row, config.findings_dir, reviewer)
    except (LookupError, ValueError, report.ReportError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error
    finally:
        conn.close()
    typer.echo(f"Private draft written: {path}")
