"""Decides, on the host, whether a proof shows a path traversal."""

import base64
import binascii
import json
import secrets
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from variant_hunter.models import ProofPlan
from variant_hunter.sandbox.docker import DockerSandbox, RunResult

ROOT = "/work/run"
BASE = f"{ROOT}/base"
CANARY = f"{ROOT}/secret/canary.txt"
REPEATS = 3


class Verdict(StrEnum):
    PROVEN = "proven"
    NOT_PROVEN = "not_proven"
    INVALID_PROOF = "invalid_proof"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Judgement:
    verdict: Verdict
    reason: str


@dataclass(frozen=True)
class ProofResult:
    verdict: Verdict
    reason: str
    containers: tuple[str, ...]


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["read", "write", "delete", "link", "unresolved"]
    path: str
    owner: Literal["package", "proof", "unknown"]
    source: str = ""


class CaseReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    exit_code: int
    timed_out: bool
    truncated: bool
    stdout: str
    stderr: str
    events: list[Event]
    changed_outside: list[str]

    def output(self) -> bytes:
        return base64.b64decode(self.stdout, validate=True)

    def error_tail(self) -> str:
        return base64.b64decode(self.stderr).decode(errors="replace").strip()[-500:]


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    normal: CaseReport
    attack: CaseReport


def _in_base(path: str) -> bool:
    return path == BASE or path.startswith(BASE + "/")


def _in_root(path: str) -> bool:
    return path == ROOT or path.startswith(ROOT + "/")


def _tampered(case: CaseReport) -> bool:
    """The proof may write only to its scratch folder and may not create links."""
    return any(
        event.owner == "proof"
        and (event.kind == "link" or (event.kind in ("write", "delete") and _in_root(event.path)))
        for event in case.events
    )


def _check_normal(case: CaseReport, plan: ProofPlan, token: bytes) -> str | None:
    if case.timed_out or case.truncated or case.exit_code != 0:
        return f"The normal case failed: {case.error_tail() or 'no error output'}"
    if token in case.output() or case.changed_outside:
        return "The normal case already leaves the base folder"
    wanted = "read" if plan.effect == "read" else "write"
    if not any(e.owner == "package" and e.kind == wanted and _in_base(e.path) for e in case.events):
        return f"The normal case never made the package {wanted} a file in the base folder"
    return None


def judge(report: Report, plan: ProofPlan, token: str) -> Judgement:
    """Judge one run. Every path to PROVEN needs evidence the host checked itself."""
    secret = token.encode()
    if any(_tampered(case) for case in (report.normal, report.attack)):
        return Judgement(Verdict.INVALID_PROOF, "The proof changed the files itself")
    if problem := _check_normal(report.normal, plan, secret):
        return Judgement(Verdict.INVALID_PROOF, problem)

    attack = report.attack
    unresolved = any(e.kind == "unresolved" or e.owner == "unknown" for e in attack.events)
    if plan.effect == "read":
        owners = {e.owner for e in attack.events if e.kind == "read" and e.path == CANARY}
        effect = secret in attack.output()
        missing = "The canary token did not appear in the output"
    else:
        changed = set(attack.changed_outside)
        owners = {
            e.owner for e in attack.events if e.kind in ("write", "link") if e.path in changed
        }
        effect = bool(changed)
        missing = "Nothing outside the base folder was written"

    if "proof" in owners:
        return Judgement(Verdict.INVALID_PROOF, "The proof accessed the file itself")
    if attack.timed_out or attack.truncated:
        return Judgement(Verdict.INCONCLUSIVE, "The attack case hit a time or output limit")
    if not effect:
        return Judgement(Verdict.NOT_PROVEN, missing)
    if owners == {"package"}:
        return Judgement(Verdict.PROVEN, f"The package did a {plan.effect} outside the base folder")
    detail = "an access could not be traced" if unresolved or owners else "no access was recorded"
    return Judgement(Verdict.INCONCLUSIVE, f"The effect was seen but {detail}")


def _parse(result: RunResult) -> Report | Judgement:
    if result.timed_out:
        return Judgement(Verdict.INCONCLUSIVE, "The container hit its time limit")
    if result.truncated:
        return Judgement(Verdict.INCONCLUSIVE, "The container wrote too much output")
    if result.exit_code != 0:
        tail = result.stderr.decode(errors="replace").strip()[-500:]
        return Judgement(Verdict.INCONCLUSIVE, f"The runner exited with {result.exit_code}: {tail}")
    try:
        return Report.model_validate(json.loads(result.stdout))
    except (ValueError, ValidationError) as error:
        return Judgement(Verdict.INCONCLUSIVE, f"The runner's report was not valid: {error}")


def run_case(sandbox: DockerSandbox, image: str, plan: ProofPlan) -> tuple[Judgement, str]:
    """Run one normal+attack pair in a fresh container and judge it. Returns the container id."""
    token = secrets.token_hex(24)
    request = {
        "token": token,
        "normal": plan.normal_code,
        "attack": plan.attack_code,
        "case_timeout_s": sandbox.config.run_timeout_s / 3,
    }
    command = ["python", "-I", "-S", "/opt/vh/runner.py"]
    result = sandbox.run(image, command, json.dumps(request).encode())
    parsed = _parse(result)
    if isinstance(parsed, Judgement):
        return parsed, result.container
    try:
        return judge(parsed, plan, token), result.container
    except binascii.Error:
        return Judgement(
            Verdict.INCONCLUSIVE, "The runner's report was not valid"
        ), result.container


def prove(sandbox: DockerSandbox, image: str, plan: ProofPlan) -> ProofResult:
    """Run the proof in new containers. Every run must succeed for it to count."""
    containers: list[str] = []
    reason = ""
    for _ in range(REPEATS):
        judged, container = run_case(sandbox, image, plan)
        containers.append(container)
        reason = judged.reason
        if judged.verdict is not Verdict.PROVEN:
            return ProofResult(judged.verdict, reason, tuple(containers))
    return ProofResult(Verdict.PROVEN, reason, tuple(containers))
