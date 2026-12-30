"""Verdict rules, checked without Docker."""

import base64
import io
import tarfile
from pathlib import Path
from typing import Any

import pytest

from variant_hunter.models import ProofPlan
from variant_hunter.prove import BASE, CANARY, Report, Verdict, judge
from variant_hunter.sandbox.docker import pack_source

TOKEN = "s3cret"
READ = ProofPlan(effect="read", entry_point="p.f", normal_code="x", attack_code="x")
WRITE = ProofPlan(effect="write", entry_point="p.f", normal_code="x", attack_code="x")
OUTSIDE = "/work/run/escaped"


def event(kind: str, path: str, owner: str = "package") -> dict[str, str]:
    return {"kind": kind, "path": path, "owner": owner}


def case(output: str = "", events: list[dict[str, str]] | None = None, **more: Any) -> Any:
    return {
        "exit_code": 0,
        "timed_out": False,
        "truncated": False,
        "stdout": base64.b64encode(output.encode()).decode(),
        "stderr": "",
        "events": events or [],
        "changed_outside": [],
        **more,
    }


NORMAL_READ = case(events=[event("read", f"{BASE}/hello.txt")])
NORMAL_WRITE = case(events=[event("write", f"{BASE}/new.txt")])


@pytest.mark.parametrize(
    ("plan", "normal", "attack", "expected"),
    [
        (READ, NORMAL_READ, case(TOKEN, [event("read", CANARY)]), Verdict.PROVEN),
        (READ, NORMAL_READ, case("nothing", [event("read", CANARY)]), Verdict.NOT_PROVEN),
        (READ, NORMAL_READ, case(TOKEN), Verdict.INCONCLUSIVE),
        (READ, NORMAL_READ, case(TOKEN, [event("read", CANARY, "unknown")]), Verdict.INCONCLUSIVE),
        (READ, NORMAL_READ, case(TOKEN, [event("read", CANARY, "proof")]), Verdict.INVALID_PROOF),
        (READ, case(), case(TOKEN, [event("read", CANARY)]), Verdict.INVALID_PROOF),
        (
            READ,
            case(TOKEN, [event("read", f"{BASE}/hello.txt")]),
            case(TOKEN, [event("read", CANARY)]),
            Verdict.INVALID_PROOF,
        ),
        (
            WRITE,
            NORMAL_WRITE,
            case(events=[event("write", OUTSIDE)], changed_outside=[OUTSIDE]),
            Verdict.PROVEN,
        ),
        (WRITE, NORMAL_WRITE, case(events=[event("write", OUTSIDE)]), Verdict.NOT_PROVEN),
        (WRITE, NORMAL_WRITE, case(changed_outside=[OUTSIDE]), Verdict.INCONCLUSIVE),
    ],
)
def test_judge(plan: ProofPlan, normal: Any, attack: Any, expected: Verdict) -> None:
    report = Report.model_validate({"normal": normal, "attack": attack})
    assert judge(report, plan, TOKEN).verdict is expected


def test_links_in_untrusted_source_are_not_followed(tmp_path: Path) -> None:
    secret = tmp_path / "host-secret"
    secret.write_text("private")
    source = tmp_path / "src"
    source.mkdir()
    (source / "ok.py").write_text("x = 1\n")
    (source / "link.py").symlink_to(secret)
    (source / "folder").symlink_to(tmp_path)
    with tarfile.open(fileobj=io.BytesIO(pack_source(source))) as archive:
        assert archive.getnames() == ["src/ok.py"]
