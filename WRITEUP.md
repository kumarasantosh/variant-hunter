# VariantHunter — write-up

A learn-from-fixes variant hunter for CWE-22 path traversal in PyPI packages. It learns Semgrep
rules from already-fixed advisories, scans other packages, and then uses an LLM plus a locked-down
sandbox to triage, prove and patch the candidates. All numbers below were produced by the commands
shown, in this repository.

## What works

**Ingest and split.** 100 fixed CWE-22 advisories were ingested and split into 84 development and
16 held-out (held out by publish date, with an older-advisory exception). The held-out advisories
and the pass target were fixed before any rule was written and are never read while tuning.

**Learn (`vh learn`).** Of the 55 development advisories that had usable before/after Python
source, the model produced an accepted Semgrep rule for **22 (40%)**. A rule is accepted only when
it fires on the vulnerable code, stays silent on the fixed code, and is quiet on safe code (at most
2 matches per 10,000 lines of this tool's own pinned dependencies). The other 33 are rejected, each
with a recorded reason — the model declined 31 as not expressible as a safe rule, and 2 had no
changed function to learn from. Highest noise seen: 0.04 per 10,000 lines.

**Scan (`vh corpus add`, `vh scan`).** 620 packages scanned (28,476 files, 2,463 raw matches),
yielding **271 candidates across 94 packages**. Test, docs and vendored code are excluded; OSV is
checked so already-known bugs sort last.

**Prove (`vh prove`) — a real CVE, end to end.** CVE-2026-115355, a path traversal in mistune's
`include` directive, was reproduced start to finish on the vulnerable version:

```bash
uv run vh corpus add mistune==3.2.0
uv run vh scan          # a learned rule fires on src/mistune/directives/include.py Include.parse
uv run vh triage --finding 271   # -> likely
uv run vh prove 271              # -> proven, in three fresh containers with three fresh tokens
```

The proof drives `mistune.create_markdown(...).read(...)` on a document whose `.. include::`
directive uses `../` to read the canary file outside the base folder; the host sees the package
(not the proof) read the canary and the secret appear in the rendered output.

**Patch (`vh patch`).** The model drafted a one-file fix (resolve both sides with `realpath`,
reject absolute paths, confine with `commonpath`). The sandbox then confirmed, on the patched
build, that normal use still works and that **three real attack techniques are blocked**: the
original `../`, a relative `../` variant, and an absolute path. The draft diff is written to
`data/patches/271.diff`. Finding 271 is now in state `patched`.

**Held-out evaluation (`vh eval`).** The rule layer was measured on held-out advisories with no
model in the loop. Both releases of each package are scanned, and a match counts only inside a
function that the real fix changed. 10 of 16 advisories could be tested; the other 6 have no usable
fix data, no vulnerable/fixed pair on PyPI, or no source archive.

| Rule set | Found at the bug | Still flagged after the fix | Tells old from fixed |
| --- | --- | --- | --- |
| Learned rules | 5/10 (95% CI 24-76%) | 2/10 (6-51%) | 3/10 (11-60%) |
| Hand-written baseline | 3/10 (11-60%) | 3/10 (11-60%) | 0/10 (0-28%) |

The learned rules did better on this sample, but the intervals overlap, so ten cases do not show
that they are better in general. They miss half of the bugs.

**Rules plus triage.** The 8 matches at a real bug were shuffled and judged from the code alone, and
the answers were saved before the key was opened. Triage was done by an AI model in a coding
session, not by the API.

| Stage | Bugs found | Fixed releases still flagged |
| --- | --- | --- |
| Rules only | 5/10 (95% CI 24-76%) | 2/10 (6-51%) |
| Rules plus triage | 4/10 (17-69%) | 0/10 (0-28%) |

Triage cleared both false alarms and lost one bug, whose vulnerable and fixed releases look the same
in the code that triage is shown. The test was only partly blind: file names were visible, and the
rule results for each package had been seen earlier in the session. The sample is too small for a
general claim. The proof stage was not run on these cases, and token costs were not measured.

**Correction.** An earlier version of this file reported 70% detection and 60% false positives. That
eval counted a match anywhere in the package, so matches unrelated to the bug were scored as
detections. The numbers above replace it.

**Review and report (`vh review`, `vh report`).** The queue ranks what is ready for a person
(proven and patched first, then candidates a triage left for a human), shows a full evidence
dossier, and records an approve/reject decision under the reviewer's name in an append-only log. A
report is a private draft written under the git-ignored `findings/`. These decisions are the
person's; the tool never approves on their behalf.

**Checks.** `./scripts/check.sh` runs format, lint, strict mypy, and every test group (the unit
tests plus the Docker-backed prove/sandbox integration tests) and exits non-zero if any fails.

## What is not done, and what is not yet measured

- **The full pipeline has not been measured on the held-out set.** Rules and triage have been. The
  proof stage, an "LLM alone" baseline, and token costs have not.
- **The 270 open candidates have no recorded triage verdicts.** They are unconfirmed rule matches,
  not vulnerabilities, and there is no ranked list of them yet.
- **Patch tests before/after are reported as `unavailable`.** The sandbox image has no test runner
  or test dependencies, so the package's own suite is not run across the fix. The gate relies on the
  attack battery instead. Running the suite would need per-package test dependencies in the image.
- **Two attack techniques are not verifiable here.** A symlink attack is rejected because the proof
  creating a symlink counts as tampering under the harness; `sibling_prefix` and URL-`encoded`
  payloads are not real vectors for mistune's sink (it does not decode or string-prefix-check), so
  they are honestly reported as "not reproducible on the vulnerable build" rather than counted.
- **One-file fixes only.** The patch stage replaces a single file; a fix spread across files is out
  of scope.

## The command to see a vulnerable package proven

```bash
uv run pytest tests/integration/test_prove.py        # the bundled vulnerable app
# or, for the real CVE (after vh learn and vh setup):
uv run vh prove 271                                  # mistune 3.2.0, CVE-2026-115355
```

## Three design decisions

1. **The host decides the verdict, not the proof.** The proof code only drives the package's public
   entry point; a standard-library audit hook in the container reports every file event and whose
   code caused it, and the host decides `proven` only when the *package* (not the proof) read the
   canary or wrote outside the base folder, with a fresh token across three fresh containers. This
   is what lets untrusted, model-written proof code be trusted as evidence: the proof cannot fake a
   result, and tampering (writing into the shared folders, creating links, touching the canary
   itself) is detected and rejected.

2. **Rules are kept only against the fix that motivated them.** A learned rule is accepted only if,
   in one scan, it fires on the `before/` tree and not the `after/` tree of its own advisory, and
   stays under a noise budget fixed before any measurement. This turns "did the model write a good
   rule?" into a mechanical check, keeps the held-out set untouched, and means a rule that merely
   matches the sink shape without capturing the missing check is thrown out.

3. **Every finding carries evidence and an append-only history.** Triage must cite a file, line and
   exact quote for each of the four parts of a traversal; the proof records its container ids; the
   patch records which attacks it stopped; and every state change is written to an append-only log
   with the actor (tool or named human). Nothing advances on assertion alone, and a reviewer can
   always see why a finding is where it is.

## Interview questions and answers, by phase

**Ingest / split — "How do you stop the held-out set leaking into the rules?"** The split is by
advisory publish date with an older-advisory exception, decided at ingest and stored. Rule learning
reads only the `dev` split, and the fixed content of held-out advisories is never read while writing
or tuning rules. The eval reads the held-out split only at measurement time. The pass target is
fixed up front and the code never lowers it.

**Learn — "The model writes the rule; how do you trust it?"** The rule is never trusted on the
model's say-so. It is run on the advisory's own before/after trees and a safe-code corpus; it is
accepted only if it fires on the vulnerable code, not the fixed code, and stays under a fixed noise
budget. The model may also decline, and 31 of 33 rejections were declines — an honest "no rule"
beats a bad rule. Retries are capped and experiments are done only on invented snippets, never the
held-out data.

**Scan — "2,463 matches became 271 candidates. What did you drop and why?"** Matches in test, docs
and vendored code are excluded as not the package's own attack surface; duplicate findings in a
function collapse to one fingerprint (version-independent, so a finding keeps its identity across
releases); and OSV is queried so already-published bugs sort last rather than being presented as
new. The remaining 271 are deduplicated candidates in real package source.

**Prove — "How is running model-written code in a container safe, and why believe the result?"**
The container has no network, a read-only root, process/memory/output limits, and is destroyed each
run. The proof may only use a scratch folder; the base folder and the canary are created by the
trusted supervisor. An audit hook attributes every file event to package, proof or unknown code,
and the host grants `proven` only when the package itself reaches the canary, consistently across
three fresh containers with fresh tokens. Anything the host can't attribute is `inconclusive`, not
`proven`.

**Patch — "A passing patch could just break the feature. How do you know it didn't?"** The gate is
two-sided. On the patched build the normal case must still make the package read a real file in the
base folder (checked by the same audit hook), and every attack that was *real on the vulnerable
build* must stop. An attack that never worked on the vulnerable build can't be used to claim the fix
works, so it is marked non-relevant rather than counted — which is why the mistune patch reports
"stops 3 real attacks" and not five.

**Eval — "What went wrong in your first evaluation?"** It asked whether a rule fired anywhere in the
vulnerable package. Large packages have many path operations, so a rule could miss the real bug and
still score a hit. Checking where each match was cut detection from 7/10 to 5/10. A match now counts
only inside a function the fix changed, and matches elsewhere are listed separately.

**Review / report — "Why not auto-file the proven findings?"** Because a proven traversal in a
real package is unfixed-bug information about other people's software, and the build's rules forbid
contacting maintainers or publishing. The tool ranks and explains; a named person approves or
rejects; and the report is a private draft under a git-ignored folder. The decision and its author
are recorded in the append-only log.
