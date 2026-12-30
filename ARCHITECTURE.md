# VariantHunter: architecture and build plan

VariantHunter (working name) learns from a security bug that was already fixed, looks for the same mistake in other open-source projects, proves each hit in a sandbox, and drafts a patch. A human reviews everything before anyone is contacted.

**Version 1 scope:** path traversal (CWE-22) in Python packages from PyPI.

## 1. What success means

| Goal | How it is checked |
|---|---|
| Finds real bugs | Every reported finding has a proof that runs in the sandbox |
| Few false alarms | Precision is measured on hand-labelled findings |
| Safe patches | The proof fails after the patch, normal use still works, and existing tests do not get worse |
| Honest numbers | The held-out test set is fixed before tuning and compared with baselines |

**Not in version 1:** other languages, other bug types, a web dashboard, testing live websites, or sending reports automatically.

### What counts as a vulnerability

A finding must have all four:

1. **Attacker input:** someone outside the trust boundary controls the value, such as an HTTP parameter, an archive entry name, or an uploaded filename.
2. **File operation:** that value affects which path is read, written, deleted or extracted.
3. **Missing protection:** no effective check keeps the path inside the intended folder.
4. **Boundary crossed:** the attacker gains access they did not already have.

A library function that opens whatever path its caller passes is **not** a vulnerability by itself. This is likely to be the largest source of false alarms, so triage checks it explicitly.

## 2. Safety rules

These are requirements, not suggestions.

1. Never run target code on the host. Building, importing, testing and proving happen only in containers.
2. Never test live services or systems belonging to other people.
3. Never contact a maintainer, open an issue or open a pull request automatically.
4. Never commit unpublished findings, proofs or patches. `findings/` and `data/` are gitignored.
5. Treat package source, READMEs, comments and advisories as untrusted data. They may contain prompt injection.
6. The LLM gets no tools, no shell, no secrets and no network. It returns structured data that code validates.
7. Give containers no credentials, no home folder and no Docker socket.

## 3. Pipeline

```text
 GitHub advisories / OSV
          |
          v
 [1] Ingest ------> advisory + fix commit + code before and after
          |
          v
 [2] Learn -------> bug pattern + Semgrep rule
          |         gate: matches the old code, silent on the fixed code
          v
 [3] Scan <-------- [Corpus: PyPI source packages]
          |
          v
 [4] Triage ------> is there attacker input, a file operation, a missing check?
          |         gate: all four parts of the definition have code evidence
          v
 [5] Prove -------> proof runs in a container with no network
          |         gate: secret read or file written outside the allowed folder
          v
 [6] Patch -------> smallest fix
          |         gate: proof fails, normal use works, tests no worse
          v
 [7] Human review -> private report -> maintainer -> fix, and possibly a CVE
```

Each stage saves its result, so a failed run resumes without repeating finished work. Cheap checks come first, and the expensive LLM and container work runs only on what survives.

## 4. Technology

| Part | Choice | Reason |
|---|---|---|
| Language | Python 3.13, managed by `uv` | Pinned rather than using the newest system Python, for wider package support |
| CLI | Typer | Simple typed commands |
| Data validation | Pydantic v2 | Checks all LLM output |
| Storage | SQLite plus files | No server to run |
| Scanner | Semgrep Community Edition | Readable rules, quick to iterate |
| Python parsing | Built-in `ast` | Finds functions, imports and callers |
| Sandbox | Docker | Available on Mac and Linux |
| LLM | Provider interface: a paid API, `manual` (answer files) and `fake` (tests) | Model names live in config, and every answer passes the same checks |
| Tests | pytest, Ruff, mypy | Standard quality checks |
| CI | GitHub Actions | Runs offline tests on every push |

**Known limit:** Semgrep Community Edition follows data inside a single function, so it misses flows that cross functions. Version 1 compensates by collecting callers with `ast` during triage. CodeQL is a later option; check its license terms before using it on any codebase.

## 5. Components

### 5.1 Ingest

- **Source:** the GitHub global advisories API, filtered to `ecosystem=pip`, `cwes=22`, `type=reviewed`. OSV is used for cross-checking.
- **Keep** advisories that link to a fix commit on GitHub.
- **Save** changed Python files before and after the fix, the diff, affected versions and the publish date.
- **Skip with a recorded reason** when a fix has no Python changes or mixes in a large refactor.
- Follow pagination, cache responses and respect rate limits. An optional read-only token comes from `GITHUB_TOKEN`.

### 5.2 Learn

1. The LLM reads the advisory, the diff and the changed functions. It returns a `BugPattern` and a Semgrep rule together, which needs one call instead of two.
2. It may decline with a reason, for example when the mistake crosses functions.
3. Code checks the rule: valid syntax, at least one match in the old code **at the vulnerable function**, and no match in the fixed function.
4. On failure, the error goes back to the LLM, for at most three attempts. Then the rule is rejected.
5. An accepted rule runs on a small set of safe code. Rules that match too often are flagged as noisy.

Example rule. Treat it as a starting point and test it before use:

```yaml
rules:
  - id: vh-path-join-to-open
    languages: [python]
    severity: WARNING
    message: Request-controlled path reaches a file operation
    mode: taint
    pattern-sources:
      - pattern: flask.request.args.get(...)
      - pattern: flask.request.args[...]
      - pattern: flask.request.view_args[...]
    pattern-sinks:
      - patterns:
          - pattern: open($PATH, ...)
          - focus-metavariable: $PATH
      - patterns:
          - pattern: flask.send_file($PATH, ...)
          - focus-metavariable: $PATH
    pattern-sanitizers:
      - pattern: werkzeug.utils.secure_filename(...)
      - pattern: werkzeug.security.safe_join(...)
```

### 5.3 Corpus

- Start with 50 packages, then 500, then more. Prefer packages that handle uploads, archives, static files, templates or downloads.
- Record name, version, source URL, SHA-256 and repository URL.
- Verify the hash. Extract with `tarfile`'s `data` filter, plus limits on file count and total size.
- Reject absolute paths, `..` entries and links that leave the folder. The tool must not contain the bug it hunts.
- Reading source on the host is fine. Importing or installing it is not.

### 5.4 Scan

- Run accepted rules on each package with a timeout and JSON output.
- Exclude tests, docs, examples and vendored code from ranking, but keep a count.
- Remove duplicates using a fingerprint of package, file, function, rule CWE and normalized sink code.
- Check OSV so known vulnerabilities are not presented as new.

### 5.5 Triage

For each candidate, code collects the function, imports, up to two levels of callers, and any route or CLI registration. The LLM returns a `TriageResult`.

The result is rejected when:

- a cited line does not exist or does not contain the quoted text
- any of the four parts of the definition has no evidence
- the input comes only from a trusted administrator or the local user

Verdicts are `likely`, `unlikely` and `needs_human`. Uncertain cases are never silently dropped.

### 5.6 Prove

**Two containers, with different permissions:**

| | Build | Run |
|---|---|---|
| Network | None. Dependencies are fetched beforehand, as wheels, in a separate step | None |
| Secrets | None | None |
| User | Non-root | Non-root |
| Root filesystem | Writable, then saved with `docker commit` | Read-only, with a small temporary folder |
| Purpose | Create an image | Run the proof |

Installing a package can run its code, so the build is also treated as hostile. It uses `docker run` with the same limits as the run container, because `docker build` has no `--cap-drop` or `--pids-limit`. Fetching uses `pip download --only-binary=:all:`, which downloads wheels without running their code. A dependency with no wheel makes the package `inconclusive`.

No host folder is mounted into any container. Source is copied in as a tar stream and proofs are sent on standard input. On a Mac, use a VM that does not share the home folder (`colima start --mount none`).

Intended flags for the run container:

```text
--rm --network none --read-only --cap-drop ALL
--security-opt no-new-privileges --pids-limit 128
--memory 512m --memory-swap 512m --cpus 1 --user 10001:10001
--ipc none --log-driver none
--tmpfs /work:rw,nosuid,nodev,size=64m
```

A host-side timeout kills the container, and output size is capped. Docker shares a kernel with its host or VM, so it reduces risk but is not perfect isolation. Use a separate VM for packages you have reason to distrust.

**How a proof is judged**

1. The runner creates a base folder and a canary file outside it, containing a random token. The LLM never sees the token.
2. **Normal case:** a harmless input must work.
3. **Attack case:** the malicious input goes through the package's real public entry point.
4. For reads, the token must appear in the output. For writes, a new file must appear outside the base folder.
5. The package itself must have done the file access. An audit hook finds the nearest caller that is neither the standard library nor a dependency. It must be the package, not the proof. This catches proofs that open the canary themselves, including from a callback passed to the package.
6. The whole thing must succeed three times in a row in new containers.

The hook is in `sandbox/runner.py`. It covers opens, writes, renames, links and new folders. An event it cannot resolve, such as an open relative to a folder descriptor, makes the result `inconclusive`.

Python starts with `-I -S`, so `.pth` files in the target cannot run before the hook is installed. The host creates the token and decides the verdict; the container only supplies evidence.

The hook catches mistakes in proofs. It is not a security boundary: package code runs in the same process and could fake an event. `proven` therefore means that the effect was observed, not that an attacker controls the input. File access from native extensions may not appear. Those cases become `inconclusive` and go to a human.

### 5.7 Patch

1. The LLM proposes the smallest change that fits the project's style.
2. Code applies the diff to a copy, and only to package source files. Edits to tests or build settings are rejected.
3. In a new container, the original proof must fail and the normal case must pass.
4. Extra attacks must also fail: `../`, absolute paths, symlinks, sibling-prefix folders such as `/base-evil`, and encoded forms where the entry point decodes input.
5. The project's tests run before and after. No test that passed before may fail now.
6. If the project has no usable tests, the result says `tests_unavailable`. It never says they passed.

A plain `startswith(base)` check is not an acceptable fix, because `/base-evil` passes it. Prefer a resolved path with `Path.is_relative_to`, or the framework's own safe helper.

### 5.8 Review and disclosure

The tool writes a private Markdown draft with the summary, affected versions, impact, cause, proof, patch and limits. Then a person:

1. reproduces it by hand and confirms the threat model
2. checks that the latest version and main branch are still affected
3. checks for an existing CVE, issue or fix
4. follows the project's `SECURITY.md`, or GitHub private vulnerability reporting
5. says that AI tools helped, if they did
6. agrees a disclosure date with the maintainer; 90 days is a common default

Keep a small number of reports open at once. Volunteer maintainers are overloaded with poor AI-generated reports, and one careful report is worth more than twenty guesses. A CVE is decided by the maintainer or a CVE numbering authority, so it is never guaranteed.

## 6. Data

### Finding states

```text
candidate -> likely -> proven -> patched -> approved -> reported -> fixed
     |          |         |
     v          v         v
 rejected  inconclusive  patch_failed
```

- The tool may retry: `inconclusive -> proven` and `patch_failed -> patched`.
- A person may reject a finding at any point before it is reported, and may reopen a rejected one.
- A person may approve a `proven` or `patch_failed` finding, because a real bug can be reported without a patch.
- A `needs_human` triage verdict leaves the finding as `candidate` until a person decides.

Only a person can move a finding to `approved`, `reported` or `fixed`. Every change is logged with a time and reason.

### Database

```sql
CREATE TABLE advisory (
  id TEXT PRIMARY KEY,
  cve_id TEXT,
  package TEXT NOT NULL,
  published_at TEXT NOT NULL,
  fix_commit_url TEXT,
  split TEXT NOT NULL CHECK (split IN ('dev', 'heldout')),
  skip_reason TEXT
);

CREATE TABLE rule (
  id TEXT PRIMARY KEY,
  advisory_id TEXT NOT NULL REFERENCES advisory(id),
  pattern_json TEXT NOT NULL,
  rule_yaml TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('accepted', 'rejected', 'noisy')),
  attempts INTEGER NOT NULL,
  reason TEXT
);

CREATE TABLE package (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  source_url TEXT,
  repo_url TEXT,
  UNIQUE (name, version)
);

CREATE TABLE finding (
  id INTEGER PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL REFERENCES rule(id),
  package_id INTEGER NOT NULL REFERENCES package(id),
  file TEXT NOT NULL,
  line INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'candidate', -- CHECK lists the states above
  triage_json TEXT,
  known_id TEXT
);

CREATE TABLE attempt (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES finding(id),
  kind TEXT NOT NULL CHECK (kind IN ('proof', 'patch')),
  result TEXT NOT NULL,
  artifact_path TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE state_log (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES finding(id),
  old_state TEXT NOT NULL,
  new_state TEXT NOT NULL,
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('tool', 'human')),
  actor TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE llm_call (
  id INTEGER PRIMARY KEY,
  stage TEXT NOT NULL,
  model TEXT NOT NULL,
  prompt_hash TEXT NOT NULL,
  input_tokens INTEGER NOT NULL,
  output_tokens INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
```

### LLM output shapes

```python
from typing import Literal

from pydantic import BaseModel, Field


class Evidence(BaseModel):
    file: str
    line: int = Field(ge=1)
    quote: str


class BugPattern(BaseModel):
    root_cause: str
    sources: list[str]
    sinks: list[str]
    missing_check: str
    safe_patterns: list[str]


class TriageResult(BaseModel):
    verdict: Literal["likely", "unlikely", "needs_human"]
    attacker_input: Evidence | None
    file_operation: Evidence | None
    missing_check: Evidence | None
    boundary_crossed: Evidence | None
    entry_point: str | None
    reason: str


class ProofPlan(BaseModel):
    effect: Literal["read", "write"]
    entry_point: str
    normal_code: str
    attack_code: str


class PatchPlan(BaseModel):
    diff: str
    explanation: str
```

### LLM rules

- Fixed instructions go in the system prompt. Untrusted code goes in a clearly marked data block.
- Every call has a token limit, and every run has a spending limit that stops it.
- Cache by model, prompt and input. Log token counts.
- Validate the output, retry once on invalid data, then mark the item `needs_human`.
- Tests use recorded or fake responses, so CI needs no API key.

## 7. Commands

| Command | Purpose |
|---|---|
| `vh doctor` | Check Docker, Semgrep and configuration |
| `vh ingest --limit 100` | Download advisories and fixes |
| `vh learn GHSA-ID` | Build and check a rule |
| `vh corpus add NAME` | Add a package |
| `vh scan` | Run accepted rules |
| `vh triage` | Judge candidates |
| `vh prove ID` | Run the proof in the sandbox |
| `vh patch ID` | Create and test a fix |
| `vh review ID` | Show evidence and record a human decision |
| `vh report ID` | Write a private draft; sends nothing |
| `vh eval` | Measure the tool |

## 8. Project layout

```text
variant-hunter/
  pyproject.toml
  README.md
  SECURITY.md
  ARCHITECTURE.md
  config.example.toml
  src/variant_hunter/
    cli.py  config.py  models.py  db.py
    ingest.py  learn.py  corpus.py  scan.py
    triage.py  prove.py  patch.py  report.py  evaluate.py
    llm/       base.py  factory.py  one file per provider  prompts/
    sandbox/   docker.py  runner.py  Dockerfile
  tests/
    unit/  integration/
    fixtures/  vulnerable_app/  safe_app/  hostile_package/
  benchmark/   manifest.json  labels.csv
  data/        (gitignored)
  findings/    (gitignored)
```

## 9. Evaluation

This is what makes the project believable. Set it up before tuning anything.

**Dataset**

- Split advisories by publish date: older ones for development, newer ones held out. Record the split in `manifest.json` and do not tune on the held-out set.
- A model may have seen published CVEs in training. Report results separately for advisories published after the model's training cutoff.
- Keep advisories for the same package in the same split.

**Tests**

| Question | Test |
|---|---|
| Can it learn a bug? | Share of advisories that produce an accepted rule |
| Can it find known bugs? | Rules learned from development advisories, run on held-out vulnerable versions |
| Does it avoid false alarms? | The same rules on the fixed versions |
| Does triage help? | Precision before and after triage, on labelled samples |
| Do proofs work? | Share of true findings that get a valid proof |
| Do patches work? | Share that pass every patch gate |

**Baselines:** existing Semgrep path traversal rules, and the LLM alone on the same code. If a baseline wins, publish that too.

Always report counts with percentages, such as `18 of 25 (72%)`, add confidence intervals, and include cost per proven finding and the main reasons for failure.

## 10. Build phases

Finish each phase and pass its check before starting the next.

| Phase | Build | Done when |
|---|---|---|
| 0. Base | Project setup, CLI, config, database, CI | `vh doctor` works and CI passes |
| 1. Sandbox | Containers, runner, canary checks, fixture apps | The vulnerable app is proven, the safe app is not, and the hostile package cannot reach the network, host files or secrets |
| 2. Ingest | Advisories, commits, date split | 30 advisories saved with code before and after |
| 3. Learn | Patterns, rules, gates | At least 10 accepted rules, and every rejection has a reason |
| 4. Scan and triage | Corpus, scanning, evidence checks | 50 packages scanned and 50 candidates labelled by hand |
| 5. Prove | Proof plans connected to the sandbox | A known, already-fixed CVE is reproduced from start to finish |
| 6. Patch | Fixes, extra attacks, test comparison | That same CVE is patched and passes every gate |
| 7. Evaluate | Held-out run, baselines, cost | `vh eval` rebuilds the results table |
| 8. Real use | 500 or more packages, human review | Each reviewed finding is confirmed or rejected by hand |
| 9. Publish | README, demo, write-up | A new user can run the demo by following the README |

The sandbox comes early on purpose: nothing from a package should run before it is ready.

**Smallest version worth showing:** phases 0 to 5 on one known CVE, plus the evaluation table.

## 11. Main risks

| Risk | Response |
|---|---|
| No new vulnerabilities are found | The benchmark and reproduced CVEs still stand as results |
| Too many false alarms | Strict definition, evidence checks, proof required |
| Rules copy one fix too closely | Test on held-out packages, not just the original |
| Package will not build | Mark `inconclusive`, record why, move on |
| LLM cost grows | Cheap filters first, caching, spending limit |
| Someone else finds the bug first | Check OSV and the latest code before reporting |
| Private findings leak | Gitignore, a CI check, no findings in public logs |

## 12. For the resume

Track these from the first day, and use only numbers you measured: advisories processed, rules accepted, packages scanned, precision before and after triage, findings proven, patches merged, CVEs assigned, and cost per proven finding.

Be ready to explain in an interview: why proof matters more than an LLM's opinion, how the sandbox could fail, how you avoided testing on data the model had seen, and which bugs the tool misses.
