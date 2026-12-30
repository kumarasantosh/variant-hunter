# VariantHunter

VariantHunter learns from path-traversal bugs (CWE-22) that have already been fixed in PyPI
packages, finds the same mistake in other packages, proves each candidate is really exploitable
inside a locked-down sandbox, and drafts a fix for a person to review. It never contacts
maintainers or publishes anything: every finding is a private draft.

The pipeline is one stage per verb:

| Stage | Command | What it does |
| --- | --- | --- |
| Ingest | `vh ingest` | Collect fixed CWE-22 advisories and split them into a development set and a held-out set. |
| Learn | `vh learn` | For each development advisory, ask the model for one Semgrep rule and keep it only if it fires on the vulnerable code, not the fixed code, and is quiet on safe code. |
| Scan | `vh corpus add`, `vh scan` | Download package source and run the learned rules to produce candidates. |
| Triage | `vh triage` | Judge each candidate against a four-part definition of a traversal (attacker input, file operation, missing check, boundary crossed). |
| Prove | `vh prove` | Drive the package's real entry point in a sandbox and let the host decide whether a secret outside the base folder was read or written. |
| Patch | `vh patch` | Draft a one-file fix and verify in the sandbox that it keeps normal use working while stopping every attack that was real on the vulnerable build. |
| Review | `vh review` | Rank what is ready for a person and show the evidence. A person approves or rejects. |
| Report | `vh report` | Write a private draft report for an approved finding. |

## Safety

- Target package code is only ever built or run inside the Docker sandbox, never on the host. The
  host only downloads source archives and dependency wheels (`pip download --only-binary=:all:`,
  which runs no package code).
- The proof container has no network, a read-only root, a process and memory limit, and a fresh
  random canary token each run. The host — not the proof code — decides the verdict, and the proof
  is rejected if it touches the secret itself or writes into the shared folders.
- Package code, comments, advisories and documentation are untrusted data. The tool never follows
  instructions found in them.
- Findings, proofs, downloaded packages and any API keys are never committed. `data/`, `findings/`
  and `config.toml` are git-ignored, and CI fails if any slips in.

## Requirements

- Python 3.13 and [uv](https://docs.astral.sh/uv/)
- [Semgrep](https://semgrep.dev/) on your `PATH` (`pipx install semgrep==1.190.0`)
- Docker, in a VM with no host folders mounted. The project uses a Colima profile:
  `colima start --profile vh --mount none --cpus 2 --memory 4 --disk 20 --activate=false`

```bash
uv sync
uv run vh setup   # builds the sandbox base image in the vh VM
```

## The model

The traversal judgements come from an LLM behind an interface with three providers, chosen in
`config.toml`:

- `claude` — the Claude API, model `claude-opus-5-6`. Authenticate with
  `ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart`
  Opus 5.6 needs 30-day data retention. A run reserves the worst-case cost before each call and
  stops before it can exceed the configured budget; pass `--yes` to approve paid calls.
- `manual` — the tool writes each question to `data/llm/questions/<stage>/` and reads the answer
  from `data/llm/answers/`. Used when no API key is available.
- `fake` — canned answers, for tests.

## Reproduce a known CVE end to end

CVE-2026-115355 is a path traversal in mistune's `include` directive (fixed in 3.3.0). With the
rules already learned (`vh learn`) and the sandbox built (`vh setup`):

```bash
uv run vh corpus add mistune==3.2.0        # the vulnerable version
uv run vh scan                             # a learned rule fires on Include.parse
uv run vh triage --finding <id>            # -> likely
uv run vh prove <id>                       # -> proven, in three fresh containers
uv run vh patch <id>                       # -> patched; the fix stops the attacks
uv run vh review <id>                      # read the evidence, then approve or reject yourself
```

The bundled sandbox self-test proves a deliberately vulnerable app the same way:

```bash
uv run pytest tests/integration/test_prove.py
```

## Development

```bash
./scripts/check.sh   # format, lint, types, and every test group
```

`WRITEUP.md` records what works, what is left, the main design decisions, and the measured
held-out results.
