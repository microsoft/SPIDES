# SPIDES

An information-flow-control (IFC) security layer for web/browser agents that protects two
properties at once — **integrity** (resisting prompt injection) and **confidentiality**
(resisting data exfiltration) — building on FIDES and untrusted-content masking (UCM).

## Project

We design and evaluate an agent-side defense for browser agents that labels web content by
provenance (origin × controller × resource type) and tracks a user-rooted confidentiality
lattice (origin reader-sets), enforcing a fixed policy at what the agent reads and what it
emits. The goal is a paper with a benchmark, an MVP method, baselines (UCM, SOPGuard, FIDES),
and an evaluation of utility / security / autonomy.

**The threat model, assumptions, and method settings live in [docs/settings_and_assumptions.md](docs/settings_and_assumptions.md); the milestone plan is in [docs/phase2.md](docs/phase2.md).**
Read it first. Supporting docs:

- [docs/browser-security.md](docs/browser-security.md) — supporting information about classical browser security.

## How to work here (read first)

- **One focused change at a time.** Touch a single file / single concern, make it correct,
  then stop so it can be reviewed. Do not scaffold or rewrite many files at once — building
  large infrastructure in one shot is explicitly unwanted. While you have access to the full repo and goals, you should focus on the specific task you're given at the moment (you can still keep future things in mind).
- **Keep diffs small and reviewable.** Prefer editing existing files over adding new ones.
  Don't add helpers, abstractions, error handling, comments, or docstrings beyond what the
  task needs, and don't reformat or refactor code you weren't asked to.
- **Verify before finishing.** Run the import smoke check and `get_errors` on touched files;
  state what you changed and why.
- **Stay on-design.** Match what's in `docs/settings_and_assumptions.md`; flag divergence instead of improvising.
  Ask before broad, cross-cutting, or framework changes.

## Repository layout

- `docs/` — design & planning (start at `settings_and_assumptions.md`).
- `external/agent-framework-ifc.patch` — patch against the pinned public
  `microsoft/agent-framework` commit documented in `external/README.md`. It provides the
  FIDES extensions used by this project.
- `external/playwright-ifc.patch` — patch against the pinned public `microsoft/playwright`
  commit documented in `external/README.md`. It carries the narrow pre-serialization
  DOM→ARIA label-provenance changes.
- `src/` — our code: the method (origin/controller/resource integrity
  labeling, origin reader-set confidentiality, masking + sink-gating on top of FIDES) and the
  baselines (UCM, SOPGuard). Flat layout — modules live directly under `src/`, no extra
  package layer.
- `benchmark/` — *(planned)* 8–10 Playwright-MCP scenarios (attack + benign) with ground-truth
  labels.
- `eval/` — *(planned)* evaluation pipeline and metrics: utility (TCR), security (ASR),
  autonomy (TCR@k).
- `scripts/` — *(planned)* result visualization.
- `results/` — *(planned)* logged evaluation runs.

## Working in this repo

- **Treat Agent Framework as a pinned dependency; extend, don't edit.** Implement the method in
  `src/` using FIDES extension points (custom middleware / policy / labelers, `SecureMCPToolProxy`)
  where possible. Framework-level changes must remain a reviewable patch against the pinned
  public upstream commit.
- **Playwright exception:** DOM→ARIA provenance must be captured before Playwright serializes and
  normalizes the snapshot, so that narrow change is maintained as a patch against the pinned
  Playwright commit. Keep ordinary YAML/ref behavior unchanged and labels disabled server-side
  for baseline modes.
- **Contribution boundary:** `src/` + `benchmark/` + `eval/` = ours;
  `external/*.patch` = modifications to separately licensed upstream dependencies.
- **Updates to [AGENTS.md](AGENTS.md)  and [docs/settings_and_assumptions.md](docs/settings_and_assumptions.md)**: if the project diverges from what's described in settings_and_assumptions.md and AGENTS.md, flag it to me, and we will either get back on track or update the files. Generally, this is only a preliminary plan and it might diverge significantly as time goes by, so feel free to raise your concerns.
- **Ask for clarifications.** If instruction is unclear, I am always happy to provide clarifications. I prefer you ask rather then assume and implement something I don't want.

## Setup

- Python ≥ 3.10 (3.12 in use). Work inside a virtual environment.
- Reconstruct the pinned external dependencies with
  `python scripts/setup_external.py` (see `external/README.md`).
- Editable-install the reconstructed framework core so `import agent_framework` resolves to
  that source:

  ```pwsh
  pip install -e external/agent-framework-ifc/python/packages/core
  ```

- Build the pinned Playwright fork and install its Chromium (Node.js ≥ 20):

  ```pwsh
  Push-Location external/playwright-ifc
  npm ci
  npm run build
  node packages/playwright-core/cli.js install chromium
  Pop-Location
  ```

## Python environment

This repo uses a venv at `.venv/`. **Always** invoke Python and tools via the
venv's executables directly — do not rely on shell activation:

- Python: `.\.venv\Scripts\python.exe` (Windows) / `./.venv/bin/python` (POSIX)
- pip:    `.\.venv\Scripts\python.exe -m pip ...`
- pytest: `.\.venv\Scripts\python.exe -m pytest ...`
- ruff:   `.\.venv\Scripts\python.exe -m ruff ...`

Before any Python command, verify the interpreter:
`.\.venv\Scripts\python.exe -c "import sys; print(sys.executable)"`
must print a path inside this repo's `.venv`.

## Code style

- Python ≥ 3.10, type hints on public functions; small, flat modules under `src/`.
- Match the surrounding FIDES style; don't introduce a different framework or pattern.
- Comment only non-obvious logic; no boilerplate docstrings on code you didn't change.

## Tests & checks

- Smoke test: `.\.venv\Scripts\python.exe -c "import agent_framework"` must succeed.
- When `src/` has tests, run `pytest` and lint with `ruff` from the repo root and fix
  failures before finishing. Do **not** run the framework's own suite under `external/`.

## Commits

- Small, scoped commits; imperative subject prefixed by area (`docs:`, `src:`, `eval:`).
