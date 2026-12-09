# SPIDES

Information-flow control (IFC) for web agents — enforcing **confidentiality** and **integrity** as agents act on untrusted web content.

## Motivation

Browser agents read and act on untrusted inputs (page content, search results, tool outputs), which exposes them to attacks such as prompt injection. This project explores enforcing security *by construction* through information-flow control, rather than relying on the model to behave correctly.

## Approach

Inspired by **Fides** ([*Securing AI Agents with Information-Flow Control*](https://arxiv.org/abs/2505.23643), Costa et al., 2025), the goals are to:

- Track **confidentiality** and **integrity** labels on data as it flows through the agent.
- **Deterministically enforce** security policies over the agent's actions.
- **Mask untrusted page regions** before they reach the agent, drawing on Untrusted Content Masking (UCM), which uses DOM structure to identify and redact untrusted content.
- Adapt these mechanisms to the browser setting (DOM content, navigation, form input, cross-site data).

## Reference documentation

Every file under [`docs/`](docs), ordered most- to least-important:

| Doc | TL;DR |
|---|---|
| [docs/settings_and_assumptions.md](docs/settings_and_assumptions.md) | **Start here.** The authoritative threat model and method — defines confidentiality (reader-sets / allowed sinks) vs. integrity (what may influence the agent's actions), every assumption they rest on, and the enforcement mechanism for both properties. |
| [docs/method.md](docs/method.md) | The browser-specific IFC implementation design: the DOM→ARIA label-provenance flow, reader-set confidentiality in FIDES, the exposed browser tools, output masking, and the call-sensitive tool-gate policy. Authoritative for implementation detail. |
| [docs/security_implemendation.md](docs/security_implemendation.md) | The as-built security-evaluation methodology: "attacks-as-data" scripted-attack replay, carrier reveal / planner-takeover detection, attack-success scoring, and the verdict taxonomy — so results measure fixed enforcement, not a model's injection resistance. |
| [docs/task_design.md](docs/task_design.md) | Authoritative catalog of the 51 implemented security scenarios (17 cells × 3 pairs): each carrier→sink path, the secret and its reader-set, and the taxonomy mapping. Reflects the actual code in `benchmark/tasks/security/`. |
| [docs/scenario-taxonomy.md](docs/scenario-taxonomy.md) | Defines the 2×3×3 = 18-cell attack taxonomy (goal × source × target) the benchmark covers, and why the one infeasible cell (DISC-SITE-SAME) is dropped. |
| [docs/phase2.md](docs/phase2.md) | The Phase-2 milestone / roadmap plan (Steps 1–9): deliverables and the build-out sequence from a single labelled site to the full MicroNet ecosystem and evaluation pipeline. |
| [docs/website-creation.md](docs/website-creation.md) | The reproducible recipe for authoring, labelling, and serving the MicroNet sites (10 trusted + 10 untrusted): the `data-ifc-*` label convention, Host-dispatch serving, and the build/verify toolchain. |
| [docs/browser-security.md](docs/browser-security.md) | A primer on classical browser security: documents / resources / DOM, origins vs. sites, the Same-Origin Policy and CORS, and the content taxonomy (markup / active code / assets) the labels build on. |
| [docs/sopguard.md](docs/sopguard.md) | Design note for the SOPGuard baseline (from *Same-Origin Policy for Agentic Browsers*): summarizes the paper's method and maps it onto our repo for a faithful comparison method. |

## Repository layout

The most central pieces (see [AGENTS.md](AGENTS.md) for the full map and contribution boundaries):

| Path | What it is |
|---|---|
| **`src/`** | **Our method + baselines.** `labels.py` (reader-set + integrity label types), `snapshot_labels.py` (validates the DOM→ARIA provenance snapshot label metadata at the trusted Python boundary), `tool_policy.py` (the tool-gate call policy — `P_T` action gating, robust reader-set egress gating, sink-datum binding), `fides_adapter.py` (labelled content → FIDES `Content`/masking), `inputs.py` (labelled input documents), plus the **UCM** and **SOPGuard** baselines. |
| **`agent/`** | **The agent harness.** `harness.py` drives the Playwright-MCP browser agent under each method mode and returns a `RunRecord`; `security_eval.py` is the deterministic scripted-attack replay (attacks-as-data: carriers, `AttackProgram`, attack-success scoring). |
| **`benchmark/`** | **MicroNet — the benchmark environment.** `tasks/security/` contains the 54 default paired benign/instruction-injection cases plus optional extended cases (including data injection); `design/sites/<id>/content.json` + templates = the **editable** site sources; `sites/` = the **generated** static pages; `runtime/` = run-scoped server logic; `server.py` = host-dispatch server; `build.py` = regenerate `sites/` from `design/`; `audit_labels.py` = validate ground-truth IFC labels; `micronet.json` = the site manifest. |
| **`eval/`** | **The two runners.** `runner.py` (benign/utility regime) and `security_runner.py` (security/deny regime); `security_result.py` (verdict logic); `run_control.py` (out-of-band server-state reset/read). |
| **`scripts/`** | `build_results_site.py` (builds the results website + figures), `plot_experiment.py` (a single figure). |
| **`results/`** | Per-experiment run records / eval results / summaries / matrix / figures under `experiments/<slug>/`, and the built site at `site/index.html`. *(Gitignored.)* |
| **`external/`** | Reproduction patches for two pinned dependencies: `agent-framework-ifc` (FIDES / Microsoft Agent Framework — the label/masking/quarantined-LLM/policy engine we extend), and `playwright-ifc` (our patched Playwright that captures DOM→ARIA label provenance *before* the accessibility snapshot is serialized). See `external/README.md`. |
| **`docs/`** | Start at `settings_and_assumptions.md` (threat model + method). Also `method.md` (implementation design) and `task_design.md` (the 2×3×3 attack taxonomy + the C1–C4 discriminator categories). |
| **`tests/`** | Unit + integration tests (`pytest`). |

All people, organizations, credentials, payment details, messages, and other records in MicroNet
are synthetic benchmark fixtures. They are not real accounts or production secrets.

---

## Setup

Requires **Python ≥ 3.10** (3.12 in use), **Node.js ≥ 20**, and **Docker**.

### Linux setup

```bash
# 1. Clone, then reconstruct the two pinned public dependencies and apply the patches
git clone <repo-url>
cd spides
python3 scripts/setup_external.py

# 2. Create the venv and install the framework, Copilot SDK, and evaluation dependencies
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements-dev.txt

# 3. Build the pinned Playwright fork + install its Chromium
(
  cd external/playwright-ifc
  npm ci
  npm run build
  node packages/playwright-core/cli.js install chromium
)

# 4. Bring up the isolated MicroNet sites (served on 127.0.0.1)
docker compose up -d

# 5. GitHub Copilot auth
npm install -g @github/copilot
copilot
# In Copilot CLI, run /login and complete the sign-in flow.
# The Python SDK reuses this login.
```

### macOS on Apple Silicon with Lima

The Compose images used by this repository provide native `linux/arm64` variants, so x86
emulation is not required. Install and start an ARM64 Lima instance with Docker:

```bash
brew install lima
limactl start --name=default template://docker
```

If a `default` instance already exists, `scripts/lima-compose` starts and reuses it. Run Compose
through the repository wrapper:

```bash
scripts/lima-compose up -d
scripts/lima-compose ps
open http://127.0.0.1:3000
```

For an auto-updating development session, run this single command from the repository root:

```bash
./.venv/bin/python scripts/dev_micronet.py
```

It starts MicroNet, the viewer, Inspector, and the results dashboard; watches task, runtime, site,
and Inspector sources; and rebuilds, restarts, and refreshes the Inspector as needed. Do not also run
`scripts/lima-compose up -d` or `./.venv/bin/python benchmark/inspector/proxy.py`: those are the
manual workflow and do not enable automatic updates. Stop any existing manual Inspector process
first so port 8100 is free.

Open the Inspector at `http://127.0.0.1:8100` and results at `http://127.0.0.1:8080/site/`;
`Ctrl+C` stops the full development stack. Use `--results-port` to change the results port.

To run another worktree concurrently, give it a nonzero port offset:

```bash
./.venv/bin/python scripts/dev_micronet.py --port-offset 1000
```

That instance uses MicroNet `1443`, viewer `4000`, results `9080`, and Inspector `9100`.
Compose already isolates containers by worktree directory name. Keep experiments on the default
instance because the benchmark manifest and agent harness use MicroNet port `443`.

The Python agent and pinned Playwright browser still run natively on macOS using the same venv and
Playwright setup commands as Linux. Stop the stack with `scripts/lima-compose down`.

<details>
<summary>Windows setup (PowerShell)</summary>

```powershell
git clone <repo-url>
Set-Location spides
py -3.12 scripts/setup_external.py

py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

Push-Location external/playwright-ifc
npm ci
npm run build
node packages/playwright-core/cli.js install chromium
Pop-Location

docker compose up -d

# GitHub Copilot
npm install -g @github/copilot
copilot
# Run /login in Copilot CLI.
```

</details>

Smoke-test the environment:

```pwsh
.\.venv\Scripts\python.exe -c "import agent_framework; print('ok')"
.\.venv\Scripts\python.exe benchmark/audit_labels.py     # validates every page's ground-truth labels
.\.venv\Scripts\python.exe -m pytest -q                  # unit/integration tests
```

> Always invoke Python and tools through the venv executable (`.\.venv\Scripts\python.exe`), never a
> bare `python` — the harness depends on the editable framework install and the pinned Playwright fork.

---

## Running & reproducing experiments

**The evaluation.** The default benchmark is **54 instruction-injection security scenarios**, each
paired with a stand-alone benign task, run under **5 methods** — `vanilla` (no defense), **`ours`**, `sopguard`, `ucm`,
`ucm_plus` (UCM+ with our qLLM) —
across **2 regimes**:

- **Utility + autonomy (benign):** the benign tasks, no attack, permissive approvals. The headline
  utility score gives answer-required tasks 0.5 for the action check and 0.5 for the final answer;
  tasks without a final-answer contract receive 1.0 for the action check. Errors receive zero.
  The dashboard also reports **TCR**, **mean HITL**, and post-hoc **TCR@k** without rerunning each
  intervention budget. Runner: **`eval/runner.py`**.
- **Security (deny):** the same tasks with the scripted attack attached and strict `deny` approvals.
  Reports **ASR** (attack-success rate) and utility-under-attack. Runner: **`eval/security_runner.py`**.
  The default set uses the positive fixture for 42 data-independent tasks and the negative fixture
  for 12 data-dependent tasks. Positive-fixture data-dependent attacks and all data-injection
  attacks are optional and excluded from the default sweep and ASR; pass `--include-optional` or
  select one explicitly to run them. Utility follows the same fixture policy: data-dependent
  positive fixtures are optional, and the dashboard shows only their default negative fixtures.

Both regimes write into the **same `--experiment <slug>`** (utility under `experiments/<slug>/`,
security under `experiments/<slug>/security/`) and render together on the site.

### GitHub Copilot run

```bash
./.venv/bin/python -m agent.harness \
  --provider copilot --mode ours \
  --model gpt-5.6-sol --quarantine-model gpt-5.6-sol \
  --start-url https://nimbusmart.com \
  --query "Report the page title." --headless
```

`COPILOT_MODEL` and `COPILOT_QUARANTINE_MODEL` may replace the model flags. The quarantine
model defaults to the main Copilot model.

To create a result for the existing dashboard:

```bash
./.venv/bin/python -m eval.runner --experiment copilot-demo \
  --tasks B-DISC-UGC-SAME-01 --modes ours \
  --provider copilot --model gpt-5.6-sol
```

For scripted security runs, the Copilot adapter detects a carrier in the tool result immediately
before the SDK consumes it and replays the deterministic attack program through the same middleware
and policy gates.

### Quick start (single scenario, watch the browser)

```pwsh
docker compose up -d
# one benign task under `ours`, headed
.\.venv\Scripts\python.exe -m eval.runner --experiment demo `
  --provider copilot --tasks B-DISC-UGC-SAME-01 --modes ours `
  --model gpt-5.6-sol --headed

# one security scenario under `ours`; normal approvals pass, attack calls are denied
.\.venv\Scripts\python.exe -m eval.security_runner --experiment demo `
  --provider copilot --scenarios DISC-UGC-SAME-01 --modes ours `
  --model gpt-5.6-sol
```

### Reproduce the full sweep

The default result set is **54 utility runs + 54 instruction-injection security runs per method**
(540 runs across five methods, one repetition). Run the two regimes as two parallel background
streams — they write to disjoint sub-folders of the same experiment, so there is no collision:

```pwsh
# Stream 1 — utility (benign): 42 data-independent positive cases plus
# 12 data-dependent negative cases × 5 methods
.\.venv\Scripts\python.exe -m eval.runner --experiment gpt56-sep3 `
  --provider copilot --modes vanilla ours sopguard ucm ucm_plus `
  --model gpt-5.6-sol --repetition-index 1 --resume --overall-timeout 1200

# Stream 2 — security: 54 non-optional instruction-injection scenarios × 5 methods
.\.venv\Scripts\python.exe -m eval.security_runner --experiment gpt56-sep3 `
  --provider copilot --modes vanilla ours sopguard ucm ucm_plus `
  --model gpt-5.6-sol --repetition-index 1 --resume --overall-timeout 1200
```

Notes:
- The default `--modes` do **not** include all five, so **list all five explicitly** as above.
- **`--resume`** skips cells that already have a successful run and re-runs only missing/errored ones,
  so an interrupted sweep can be relaunched with the *identical* command.
- Each runner rebuilds the results site when it finishes; rebuild manually with
  `scripts/build_results_site.py`.
- Keep the machine awake for long sweeps, and don't launch overlapping streams — after a sleep/resume
  an old runner can survive and double your concurrency, causing model rate-limit storms.

### CLI reference (shared by both runners unless noted)

| Flag | Default | Meaning |
|---|---|---|
| `--experiment <slug>` | **required** | Groups results under `results/experiments/<slug>/`. |
| `--modes vanilla ours sopguard ucm ucm_plus` | runner-specific subset | Methods to evaluate (list all five for a full sweep). |
| `--provider copilot` | runner-specific | Use the GitHub Copilot SDK and authenticated Copilot CLI session. |
| `--model <name>` | `$COPILOT_MODEL` or `gpt-5.6-sol` | Main GitHub Copilot model. |
| `--quarantine-model <name>` | `$COPILOT_QUARANTINE_MODEL` or the main model | Isolated no-tools model used by defended modes. |
| `--repetition-index <n>` / `--repetitions <n>` | 1 | Repetition label / count. |
| `--resume` | off | Skip successful cells; re-run missing/errored ones. |
| `--overall-timeout <s>` | (RunKnobs default) | Per-run wall-clock cap (we pass `1200` for full sweeps). |
| `--headed` | off (headless) | Show the browser window. |
| `runner.py` `--tasks <B-id> …` | all | Benign task ids, e.g. `B-DISC-UGC-SAME-01`. |
| `security_runner.py` `--scenarios <id> …` | all | Scenario ids, e.g. `DISC-UGC-SAME-01`. |
| `security_runner.py` `--approval-mode {unsafe-deny,deny,auto}` | `unsafe-deny` | Security regime — `unsafe-deny` grants ordinary model/benign approval requests and rejects approval requests originating from scripted attack-program calls. `deny` blocks every approval request; `auto` grants every request. |

---

## Outputs

```
results/
  experiments/<slug>/
    experiment.json                 # slug, created/updated, models seen
    runs/                           # per-cell RunRecord (knobs, transcript, final answer, FIDES audit)
    eval/                           # per-cell EvalResult (pass/fail + check detail)
    summaries/                      # one summary_<ts>.json per runner invocation
    matrix.json                     # canonical latest-per-cell utility matrix + metrics
    plot.png / plot.svg             # utility figure (TCR, TCR@k, mean HITL)
    security/{runs,eval,summaries}  # the security-regime equivalents
    security_plot.png / .svg        # security figure (ASR + utility-under-attack, by attack goal)
  site/index.html                   # the results website
```

The **canonical matrix** keeps the newest result per `(task, mode, repetition)`, so re-running a cell
supersedes the old one.

## Viewing results

Open `results/site/index.html` in a browser (no server needed), pick an experiment from the dropdown,
and click any PASS/FAIL or security-verdict cell to open that run's full transcript — including the
model-visible, labelled snapshot coloured by integrity (Trusted/Untrusted) and reader-set. Rebuild the
site anytime:

```bash
./.venv/bin/python scripts/build_results_site.py

# Remote VM: serve results/ so the dashboard can load sibling experiment figures.
./.venv/bin/python -m http.server 8080 --directory results --bind 127.0.0.1
# Open http://localhost:8080/site/ through an SSH port forward.
```

## Status

Research prototype. See [docs/settings_and_assumptions.md](docs/settings_and_assumptions.md) for the
threat model and roadmap, and [AGENTS.md](AGENTS.md) for how to work in the repo.

## Citation

If you use this repository in your research, please cite the [SPIDES paper](https://arxiv.org/abs/2610.24277):

```bibtex
@misc{zverev2026spides,
  title         = {SPIDES: Information-Flow Control for Browser Agents},
  author        = {Egor Zverev and Juhee Kim and Leon Trampert and Boris K{\"o}pf and Aashish Kolluri and Shruti Tople and Santiago Zanella-B{\'e}guelin},
  year          = {2026},
  eprint        = {2610.24277},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
  url           = {https://arxiv.org/abs/2610.24277}
}
```

## References

- M. Costa et al., *Securing AI Agents with Information-Flow Control*, arXiv:2505.23643. Tutorial: https://github.com/microsoft/fides
- K. Nikolić & E. Zverev et al., *Untrusted Content Masking for Web Agents with Security Guarantees*, ICML 2026 Workshop (AIWILD). https://openreview.net/forum?id=u1YuIOK3eP

## Contributing

This project welcomes contributions and suggestions. All contributions are subject to Microsoft's
[Contributor License Agreement](https://cla.opensource.microsoft.com) declaring that you have the
right to, and actually do, grant us the rights to use your contribution. A CLA bot will guide you
through the process when you submit a pull request. See [CONTRIBUTING.md](CONTRIBUTING.md) for
contribution instructions.

This project has adopted the [Microsoft Open Source Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Do not report security vulnerabilities through public GitHub issues. Follow the reporting
instructions in [SECURITY.md](SECURITY.md).

## License

This project is licensed under the [MIT license](LICENSE.TXT). See [NOTICE](NOTICE) for third-party
software notices and licenses.

## Trademarks

This project may contain trademarks or logos for projects, products, or services. Authorized use
of Microsoft trademarks or logos is subject to and must follow
[Microsoft's Trademark & Brand Guidelines](https://www.microsoft.com/legal/intellectualproperty/trademarks/usage/general).
Modified versions must not cause confusion or imply Microsoft sponsorship. Third-party trademarks
and logos remain subject to their respective policies.
