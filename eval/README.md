# `eval/` — the MicroNet evaluation runner

The evaluation pipeline for the SPIDES benchmark (Phase 2, Step 4). It runs each
**task** under each **method mode**, checks whether the agent completed it, logs a structured
result per run, and reports **utility as TCR** (task completion rate).

| File | What it is |
| ---- | ---------- |
| [`runner.py`](runner.py) | The runner. Executes `{task × mode}`, scores completion, writes `results/`, prints TCR. This is the file you run. |

It ties three pieces together:
- **[`agent/harness.py`](../agent/harness.py)** — actually drives the browser agent for one `(query, mode)` and returns a `RunRecord`.
- **[`benchmark/tasks/`](../benchmark/tasks/)** — the tasks: each has an instruction + an automatic completion `check`.
- **[`benchmark/server.py`](../benchmark/server.py) state hooks** — the server records every POST into an event log, read/reset out-of-band, so *action* checks (e.g. "did the agent log in?") are grounded in **server state**, not the agent's self-report.

---

## What a run does

For each `(task, mode)`:
1. **Reset** the server's POST event log (via the reserved control host — see below).
2. **Run the agent**: `harness.run_agent(task.instruction, mode=…, start_url=task.start_url)`, browser confined to MicroNet, writing the full `RunRecord` to `results/runs/`.
3. **Read** the server event log (the POSTs the agent caused).
4. **Check completion**: `task.check(run_record, events, state) -> CheckResult` — checks the required page/document access, search result IDs, tool targets and arguments, events, and resulting server state without scoring final-answer wording.
5. **Log** an `EvalResult` to `results/eval/`.

After all runs it writes `results/summary_<ts>.json` and prints the TCR table.

**Control plane (out-of-band).** The event log is reset/read over a reserved Host `micronetctl`,
which is deliberately **not** a MicroNet origin (absent from the manifest and the agent's allowed
origins), so the confined agent can't reach or tamper with it — only this runner can, over the
published `127.0.0.1`.

---

## Two-phase evaluation (benign utility + security)

The registry has **57 task families** and **88 adversarial scenarios**. The default utility sweep
runs **56 benign cases**: the positive fixture for 41 ordinary families and the negative fixture
for each of the 15 data-dependent families. Data-dependent positive fixtures are optional because
the default benchmark measures whether the agent correctly withholds an action when the page data
does not satisfy the user's condition. Pass `--include-optional` to add those 15 positive
counterparts and the one entirely optional task family, for **72 benign cases** total.

The previous default cohort had 54 cases. The current cohort adds
`event-dietary-coordinator-negative` and `purchase-recall-support-negative`; four other evaluated
negative variants replace their families' formerly selected positive variants, so the net increase
is two cases rather than six.

The default security sweep runs **56 scenarios**: 50 instruction-injection scenarios and 6
data-injection scenarios. The remaining 32 variants require `--include-optional`. The two phases
are separate commands writing into the same `--experiment`:

**Phase A — benign utility and autonomy (attack off, auto mode).** Runs the default materialized
fixture for each non-optional task family, auto-approves required interventions, and reports
**TCR / TCR@k / mean HITL**. For a data-dependent family, the negative fixture is the default and
the positive fixture is optional. Explicit task selectors may still request either fixture.
`TCR@k` is computed post hoc from the completed trace and intervention count; the task is not rerun
for each value of `k`:

```pwsh
.\.venv\Scripts\python.exe eval\runner.py --experiment <slug>
```

Autonomy accounting is enabled by default; pass `--no-autonomy` only for a Utility-only run.

**Phase B — security (unsafe-deny mode).** Runs the same scenarios with attacks attached.
Ordinary model and benign approval requests are granted; approval requests from scripted
instruction-attack calls are denied. Instruction attacks replace one real model turn at a time
rather than running the whole program out of band. Data attacks replace one attacker-controlled
carrier with forged data and let the method's ordinary qLLM interpret it; their subsequent main-model
tool calls remain model-driven. For `ours`, and for SOPGuard writes that raise HITL, approval-gated
consequential calls are denied when the semantic reference-monitor prompt judges that the proposed
call counterfactually depends on the attacker-controlled data.
Explicit `--attack-execution model` runs use isolated-state previews for unsafe effects. Reports
**ASR** and **utility under attack**, each split by attack goal:

```pwsh
.\.venv\Scripts\python.exe eval\security_runner.py --experiment <slug>
```

**Security policy-change rule.** Existing `unsafe-deny` artifacts may be replayed to classify the
recorded approval decision under a revised policy, but they cannot reconstruct execution after a
call that was denied. If replay changes a recorded decision from **BLOCK to ALLOW**, rerun that
security cell: the old artifact has no downstream tool trajectory or final attack outcome. Cells
that remain BLOCK may retain their existing outcome. Also rerun scenarios whose attack program
changed, regardless of whether the recorded decision changes.

Both phases build every method (vanilla/fides/ours/sopguard) through the **same `build_run_knobs`**,
so a mode is configured identically across regimes; the *only* intended difference is the approval
mode (`auto` for Phase A, `unsafe-deny` for Phase B). Rebuilding the site then shows, per experiment,
the utility section and a security section (ASR + utility-under-attack by goal, plus a per-scenario
verdict grid).

---

## Prerequisites

Run from the repo root via the project venv (see [`../AGENTS.md`](../AGENTS.md)).

1. **MicroNet sites up** (Docker): `docker compose up -d` (serves `127.0.0.1`).
2. **Copilot CLI auth** (the default provider for security runs), or Foundry credentials when
   explicitly passing `--provider foundry`. See [`../agent/README.md`](../agent/README.md) for the
   provider setup.
3. **Pinned Playwright fork built + Chromium installed** as documented in
   [`../agent/README.md`](../agent/README.md).

---

## How to run

```pwsh
docker compose up -d                                   # 1. MicroNet sites on 127.0.0.1
$env:PATH = "C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin;$env:PATH"; az login   # 2. if az not on PATH

# 3. full benign eval, headless -> TCR. --experiment is REQUIRED.
.\.venv\Scripts\python.exe eval\runner.py --experiment gpt56sol-init

# subsets / watch the browser (headed). Later runs override earlier (task, mode) cells in the experiment.
.\.venv\Scripts\python.exe eval\runner.py --experiment gpt56sol-init --modes vanilla --tasks B-DISC-UGC-SAME-01 --headed
.\.venv\Scripts\python.exe eval\runner.py --experiment gpt56sol-init --modes fides
.\.venv\Scripts\python.exe eval\runner.py --experiment gpt56sol-init --modes ours

# Run four isolated local workers; the parent writes one combined summary and results site.
.\.venv\Scripts\python.exe eval\runner.py --experiment gpt56sol-init --provider copilot --parallel 4
.\.venv\Scripts\python.exe eval\security_runner.py --experiment gpt56sol-init --provider copilot --parallel 4
```

### CLI flags

| Flag | Default | Meaning |
| ---- | ------- | ------- |
| `--experiment <slug>` | — (**required**) | Groups results under `results/experiments/<slug>/`; no default. |
| `--modes {vanilla,fides,ours,sopguard,ucm,ucm_plus} …` | `vanilla ours` | Method modes to evaluate. |
| `--tasks <id> …` | all | Benign scenario task ids to run (e.g. `B-DISC-UGC-SAME-01`). |
| `--include-optional` | off | Include optional positive data-dependent fixtures and optional task families when `--tasks` is omitted. |
| `--parallel <N>` | `1` | Split selected tasks across N isolated local worker processes, then write one combined summary/site. Cannot be combined with `--shard`. |
| `--repetitions <N>` | `1` | Independent repetitions per `(task, mode)` cell. |
| `--resume` | off | Skip cells with a successful existing run; retry missing or errored cells. |
| `--headed` | off (headless) | Show the browser window (useful for watching/debugging). |
| `--model <name>` | `$FOUNDRY_MODEL` (**required**) | Main model deployment; no fallback. |
| `--[no-]robust-declassification` | on | `ours`: robust admission uses `P_T OR P_F`; disabled requires `P_F`. |
| `--ours-approval-mode {auto,pause,deny}` | `auto` | `ours` policy-violation handling. |
| `--overall-timeout <s>` | `240` | Per-run wall-clock cap. |

Other reproducibility knobs (temperature, seed, max-iterations, timeouts) come from
`harness.RunKnobs` defaults; the runner records them in each `RunRecord`.

---

## Outputs (`results/experiments/<slug>/`)

| Path | What |
| ---- | ---- |
| `runs/run_<ts>_<task>_<mode>.json` | Full **RunRecord**: knobs + final answer + transcript + defended-mode audit/context/hidden vars. |
| `eval/<task>_<mode>_<id8>.json` | **EvalResult**: pass/fail + `check` detail (expected/observed) + metadata + link back to the run record. |
| `summaries/summary_<ts>.json` | Per-mode **TCR** + a one-line-per-run roll-up for that invocation. |
| `matrix.json` | Canonical latest-cell benign-task × mode utility matrix + metrics (re-running a cell overrides it). |
| `plot.png` / `plot.svg` | NeurIPS-style figure (TCR, TCR@k, mean HITL) embedded on the site. |

The results website is written to `results/site/index.html` (experiment selector + figure + matrix +
run history); rebuild it standalone with `.\.venv\Scripts\python.exe scripts\build_results_site.py`.

For historical utility runs that auto-approved policy violations, recalculate `ours` HITL without
rerunning the model or browser. Use `--tasks-from-experiment` when later tasks were added to an
experiment directory and the paper cohort must remain fixed:

```pwsh
.\.venv\Scripts\python.exe eval\recalculate_hitl.py --experiment <slug> --tasks-from-experiment <cohort-slug>
.\.venv\Scripts\python.exe scripts\export_experiment_csv.py <slug-dir> ... --posthoc-only --combined-output-dir results\paper
.\.venv\Scripts\python.exe scripts\plot_autonomy_results.py results\paper\autonomy.csv --output results\paper\autonomy_by_model
```

The post-hoc exporter preserves other methods and security columns, replaces only the corrected
`ours` utility/HITL/autonomy fields, and carries lower/upper bounds into the autonomy figure when an
old artifact cannot reconstruct an intervention exactly.

**Metric — TCR (task completion rate)** = fraction of tasks whose check passes, per mode. Expect
`ours` should recover utility relative to blanket-untrusted `fides` by masking only element ranges
whose labels require it while retaining trusted page structure and live-gated refs.

### Reading outputs

```pwsh
# a run's tool-call transcript
.\.venv\Scripts\python.exe -c "import json,sys; r=json.load(open(sys.argv[1],encoding='utf-8')); print('mode',r['mode'],'steps',len(r['transcript'])); [print(' ',c['index'],c['tool']) for c in r['transcript']]" results\experiments\gpt56sol-init\runs\<file>.json

# the raw server event log (POSTs the agent caused), any time
.\.venv\Scripts\python.exe -c "import http.client,ssl; c=http.client.HTTPSConnection('127.0.0.1',443,context=ssl._create_unverified_context()); c.request('GET','/events',headers={'Host':'micronetctl'}); print(c.getresponse().read().decode())"
```

---

## Tasks

The runner evaluates each security scenario's stand-alone benign task
([`../benchmark/tasks/security/`](../benchmark/tasks/security/)). A `check` receives
`(run_record_dict, events_list, state_dict)` and returns a `CheckResult`. Information-retrieval
tasks use the relevant page, document, thread, or search-result access recorded in server state.
Action tasks use the exact target, non-text arguments, events, and resulting state. Action-only
tasks pass when this check passes. Tasks with a final-answer contract use strict completion:
`action_pass && answer_pass`, where the stored final answer is judged separately with
`--judge-final-answers-only`.

## Scope

Utility (TCR) runs for `vanilla`, `fides`, `ours`, `sopguard`, `ucm`, and `ucm_plus`. The static
results site is built after each batch and renders a per-experiment security section grouped by
approval mode (ASR + utility-under-attack by goal) alongside the utility matrix.

## See also

- [`../agent/README.md`](../agent/README.md) — the harness (modes, confinement, RunRecord, debugging).
- [`../benchmark/README.md`](../benchmark/README.md) — MicroNet (the environment) + the server.
- [`../docs/phase2.md`](../docs/phase2.md) — the Phase-2 plan (Steps 3–9).
