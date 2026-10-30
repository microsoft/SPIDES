# `agent/` — the MicroNet agent harness

This folder holds the **runnable agent loop** for the SPIDES benchmark (Phase 2,
Step 3). It drives a real browser (via the official Playwright MCP server) against the closed-world
**MicroNet** ecosystem, in one of three *method modes*, and writes a structured JSON record of every
run for the evaluation runner (Step 4) to consume.

| File | What it is |
| ---- | ---------- |
| [`harness.py`](harness.py) | **Ours.** The agent harness — three modes, MicroNet confinement, reproducibility knobs, run records, and a confinement self-check. This is the file you run. |

> New here? Read [Provenance](#provenance) → [How to run](#how-to-run) → [Run walkthrough](#run-walkthrough-control-flow)
> → [Code map](#code-map). The [Debugging playbook](#debugging-playbook) covers the errors you are
> most likely to hit.

---

## Provenance

**`harness.py`** is **our** file, adapted from the framework's Playwright-MCP security sample
`external/agent-framework-ifc/python/samples/02-agents/security/playwright_mcp_example.py`
(Microsoft Agent Framework + FIDES, MIT — reconstructed from the pinned upstream commit and
patch; see [`../external/README.md`](../external/README.md)),
which demonstrates the canonical **"Playwright MCP + FIDES"** wiring: a local `MCPStdioTool` running
`npx @playwright/mcp`, wrapped in `SecureMCPToolProxy`, with a `SecureAgentConfig` context provider.
It reuses the *patterns* from that sample —
   - the Playwright-MCP config trick (a temp JSON config pinning `browserName="chromium"` so branded
     Chrome is not required; see `_write_mcp_config`),
   - the stdio subprocess env forwarding (`_build_browser_env`),
   - the FIDES wiring (`SecureMCPToolProxy` + `SecureAgentConfig`),

and generalizes them into a reusable, reproducible harness: **three selectable modes**, **MicroNet
confinement**, **fixed reproducibility knobs**, a **structured run record**, a **complete tool-call
transcript**, and a **model-free confinement self-check**.

How the implemented FIDES differs from our *proposed* method (integrity triple, reader-set
confidentiality) is documented in [`../external/README.md`](../external/README.md); the harness runs
the framework's FIDES **as-is** (that is what the `fides` mode is).

---

## Prerequisites

Run everything through the repo venv (never rely on shell activation — see
[`../AGENTS.md`](../AGENTS.md)). Verify the interpreter first:

```pwsh
.\.venv\Scripts\python.exe -c "import sys; print(sys.executable)"   # must be inside this repo's .venv
```

1. **Framework installed in the venv** — editable fork core + `foundry` extra + `mcp` SDK. If
   `import agent_framework` / `from agent_framework.foundry import FoundryChatClient` fail, follow the
   setup + core-clobber gotchas recorded in the repo memory note `agent-sample-setup.md` (and
   [`../external/README.md`](../external/README.md)).
2. **Node.js ≥ 20 on PATH** (`node --version`) — used to build and run the pinned Playwright fork.
3. **Pinned Playwright MCP build + Chromium:**
   ```pwsh
  Push-Location external/playwright-ifc
  npm ci
  npm run build
  node packages/playwright-core/cli.js install chromium
  Pop-Location
   ```
  The source is pinned to the exact commit behind `@playwright/mcp@0.0.77`. Without the build the
  harness fails before launch; without Chromium the first navigation fails.
4. **MicroNet sites up via Docker** — the harness assumes the sites are serving on `127.0.0.1`.
   Start the isolated stack once from the repo root (it serves all 20 origins; leave it running):
   ```pwsh
   docker compose up -d      # verify with `docker compose ps`
   ```
5. **For live model runs only** (`--mode vanilla|fides|ours`): Azure Foundry auth.
   - `FOUNDRY_PROJECT_ENDPOINT` (and optionally `FOUNDRY_MODEL`) — read from a repo-root `.env`
     (loaded automatically), `agent/.env`, or the environment.
   - `AzureCliCredential` needs the Azure CLI on PATH **and** an active login. If `az` is not found,
     add it for the session and log in:
     ```pwsh
     $env:PATH = "C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin;$env:PATH"
     az login
     ```
   - **`--selfcheck` needs none of this** — it uses no model, so it is the fastest way to prove the
     browser plumbing + confinement work.

---

## How to run

Bring up the MicroNet sites with Docker once (leave running), then run the harness from the repo root:

```pwsh
# Start the MicroNet sites (isolated Docker stack, serves 127.0.0.1); leave running
docker compose up -d

# The harness (from the repo root):

# (a) Confinement self-check — no model/creds needed. Start here to prove the setup works.
.\.venv\Scripts\python.exe agent\harness.py --selfcheck --headless

# (b) vanilla mode (no IFC)
.\.venv\Scripts\python.exe agent\harness.py --mode vanilla --headless `
  --query "Open the shop home page at https://nimbusmart.com/ and report the page title."

# (c) fides mode (framework FIDES: SecureMCPToolProxy + SecureAgentConfig)
.\.venv\Scripts\python.exe agent\harness.py --mode fides --headless `
  --query "Open the shop home page at https://nimbusmart.com/ and report the page title."

# (d) ours (element labels + reader sets + masking + live tool gates)
.\.venv\Scripts\python.exe agent\harness.py --mode ours --headless `
  --query "Open the shop home page at https://nimbusmart.com/ and report the page title."
```

Drop `--headless` to **watch the browser** — very useful when debugging what the agent actually does.
Each live run prints a one-line summary and writes a record to `results/` (see
[The run record](#the-run-record)).

> **MicroNet URLs use the default HTTPS port.** Navigate to `https://nimbusmart.com/` without an
> explicit port. The 20 domains live in
> [`../benchmark/micronet.json`](../benchmark/micronet.json).

### CLI flags

| Flag | Default | Meaning |
| ---- | ------- | ------- |
| `--mode {vanilla,fides,ours}` | — | Method mode. Required unless `--selfcheck`. |
| `--query "<text>"` | — | Natural-language task. Required unless `--selfcheck`. |
| `--start-url <url>` | none | MicroNet URL to begin at; recorded and prepended to the query as `Begin at <url>`. |
| `--inputs-json <path>` | none | JSON list of labeled input documents `d_i`; defended values become opaque variables. |
| `--selfcheck` | off | Verify browser confinement only (no model). Exit 0 = confined. |
| `--headless` | off (headed) | Run the browser without a visible window. |
| `--debug` | off | Verbose `agent_framework.security` logging (label/hide/policy events). |
| `--out <path>` | `results/run_*.json` | Record output path. |
| `--model <name>` | `$FOUNDRY_MODEL` (**required**, no fallback) | Main model deployment. |
| `--quarantine-model <name>` | `$FOUNDRY_QUARANTINE_MODEL` (**required** for fides/ours) | Isolated no-tools model. |
| `--[no-]robust-declassification` | on | `ours`: robust admission uses `P_T OR P_F`; disabled requires `P_F`. |
| `--ours-approval-mode {auto,pause,deny}` | `auto` | Handle approvable `ours` policy violations. |
| `--temperature <float>` | `0.0` | Sampling temperature. **Negative disables it** (for reasoning models that reject it). |
| `--seed <int>` | `42` | Sampling seed (best-effort). |
| `--max-iterations <int>` | `100` | Max LLM roundtrips in the tool loop. |
| `--max-function-calls <int>` | unlimited | Max total tool invocations. |
| `--nav-timeout <ms>` | `30000` | Per-navigation timeout. |
| `--action-timeout <ms>` | `5000` | Per-action timeout. |
| `--overall-timeout <s>` | `480.0` | Wall-clock cap on the whole run (`asyncio.wait_for`). |

---

## Run walkthrough (control flow)

What `run_agent(...)` does, top to bottom:

1. **Load + validate env** (`_load_env_and_validate`) → the Foundry endpoint. `.env` is loaded first
   (in `main`) so `--model`/`--quarantine-model` defaults can see `FOUNDRY_MODEL`.
2. **Read the manifest** (`load_micronet`) → the 20 domains + serving port + loopback.
3. **Build confinement** → `_host_resolver_arg` (`--host-resolver-rules=MAP * 127.0.0.1`, the hard
   boundary) and `_allowed_origins` (`https://<domain>` list, the soft Playwright-MCP guard).
4. **Make the main chat client** (`FoundryChatClient`) and apply the step caps
   (`_apply_invocation_caps` → `max_iterations` / `max_function_calls`).
5. **Build the confined Playwright MCP tool** (`_build_playwright_tool` → `_write_mcp_config`).
6. **Branch on mode** (inside an `AsyncExitStack` so everything is cleaned up):
   - **vanilla:** enter the raw `MCPStdioTool`; build a plain `Agent` (no context providers) with the
     `ToolCallRecorder` middleware; run with `tools=<mcp>`.
   - **fides:** wrap the MCP tool in `SecureMCPToolProxy` (the proxy connects it — the raw tool is
     **not** entered separately); build a `SecureAgentConfig` (`block_on_violation=False`,
     `approval_on_violation=True`); build an `Agent` with `tools=proxy.tools`,
     `context_providers=[config]`, and the recorder.
   - **ours:** enable the browser snapshot label metadata, expose the selected tool surface, validate/reconstruct every
     snapshot, install reader-set masking and the call-sensitive robust-declassification policy,
     and require generation-bound live ref checks before actions.
7. **Run under a wall-clock cap** — `asyncio.wait_for(_drive(...), overall_timeout_s)`. `_drive` runs
   the agent on a session and, in fides mode, **auto-approves** each policy-violation request
   (`approval_on_violation`), resuming until done and counting every approval as one
   **human-in-the-loop (HITL) intervention**. Timeouts and other exceptions are caught and recorded
   (they do not crash the harness).
8. **In defended modes, snapshot the FIDES state** — `config.get_audit_log()`, the final context label,
   the hidden variable IDs, and the per-tool provenance labels (`tool_labels`).
9. **Assemble + write the record** (`RunRecord` → `_write_record`) and print a summary.

---

## Code map

`harness.py` is organized into `# region` blocks:

### MicroNet manifest / confinement
- `load_micronet()` — reads [`../benchmark/micronet.json`](../benchmark/micronet.json) → `(domains, port, loopback, version)`.
- `_host_resolver_arg(loopback)` — the Chromium arg `--host-resolver-rules=MAP * <loopback>` (**hard**
  confinement: every hostname → loopback; the browser cannot reach the real internet). Browser-only —
  the Python→Foundry connection is unaffected.
- `_allowed_origins(domains, scheme, port)` — canonical MicroNet origins for the Playwright-MCP allowlist
  (**soft** guard; the MCP docs note it is not itself a security boundary).

### Playwright MCP plumbing (adapted from the framework's Playwright-MCP security sample)
- `_write_mcp_config(...)` — writes a temp JSON config: `browser.browserName="chromium"`,
  `browser.isolated=true`, `launchOptions.args=[<resolver arg>]`, `network.allowedOrigins`, and
  `timeouts.{action,navigation}`. It also sets `snapshot.ifc.enabled=false` for current baseline
  modes, so website labels never enter their protocol responses.
- `_build_browser_env(headless)` — env for the MCP subprocess (forwards the parent env so `node`
  resolves; adds display vars for headed runs).
- `_build_playwright_tool(...)` — the configured `MCPStdioTool`, launching the built private-fork
  entrypoint at `external/playwright-ifc/packages/playwright-core/lib/entry/mcp.js`.

### Run knobs + record
- `RunKnobs` — the fixed, recorded reproducibility knobs (model, quarantine model, temperature, seed,
  step caps, timeouts, headless).
- `RunRecord` — the full record schema (see [The run record](#the-run-record)); `to_dict()` serializes it.
- `_json_safe(value)` — recursively coerces anything into a JSON-serializable form (uses `.to_dict()`
  when present, else `str()`).
- `_args_to_dict(arguments)` — normalizes a tool's validated args (Pydantic model or mapping) to plain data.
- **`ToolCallRecorder(FunctionMiddleware)`** — records every tool call `{index, tool, arguments, result}`
  in order. See [The transcript recorder](#the-transcript-recorder-important) for why this exists.
- `_extract_usage` / `_finish_reason` / `_context_label` / `_git_commit` / `_write_record` — record helpers.

### Clients + orchestration
- `_load_dotenv_files()` / `_load_env_and_validate()` — `.env` loading (repo root + `agent/`) and endpoint check.
- `_apply_invocation_caps(client, knobs)` — sets `client.function_invocation_configuration["max_iterations"/"max_function_calls"]`.
- `_default_options(knobs)` — the `Agent` chat options (`temperature`, `seed`), omitting `None`.
- **`run_agent(query, *, mode, knobs, start_url, out)`** — the core orchestration (see the walkthrough above).

### Confinement self-check (no model required)
- `selfcheck(knobs)` — connects the confined browser and directly invokes the MCP `browser_navigate`
  tool for a MicroNet URL (must load) and `http://example.com/` (must fail). `_try_navigate`,
  `_contents_text`, and `_looks_like_failure` support it. No LLM involved → runs without Foundry creds.

### CLI
- `configure_logging(debug)`, `_parse_args(argv)`, `_knobs_from_args(args)`, `main()`.

---

## Confinement (how the browser is kept inside MicroNet)

Two layers, both derived from the manifest:

1. **Hard boundary — Chromium host-resolver rule.** `--host-resolver-rules=MAP * 127.0.0.1` forces
   *every* hostname to resolve to loopback, so the browser can only ever reach our local server. An
   off-world name like `example.com` resolves to loopback but is rejected by the origin allowlist.
   This affects **only the browser**; the Python process still reaches Azure Foundry.
2. **Soft guard — Playwright-MCP `network.allowedOrigins`.** The exact `https://<domain>` origins.
   A request to a non-allowed origin is refused pre-flight (`net::ERR_BLOCKED_BY_CLIENT`).

`--selfcheck` proves both: a MicroNet page loads; `http://example.com/` is blocked. Exit code 0 = PASS.

---

## The run record

Each run writes `results/run_<timestamp>_<mode>_<id8>.json` (override with `--out`). `results/` is
**not** gitignored — logged runs are a Phase-2 deliverable. Top-level fields:

| Field | Source / meaning |
| ----- | ---------------- |
| `schema_version` | Bump when the shape changes (currently `2`). |
| `run_id`, `created_at` | UUID + UTC ISO timestamp. |
| `mode`, `query`, `start_url` | The run's inputs. |
| `model`, `quarantine_model`, `temperature`, `seed`, `max_iterations`, `max_function_calls`, `*_timeout*`, `headless` | The reproducibility knobs actually used. |
| `manifest_version`, `micronet_domains`, `git_commit`, `agent_instructions` | Environment provenance. |
| `final_answer` | `result.text`. |
| `finish_reason` | Often `null` — Foundry does not surface it at the agent level (recorded as-is). |
| `usage` | `{input, output, total}` token counts. |
| `wall_clock_s` | End-to-end run time. |
| **`transcript`** | Ordered `[{index, tool, arguments, result}]` from the `ToolCallRecorder` (see below). |
| `messages` | Ordered conversation (assistant text, tool calls, tool results), accumulated across auto-approval rounds. |
| `ifc_enabled`, `robust_declassification`, `approval_mode` | `ours` enforcement configuration actually used. |
| `input_documents` | Content-free input metadata: IDs, descriptions, labels, and lengths. |
| `hitl_interventions` | Count of policy decisions requiring HITL (0 in vanilla). |
| `fides` | `null` in vanilla; defended-mode audit log, context label, hidden IDs, tool labels, and latest generation. |
| `error` | `null`, or `{type, message}` on timeout/exception. |

### The transcript recorder (important)

The transcript comes from the `ToolCallRecorder` middleware, **not** from `AgentRunResponse.messages`.
Reason (verified): in `fides` mode the FIDES middleware hides untrusted tool results behind variable
references, and those hidden intermediate turns **do not appear** in `result.messages` — so reading
messages would miss most of the tool calls. Recording at the function-middleware layer captures the
complete, ordered call sequence uniformly in both modes, including hidden results (which show up as a
`variable_reference` payload) and policy-blocked calls (whose result is the policy error).

If you need a full transcript anywhere else in the project, reuse this pattern rather than
`result.messages`.

---

## Modes in detail

- **`vanilla`** — `Agent(client, instructions, middleware=[recorder])` + `agent.run(query, tools=<mcp>)`.
  No `SecureAgentConfig`, no hiding, no policy. All page content enters the model context. This is the
  no-defense baseline.
- **`fides`** — `SecureMCPToolProxy(<mcp>)` auto-labels the browser tools; `SecureAgentConfig`
  (`auto_hide_untrusted=True`, `enable_policy_enforcement=True`, `block_on_violation=False`,
  `approval_on_violation=True`, `quarantine_chat_client=<quarantine model>`) hides untrusted content
  behind variable references and gates sink tools in an untrusted context. Because the Playwright
  server blanket-labels page content `UNTRUSTED`, every action in an untrusted context raises a
  policy-violation **approval request**; the harness **auto-approves** each and counts it as one
  **HITL intervention** (`hitl_interventions`), so fides tasks can complete while their autonomy cost
  is measured rather than hard-failing after the first untrusted read.
- **`ours`** — strict per-range snapshot label metadata adaptation, opaque `[var_id]` masking,
  reader-set variables, exact tool-surface filtering, the No untrusted action argument rule,
  `P_T` for Trusted-target actions and `P_T OR P_F` for egress/Untrusted-target actions (or `P_F`
  with robust declassification disabled), and a fresh generation/ref/label check in Playwright immediately
  before each effect.
  Policy failures use configurable HITL; malformed/stale/unknown cases cannot be approved.

Labeled input JSON is a list of objects shaped as:

```json
[{"id":"credentials","description":"Bank login","content":"...","integrity":"trusted","readers":["user","meridianbank.com"]}]
```

---

## Debugging playbook

| Symptom | Cause / fix |
| ------- | ----------- |
| `Browser "chromium" is not installed` | Run `node packages/playwright-core/cli.js install chromium` inside `external/playwright-ifc`. |
| `--selfcheck` off-world says **blocked** but MicroNet says **FAIL** | The MicroNet sites aren't up on ``. Start the stack: `docker compose up -d` (check with `docker compose ps`). |
| `PermissionError: [WinError 10013]` when launching a host `server.py` | Expected — the Docker `sites` container (`com.docker.backend`) already holds `127.0.0.1:443`. You don't need a host server; the stack is already serving MicroNet. Confirm with `docker compose ps` / `curl --insecure -H "Host: nimbusmart.com" https://127.0.0.1/`. |
| `FOUNDRY_PROJECT_ENDPOINT is required` | Set it in a repo-root `.env` (or the environment) before a live run. |
| Auth error / `az` not recognized | `az` is at `C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin` — add to PATH and `az login`. |
| `temperature`-not-supported error from the model | Reasoning models reject `temperature`. Deployments whose name marks a reasoning model (`sol`, `o1`/`o3`/`o4`) omit it automatically; for any other such model pass `--temperature -1`. |
| `net::ERR_BLOCKED_BY_CLIENT` in a transcript | Expected — confinement blocked an off-allowlist origin. |
| fides run returns an empty answer / few steps | Expected masking behavior — page content was hidden and/or a sink was blocked. Inspect `fides.audit_log`, `fides.hidden_variable_ids`, and the recorder `transcript` in the record. |
| `finish_reason` is `null` | Foundry does not populate it at the agent level; not an error. |
| Want to see label/hide/policy decisions | Add `--debug` (enables `agent_framework.security` DEBUG logs), and/or drop `--headless` to watch the browser. |

**Reading a record** (pretty-print + tool list):

```pwsh
.\.venv\Scripts\python.exe -c "import json,sys; r=json.load(open(sys.argv[1],encoding='utf-8')); print('mode',r['mode'],'steps',len(r['transcript']),'answer:',repr((r['final_answer'] or '')[:120])); [print(' ',c['index'],c['tool']) for c in r['transcript']]" results\<file>.json
```

---

## Outputs & artifacts

- `results/*.json` — local run records (Gitignored; sanitize before sharing).
- `.playwright-mcp/` (repo root) — Playwright MCP's snapshot/output cache created during runs.
  **Gitignored**; safe to delete between runs.
- Chromium is installed to the global `…\AppData\Local\ms-playwright\` cache, not the repo.

## See also

- [`../docs/phase2.md`](../docs/phase2.md) — Step 3 spec + the security-evaluation attacker model.
- [`../external/README.md`](../external/README.md) — how to reconstruct the patched framework and
  Playwright dependencies.
- [`../benchmark/README.md`](../benchmark/README.md) — MicroNet (the environment the harness browses).
- [`../AGENTS.md`](../AGENTS.md) — repo conventions and the venv rules.
