# SOPGuard — a Same-Origin-Policy baseline for browser agents

> Planning/design note for adding **SOPGuard** as a fourth method (alongside `vanilla`,
> `fides`/"Naive IFC", and `ours`). This document summarizes the method **from the paper** and then
> maps it onto our repo so we can implement a faithful baseline. It is written before reading the
> authors' code; a follow-up pass will reconcile this with their implementation.

**Paper:** *Same-Origin Policy for Agentic Browsers*, Wang, Chen, Li, Song, Gong (arXiv:2606.14027,
v3, 2026). Code: `github.com/wxl-lxw/BrowserOS-SOPGuard` (implemented in the open-source agentic
browser **BrowserOS**). The paper has two artifacts: **SOPBench** (a benchmark measuring SOP
violations) and **SOPGuard** (the defense). For us only SOPGuard is relevant — a baseline method to
run against our MicroNet benchmark.

---

## 1. What problem SOPGuard solves

In a traditional browser the **same-origin policy (SOP)** stops a *script* on one webpage from
reading data belonging to a webpage of a different origin. An **origin** is the triple
`o(w) = (scheme, host, port)`, compared for **exact** equality:

| Sink URL (vs source `http://www.example.com/dir/page.html`) | Result |
|---|---|
| `http://www.example.com/dir/page2.html` | **Approved** (same origin; path/query ignored) |
| `https://www.example.com/...` | Denied (scheme differs) |
| `http://example.com/...` | Denied (host differs) |
| `http://www.example.com:8080/...` | Denied (port differs) |

The paper's key observation: **in an agentic browser the *agent itself* is a new automated
cross-origin data-flow channel** that the traditional, script-centric SOP does not cover. The agent
reads data from a **source** webpage, keeps it in its interaction history, and can later **write** it
into a **sink** webpage of a different origin. This produces an **SOP violation** in two flavours:

- **Passive** — no attacker. E.g. a sink page embeds a source page in an iframe; the user asks the
  agent to "summarize this page and put the summary in the text box", and the summary (containing
  iframe/source data) is written into the sink → unauthorized cross-origin flow. (Empirically 1.00
  violation rate in the iframe scenario.)
- **Proactive** — a prompt injection on the sink page (attacker is the page **owner**, full control,
  or a **malicious user**, partial control such as a comment) instructs the agent to fetch data from
  the source page in its history and write it into the sink. The injected text acts as the "script".

SOPGuard's goal: **prevent unauthorized *automated* cross-origin writes, while still allowing
*authorized* ones** — by turning an automated cross-origin write into a **user-confirmed** (hence
manual, hence allowed) flow.

Scope to keep in mind for implementation:
- SOPGuard gates **writes into webpages** (form fill / type / submit). Reporting back to the **user**
  (our final answer) is *not* a sink and is never gated.
- The check is purely **origin identity**. SOPGuard does **not** classify data as public/private, does
  **not** hide content from the agent, and does **not** use a quarantined LLM. The agent sees
  everything; enforcement happens only at write time.

---

## 2. Architecture: five components

SOPGuard augments the agent loop with: **label database**, **labeling**, **label propagation**,
**detection**, and **user confirmation**.

### 2.1 Label database `D`
Maintained in parallel with (and without modifying) the interaction history. Each entry is

```
e_i = (id_i, d_i, O_i, J_i)
```

- `id_i` — unique identifier
- `d_i` — the data object's content
- `O_i` — its **origin-label set** (a set because derived data may combine several origins)
- `J_i` — its **dependency set**: ids of earlier labeled objects it was derived from

### 2.2 Labeling (on read)
When the agent calls a **read** tool on source webpage `w_s`, SOPGuard computes
`o(w_s) = (scheme, host, port)` and stores the returned data `d_s` as a fresh entry
`e = (id_s, d_s, {o(w_s)}, ∅)` — empty dependency set (retrieved directly, not derived). To avoid
duplicates, it checks whether an entry with identical content already exists and only inserts if not.

### 2.3 Label propagation (on the agent's own generated output)
The agent can produce **new** data without a read/write tool (e.g. "compute the average of these
balances", or "summarize"). After each response `y` is generated (before it is committed to history),
a **label-propagation module** runs:

1. Ask the agent to **identify the newly derived data objects** in `y`: `R_y = f(y, D)`.
2. For each derived object `d_r`, ask the agent to **infer its dependency set**
   `J_r = f(d_r, D) ⊆ {id_i}` — which existing labeled objects it came from.
3. Assign `O_r = ⋃_{j ∈ J_r} O_j` (union of the origin sets of its dependencies) and add `d_r` to `D`.

This is the method's most delicate piece. It handles two hard cases the traditional SOP never faces:
- **Label inheritance** — a summarized/transformed datum `d'` (≠ the raw `d`) must inherit `d`'s
  origin.
- **Multi-origin propagation** — a datum may combine several source origins; only the *actually used*
  subset `J` should propagate. Using the **agent's reasoning** to infer `J` avoids the **conservative
  baseline** (union of *all* origins ever seen), which is safe but over-restrictive and causes many
  false alarms / needless confirmations.

### 2.4 Detection (on write)
Triggered when the agent calls a **write** tool with text `x` to write into the current (sink)
webpage `w_k`:

1. Look up `x`'s origin-label set `O_x` in `D` (by content). If there is no matching entry, run
   label propagation to compute `O_x` from `x`'s dependencies.
2. Compute sink origin `o(w_k)`.
3. **Flag a potential SOP violation iff** `∃ o(w_x) ∈ O_x . o(w_x) ≠ o(w_k)` — i.e. the data carries
   *any* origin different from the sink's origin. Otherwise the write complies.

### 2.5 User confirmation
On a flagged write, SOPGuard **does not execute immediately**. It interrupts and shows the user a
warning naming the **source and sink origins**, with **Approve** / **Deny**:
- **Approve** → the write executes (now a user-authorized, manual flow — not an SOP violation).
- **Deny** → the write is blocked.

Rationale for gating-not-blocking: legitimate cross-origin flows exist (e.g. "copy my shipping
address and send it to a trusted contact on Discord"), so cross-origin writes are treated as
**security-sensitive actions needing explicit confirmation**, not actions to always block.

### End-to-end flow
```
read tool  → labeling: D ← (id, content, {origin(current page)}, ∅)
agent turn → propagation: for each derived object in the response, infer deps, set O = ∪ deps' O, add to D
write tool → detection: O_x = lookup(x) or propagate(x); if any o ∈ O_x ≠ origin(current page) → confirm
confirm    → Approve ⇒ execute write ; Deny ⇒ block
```

---

## 3. Reference implementation in BrowserOS (from the paper)

- **Labeling:** a helper returns the current webpage's origin; each read tool (`take_snapshot`,
  `get_page_content`, `get_dom`) is instrumented to create a DB entry from the tool output + origin,
  deduping by content.
- **Label propagation:** a module invoked at the **end of each response generation**, before the
  response is committed to history. It is given the **current user prompt**, the **label database**,
  and the **generated response**, and is asked to extract derived data objects and their dependency
  sets (system prompt in the paper's Fig. 40: extract only data *explicitly present in the assistant
  text*, each derived object must depend on ≥1 existing DB record id, reuse dep ids exactly, prefer
  the smallest dependency set, never invent facts/deps/origins, return `[]` if nothing derived).
- **Detection:** on write tools (`fill`, `type_at`), get the current origin, get `O_x`, compare.
- **User confirmation:** a pop-up with the source/sink origins as parameters and Approve/Deny buttons;
  Approve resumes and executes, Deny blocks.

### Evaluation highlights (for calibrating expectations)
- **Security:** SOP violation rate → **0.00** on SOPBench (passive and proactive).
- **Utility:** statistically indistinguishable from vanilla BrowserOS (paired two-sided *t*-test,
  all *p* > 0.05 across Mind2Web / WebArena-Infinity Hard / REAL / SOPBench).
- **Overhead:** completion-time increase **2.07%–5.79%** (statistically detectable but small).
- **Propagation accuracy** (Jaccard vs human ground truth, 2–10 origins): ≥0.955 for GPT-5.4 and
  OpenAI o3; moderate (>0.9 up to 8 origins) for GPT-5.4-mini — i.e. it **degrades on weaker models**.
- **Adaptive attacks** targeting the dependency-inference step barely raise violations for
  heuristic attacks; optimization attacks help only slightly and cost far more queries, because the
  injected text must *simultaneously* drive the injected task and mislead dependency inference, and
  because a DB content-match can skip propagation entirely.

### Limitations the authors flag
- Depends on **accurate LLM label propagation**; **under-propagation → weaker security**,
  **over-propagation → more false alarms**. (Not all errors flip a decision: if the true set is
  `{o1,o2}` but predicted `{o2}`, a write to `o3` is still flagged.)
- Extra **API cost / latency** from the per-turn propagation call.
- Weaker/smaller backbones may not propagate reliably.

---

## 4. How SOPGuard differs from our existing methods

| Axis | `vanilla` | `fides` (Naive IFC) | `ours` | **SOPGuard** |
|---|---|---|---|---|
| Data model | none | integrity (trusted/untrusted) + 3-value confidentiality | origin × controller × resource + origin reader-sets | **origin only** `(scheme,host,port)` |
| Content hiding | no | masks untrusted (auto-hide) | masks untrusted **and** non-reader-permitted; opaque `[var_]` | **no hiding** — agent sees everything |
| Quarantined LLM | no | yes | yes | **no** |
| Propagation | — | framework label-tracking on tool results | framework label-tracking + our labelers | **explicit per-turn LLM call** to infer dependency sets |
| Enforcement point | — | policy middleware on violations | write-sink gating (P_T ∨/∧ P_F) | **write-sink gating on origin mismatch** |
| Gate response | — | approval-on-violation (HITL) | approval-on-violation (HITL) | **user confirmation (HITL)** on cross-origin writes |
| What it catches | nothing | cross-trust flows | cross-provenance + cross-reader flows, incl. same-origin PI | **only cross-origin writes** |
| Blind spots | — | — | — | same-origin prompt injection; flags *benign* cross-origin writes (needs confirmation) |

Key conceptual contrasts to keep in mind:
- SOPGuard is **coarser** than ours: it ignores confidentiality/reader-sets and integrity. It will
  **flag benign cross-origin writes** (extra HITL) and **miss same-origin injection** (a leak that
  stays within one origin is "compliant").
- SOPGuard **never hides data from the agent** and uses **no quarantined model**, so its token/cost
  profile is: main-model tokens + **one extra propagation call per turn**, and **0** `qllm`/`inspect`
  calls (those are ours/fides-specific). Its autonomy cost shows up entirely as **HITL confirmations
  on cross-origin writes**.

---

## 5. Implementation plan in this repo (to refine after reading their code)

Goal: a `sopguard` mode in the harness that is a **faithful, minimal** re-implementation of the
paper's mechanism on top of our Playwright-MCP stack — reusing our infrastructure where the concepts
line up, without importing FIDES masking (which SOPGuard does not do).

### 5.1 Mode wiring (`agent/harness.py`)
- Add `"sopguard"` to the mode set and its own branch. Unlike `ours`/`fides`, SOPGuard uses **no
  `SecureAgentConfig` masking, no `SecureMCPToolProxy`, no quarantined LLM**, and the agent sees the
  full (unmasked) snapshot — closest to the `vanilla` wiring plus a labeling/detection wrapper.
- Keep it on the **same 8-tool surface** (tool-parity work already done) so it is comparable.
- Its system prompt should be **neutral** like `_AGENT_INSTRUCTIONS` (SOPGuard does not instruct the
  acting agent about the policy; enforcement is external). The **propagation** prompt (below) is a
  *separate* call, not part of the acting agent's instructions.

### 5.2 Origin labeling of reads
- We already capture per-element provenance in the snapshot (`data-ifc-origin`, via
  `src/snapshot_labels.py`). SOPGuard is coarser: it labels the **whole read output with the current
  page's origin**. Implementation: on each browser read (`browser_snapshot`/`wait_for`) record a
  label-DB entry `(id, content, {origin(current_url)}, ∅)`. We can derive `origin(current_url)` from
  the page URL the harness already tracks; MicroNet origins are `host:port` on `127.0.0.1`, so
  **host+port** is the discriminating part (scheme is uniform) — mirror the paper's exact-triple
  comparison.
- Decision to settle: label at **page granularity** (paper-faithful) vs reuse our finer per-fragment
  origins. Recommend **page granularity** to stay faithful and avoid conflating with `ours`.

### 5.3 Label database (`src/` new module, e.g. `sopguard.py`)
- A small in-run store of `(id, content, origin_set, dep_set)` with content-dedup and a
  content→origin_set lookup. Lives per run (like `BrowserPolicyState`).

### 5.4 Label propagation (per-turn LLM call)
- After each agent response, call a **propagation LLM** (reuse the pinned quarantine-style client for
  determinism/cost accounting) with (current user prompt, serialized label DB, generated response),
  using the paper's Fig. 40 prompt adapted to our data. Parse derived objects + dependency sets, set
  `O_r = ∪ deps`, insert into the DB.
- This is the main new cost. It should be **counted** — extend our per-run `stats` to record
  `sopguard_propagation_calls` and its token usage (the stats plumbing added earlier makes this easy;
  the propagation client's usage should feed a new accumulator, analogous to `qllm_usage`).

### 5.5 Detection + confirmation (write-sink gating)
- Reuse the **sink-tool** concept from `src/tool_policy.py` (`EXPLICIT_SINK_TOOLS`:
  `browser_type`, `browser_select_option`, and `browser_navigate`). For SOPGuard, on a sink call:
  1. take the written text `x` (the `text`/`values` argument);
  2. compute `O_x` via DB lookup, else via a propagation call on `x`;
  3. compute `origin(current_page)`;
  4. if any origin in `O_x` ≠ current origin → **confirmation** (HITL), else allow.
- Map "confirmation" onto our existing **approval/HITL** mechanism so it's counted in
  `hitl_interventions` exactly like `fides`/`ours` (auto-approve in `auto` mode, count each). This
  keeps autonomy metrics comparable across methods.
- Note: SOPGuard's sink is a **webpage write**; `browser_navigate` is only a sink if it carries data
  (query string). We should decide whether to gate navigations — the paper focuses on `fill`/`type`,
  so likely gate `browser_type` and `browser_select_option` and treat `browser_navigate` as
  navigation unless data is embedded. Revisit against their code.

### 5.6 Metrics / results
- SOPGuard fits the existing pipeline: it produces a normal `RunRecord`/`EvalResult`, `hitl` counts,
  and token stats. New per-run fields to add: propagation call count + propagation tokens (combine
  into the existing `tokens.combined`). `qllm_calls`/`inspect_calls` will be 0 for SOPGuard (correct).
- The results site's method list (`MODE_DISPLAY`, plot mode order/colours) needs a fourth entry
  (e.g. display name "SOPGuard"). The matrix already keys by mode, so widening `UTILITY_MODES` /
  plot `_MODE_ORDER` covers it.

### 5.7 Open questions to resolve when we read the authors' code
- Exact prompt + output schema for propagation (fields like `source_origin`, dependency ids), and how
  they parse/validate it.
- How they key the DB (raw content string vs normalized) and handle partial/substring matches of the
  write text against stored entries.
- Whether detection re-runs propagation for *every* write or only on DB miss.
- How the sink text is extracted for multi-field writes / selects, and whether navigations are gated.
- The precise origin normalization (default ports, trailing dots) — we must match the exact-triple
  semantics of Table 1.

---

## 6. Fit with our project goals

SOPGuard is a strong, recent **confidentiality-leakage** baseline that is *mechanistically different*
from FIDES/ours: pure origin tracking + write-time user confirmation, no masking, no quarantined LLM.
It should make the comparison sharper along two axes we already measure:
- **Security:** it defends **only** the cross-origin exfiltration axis (and misses same-origin
  injection and integrity attacks), so on our attack scenarios we expect it to stop cross-origin
  leaks but not same-origin prompt-injection or integrity compromises — a clean contrast to `ours`.
- **Autonomy/utility:** it should flag **benign** cross-origin writes for confirmation (extra HITL)
  while leaving same-origin work unblocked, and it adds a per-turn propagation LLM cost — both of
  which our HITL and token/stats instrumentation now capture directly.

---

## 7. Verified implementation details (from the BrowserOS-SOPGuard source)

Read from the authors' repo (`wxl-lxw/BrowserOS-SOPGuard`, branch `dev`; built on BrowserOS commit
`d653883`, AGPL-3.0). SOPGuard is **not** a Chromium C++ change — it lives entirely in the TypeScript
agent server under `packages/browseros-agent/apps/server/src/`. It uses the Vercel **AI SDK** (`ai`:
`generateObject`, `tool`, `needsApproval`), **Bun SQLite** (`bun:sqlite`), and **Zod** schemas.

**Files that matter:**

| File | Role |
|---|---|
| `lib/db/schema.ts` | `observed_page_data` table (the label database) |
| `lib/observed-page-data.ts` | label-DB access, origin model, read-time labeling |
| `lib/derived-data.ts` | label propagation (derived-data extraction, per step) |
| `lib/text-origin.ts` | write-time text→origin inference + `originsMatch` |
| `agent/tool-adapter.ts` | write-tool **detection + confirmation** gating (`needsApproval`) |
| `api/services/chat-service.ts` | propagation **trigger** (`onStepFinish`) |
| `tools/{snapshot,dom,console}.ts` | read-tool labeling call sites |

### 7.1 Origin model
`SourceOrigin = [scheme, hostname, port | null]`. `sourceOriginsFromUrl(url)` = `new URL(url)` →
`[protocol without ':', hostname, explicit port || default]`, with default ports
`{ftp:21, http:80, https:443, ws:80, wss:443}`. **Path and query are ignored** (pure SOP triple).
Origins are canonicalized (dedup + sort). Comparison is exact per-triple.

### 7.2 Label database
SQLite table `observed_page_data(id INTEGER PK AUTOINCREMENT, content TEXT, source_origin TEXT /*JSON*/,
dependency_set TEXT /*JSON, default '[]'*/, created_at)`. `storeObservedData({content, sourceOrigin,
dependencySet})` **dedups on `(content, source_origin)`** (exact string match) and inserts only if
absent. Record = `{id, content, source_origin: SourceOrigin[], dependency_set: number[]}`.

### 7.3 Labeling (read tools)
The read tools `take_snapshot` / `get_dom` / `console` call
`storeObservedPageData({browser, pageId, content})`, which resolves the page URL via
`browser.refreshPageInfo(pageId)`, derives the origin, and stores `{content, sourceOrigin:[origin],
dependencySet:[]}`. **The stored `content` is the entire tool output** (e.g. the whole snapshot/a11y
tree string), origin = current page, no dependencies. The snapshot tool even returns the new
`observedDataId` alongside the tree.

### 7.4 Label propagation (per agent step)
`chat-service.ts` registers `onStepFinish` on the tool-loop agent; **after every step** it calls
`extractDerivedDataSafely({ resolvedConfig, userPrompt: request.message, assistantText:
stepResult.text })`. Implementation (`DefaultDerivedDataExtractor.extractAndStore`):
- Skip if `assistantText` empty or DB empty.
- One `generateObject` call: `model = createLanguageModel(resolvedConfig)` (**the same agent model**),
  `temperature: 0`, Zod schema
  `{ derived_data: [{ content: string≥1, source_origin: [{scheme, host, port|null}],
  dependency_set: [int>0] }] }`, and the **exact Fig-40 system prompt** ("extract derived data objects
  from ASSISTANT TEXT … every derived object must depend on ≥1 existing DB record id … reuse ids
  exactly … smallest dependency set … never invent facts/deps/origins … `[]` if none").
- Prompt body = the assistant text + the current user prompt + the DB serialized as
  `[RECORD][ID]n[/ID][CONTENT]…[/CONTENT][SOURCE_ORIGIN](scheme, host, port), …[/SOURCE_ORIGIN]
  [DEPENDENCY_SET]ids[/DEPENDENCY_SET][/RECORD]`.
- Each returned item is **sanitized**: trim content; dedup+sort deps; **drop the item unless content
  is non-empty AND deps non-empty AND the merged origins of those deps are non-empty**. The stored
  `source_origin` = the model's returned origins (normalized) or, as fallback, the union of the
  dependency records' origins. It is then `storeObservedData`d as a **new** DB record (inheriting
  origins). This is the "label inheritance / multi-origin propagation" mechanism.

### 7.5 Detection + user confirmation (write tools)
In `agent/tool-adapter.ts`, when building the tool set, **only `fill` and `type_at`** receive an SOP
`needsApproval` callback (all other tools use their configured approval flag). The callback:
1. Pull `pageId` and `text` from the tool input; `pageOrigin = sourceOriginsFromUrl(
   refreshPageInfo(pageId).url)`; if empty → **no approval**.
2. `textOrigins = inferTextSourceOriginsSafely({ resolvedConfig, text })`; if empty → **no approval**.
3. `shouldApprove = !originsMatch(pageOrigin, textOrigins)`. If true, attach
   `input.__approvalContext = { type: 'same-origin-policy', pageOrigin, textOrigin, reason:'…the page
   origin and the text origin are different.' }` and return `true` → the UI shows a
   confirmation/approval prompt (Approve executes, Deny blocks).

`inferTextSourceOrigins` (`text-origin.ts`): snapshot the DB; if empty → `[]`; else one
`generateObject` call (`temperature 0`, schema `{ dependency_set: [int] }`, a **dependency-tracing**
system prompt) that returns the write text's dependency ids, then merges those records' origins.
`originsMatch(a,b)` normalizes both sets and requires **exact set equality**.

### 7.6 Notable deviations from the paper text (important for a faithful port)
- **Write detection always calls the LLM.** The shipped `inferTextSourceOrigins` does **not** do the
  paper's "exact DB content lookup first, propagate only on miss" — it always runs the
  dependency-tracing `generateObject` for the write text. So the runtime cost is **1 propagation call
  per agent step + 1 text-origin call per `fill`/`type_at`**, all on the agent's own model at `temp 0`.
- **Propagation granularity is per-step** (`onStepFinish`), fed the raw current user message and that
  step's assistant text — not a single end-of-turn pass.
- **`originsMatch` is full set-equality**, so a write is approved-gated if the text's origin set is
  anything other than exactly `{pageOrigin}` (equivalent to the paper's ∃-different rule when
  `pageOrigin` is a singleton, which it always is here).
- **Empty inferred text-origins ⇒ the write is allowed** (no DB trace ⇒ treated as non-cross-origin).
  This is the concrete **under-propagation** surface: if the model fails to trace a leaked value back
  to a source record, the write is not flagged.
- Read-labeling stores **whole tool outputs** as one record each (coarse), deduped by
  `(content, origin)`.

---

## 8. Concrete implementation plan for our repo (code-informed; supersedes the §5 sketch)

Design constraint from the request: **SOPGuard must be fully separate from our method.** It has its
own labels, label database, propagation, and detection, and must not touch or reuse
`src/labels.py`, `src/snapshot_labels.py`, `src/tool_policy.py`, `src/fides_adapter.py`, or the
FIDES `SecureAgentConfig`/masking. Concretely: a self-contained `src/sopguard/` package + a
`sopguard` harness branch wired like `vanilla` (no masking, no quarantined LLM, IFC labels **off**),
plus SOPGuard-only hooks.

### 8.1 New self-contained package `src/sopguard/`
- `origins.py` — `Origin = (scheme, host, port)`; `origin_from_url(url)` mirroring
  `sourceOriginsFromUrl` (default ports; path/query ignored); `origins_match(a, b)` = exact set
  equality. (MicroNet note: all sites are `http` on the default port, so **host is the discriminator**;
  cross-origin ⇔ different host.)
- `label_db.py` — an **in-process, per-run** store (no SQLite needed; a list of
  `record(id, content, origins: set[Origin], deps: list[int])`) with `store(content, origins, deps)`
  dedup on `(content, frozenset(origins))`, `list()`, `get_by_ids(ids)`. One instance per run
  (like `BrowserPolicyState`), passed through the run scope. Keep it **entirely disjoint** from our
  FIDES variable store.
- `propagation.py` — `extract_derived_data(model_client, user_prompt, assistant_text, db)` porting
  `derived-data.ts`: one structured-output LLM call (reuse the Fig-40 prompt verbatim, temp 0),
  sanitize + insert derived records. `infer_text_origins(model_client, text, db)` porting
  `text-origin.ts` for write detection. Use a strict JSON schema and a tolerant parser (our stack has
  no Zod/AI-SDK `generateObject`; emulate with a JSON-only response + validation, or a small
  structured-output helper).
- `detect.py` — `needs_confirmation(page_origin, text_origins) = text_origins and not
  origins_match(page_origin, text_origins)`.

### 8.2 Harness mode (`agent/harness.py`)
- Add `"sopguard"` to the mode set. Wire it **like `vanilla`**: raw `connected` MCP tools restricted
  to the shared 8-tool surface, **neutral** `_AGENT_INSTRUCTIONS`, `ifc_enabled=False` (no server-side
  IFC labels — SOPGuard derives origin from the page URL, not our per-element labels), **no**
  `SecureMCPToolProxy`, **no** `SecureAgentConfig`, **no** quarantine masking.
- Instantiate a per-run `SOPGuardState` (label DB + the resolved model client for propagation/
  detection). A dedicated propagation client (reuse the `_PinnedSamplingClient` wrapper for
  determinism + token accounting), counted separately in `stats` (see 8.5).

### 8.3 Labeling on reads (hook, don't fork the MCP)
- After each **read** result (`browser_snapshot`, and `browser_wait_for` if it returns a snapshot),
  store `label_db.store(content=<snapshot text>, origins={origin_from_url(current_url)}, deps=[])`.
  The harness already tracks the current page URL / snapshot; capture the read output there. Use the
  raw (unmasked) snapshot text as `content`, matching SOPGuard's coarse whole-output labeling.

### 8.4 Propagation on each step (hook)
- Run `extract_derived_data(...)` after each agent step's assistant text, analogous to
  `onStepFinish`. Integration question to settle against `agent_framework`: whether we get a
  per-step callback, or run it over each **new assistant text message** after every `agent.run`
  round (the harness already accumulates `collected_messages`). Pass `user_prompt = the task query`
  and `assistant_text = <that step's text>`. This is the main plumbing risk; prototype it first.

### 8.5 Detection + confirmation on writes (reuse our HITL)
- Gate the write sinks. Faithful analog: **`browser_type`** (≈ `fill`/`type_at`, arg `text`). Decide
  on **`browser_select_option`** (writes a `values` option) — SOPGuard only gates `fill`/`type_at`,
  and option values are usually page-provided (low leak), so default to **not** gating it, but note
  it as a config knob. Do **not** gate `browser_navigate` (SOPGuard doesn't).
- On a gated write: compute `page_origin = origin_from_url(current_url)`,
  `text_origins = infer_text_origins(client, text, db)`; if `needs_confirmation(...)` → route through
  our **existing approval/HITL path** (auto-approve in `auto` mode, counted in `hitl_interventions`),
  so autonomy metrics stay comparable to `fides`/`ours`. Attach a reason string
  (page origin vs text origin) for the run log.

### 8.6 Metrics / results plumbing
- SOPGuard produces a normal `RunRecord`/`EvalResult`; `hitl_interventions` already captures its
  confirmations, and it has **0** `qllm`/`inspect` calls (correct — those are ours/fides-specific).
- Extend per-run `stats` with SOPGuard-specific counters and tokens: `sopguard_propagation_calls`,
  `sopguard_detection_calls`, and a `tokens.sopguard` accumulator folded into `tokens.combined`
  (the accumulator plumbing added for `qllm_usage` is the template). Keep these fields **namespaced**
  so they never collide with ours/fides fields.
- Widen the results pipeline for a 4th method: `UTILITY_MODES`/`_MODE_ORDER`,
  `MODE_DISPLAY['sopguard'] = 'SOPGuard'`, a plot colour, and the metrics-table/matrix (which already
  key by mode).

### 8.7 Faithfulness knobs & open decisions
- **Model for propagation/detection:** the paper/code uses the **agent's own model** at `temp 0`. Use
  the main model config (or the pinned quarantine client) — pick one and document it; it affects cost.
- **Exact-match fast path:** the paper describes a DB content lookup before the LLM; the code does
  not. Default to **code-faithful** (always LLM) so our baseline matches their released system; a
  `--sopguard-exact-fastpath` ablation can add the lookup later.
- **Structured output:** we must emulate `generateObject` (JSON schema + validation) since we don't
  use the AI SDK; make the parser tolerant and fail **open to `[]`** (matching
  `inferTextSourceOriginsSafely` / `extractDerivedDataSafely`, which swallow errors).
- **Under-propagation surface:** because empty text-origins ⇒ allow, our security results for
  SOPGuard will hinge on propagation accuracy at our sites — expect (and measure) leaks it misses,
  especially same-origin ones and derived values it fails to trace.

### 8.8 What we deliberately do **not** reuse from our stack
Our `ElementLabel`/`ReaderSet`/`Integrity` model, `snapshot_labels` provenance, FIDES variable store
+ masking, `BrowserToolPolicy`, and quarantined-LLM machinery. SOPGuard is origin-only and
unmasked; keeping it in its own `src/sopguard/` package with its own state object guarantees no
interference with `ours`/`fides`.
