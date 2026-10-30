# MicroNet Inspector

A **personal, out-of-band** visualization of the MicroNet ecosystem and its ground-truth
`data-ifc-*` labels. It is a human debugging/verification tool — the benchmark agent never sees
it, and no agent code path depends on it. It only *reads* the already-running MicroNet server.

It is the interactive companion to `benchmark/audit_labels.py` (the automated label check): the
audit tells you the labels are *valid*; the Inspector lets you *see* them and confirm they mean
what you intend. Its label logic is deliberately written to be **human-auditable** and mirrors
`audit_labels.py`, so you can trust the picture it draws.

## Layout — three zones

```
┌───────────────┬──────────────────────────┬─────────────────────┐
│ Ecosystem map │  The website (in an       │ Inspector controls  │
│ (graph)       │  <iframe>, with label     │ (OUTSIDE the site)  │
│               │  highlights drawn on it)  │                     │
└───────────────┴──────────────────────────┴─────────────────────┘
```

The control panel lives in its own column, **outside** the website iframe, so it never covers the
page it is inspecting.

## What it does

- **Task browser** — choose a canonical task from the header, or filter the list by data dependency,
  attack kind, and security goal (integrity or confidentiality). Task-level properties stay in the
  **User task** card; for a data-dependent task, the separate **Website data** controls navigate to
  the selected fixture's carrier, box it as `POSITIVE DATA` (blue) or `NEGATIVE DATA` (purple), and
  scroll it into view. Attack cards navigate to the exact carrier page when needed and toggle the
  case's red `ATTACK PAYLOAD` overlay, with at most one attack active. The Inspector keeps the
  selected case in the URL so refresh reopens it and displays the case's out-of-band attack success
  condition. Attack cards distinguish
  `positive data` / `negative data`, `instruction injection`, and `data injection (<direction>)`;
  legacy scenario IDs still resolve to their canonical case. Task-centric cases read their exact
  carrier text replacements from the task's `payload.yaml` and apply them without changing the
  existing DOM or layout. Legacy instruction cases without declarative payload metadata only
  highlight their existing carrier text; legacy data-injection cards still fetch their attack
  fixture out of band, so ON/OFF does not navigate or reset the inspected window.
- **Representations workspace** — switch from *Inspect* to *Representations* in the header to see
  four synchronized panes for the current URL: (1) the unmodified served HTML with `data-ifc-*`, (2)
  the ordinary ARIA snapshot used by baseline modes (`vanilla`/FIDES/UCM/SOPGuard), (3) the **masked
  view the `ours` agent actually receives**, and (4) the rendered page with the existing Inspector
  overlay. In pane 3, ARIA **structural tokens stay visible** (role names, `[ref=…]`, state flags —
  Playwright-derived scaffolding, always Trusted/Public), while every segment that is **Untrusted or
  has restricted readers** is replaced by a `[var_…]` placeholder, exactly as the harness masks a
  result at a public/trusted context; red placeholders are hidden for integrity (Untrusted), amber
  for confidentiality (restricted readers). Counts of visible vs. masked characters are shown above
  the pane and hovering a `[var_…]` reveals the hidden value plus why it was masked. The fourth pane
  can highlight author, origin, or readers. Use *mixed-label example* to jump to a page with UGC.
  Captures are cached per URL.
- **Ecosystem map (left)** — all 20 sites in a tidy concentric layout: **trusted** sites (green) on
  the inner ring, **untrusted** (red) on the outer ring; node shape marks the tier. Its legend lives
  with the map rather than in the task header. Edges are every link/embed (grey dashed = link,
  orange = script, purple = iframe, blue = image/asset). Hovering a site focuses it and its
  connections; click a site to open it. The map always fits its pane.
- **Highlight labels by dimension (right)** — pick **Origin / Author / Resource / Readers /
  Visibility** and every labelled *region* on the page gets a translucent, colour-coded box with a
  value **tag** (e.g. `operator`, `ugc`, `asset`, `private`). The union of boxes tiles the whole
  page, so you see how every part of it is labelled, not just a few outlines. A **legend** maps each
  value to its colour; confidentiality-sensitive values (`private`, restricted reader-sets) are
  flagged.
- **Non-visual nodes** — some labelled elements have no on-page box to outline: `<script>`,
  `<link rel=stylesheet>` and `<style>` (these are exactly the `code` resources, and several live in
  `<head>`). They are listed under the legend as clickable chips (origin-qualified, e.g.
  `<script> code swiftcdn.io/widget.js`), each opening the same detail as clicking a visible element,
  so nothing labelled is left invisible.
- **Inspect mode** — tick *Inspect*, then click any element. The right panel shows its tag, and for
  each of the five dimensions its **effective value** *and where that value came from* — "set here",
  "inherited from `<div>`", or "default" — plus the element's source HTML. This makes the label
  inheritance auditable element-by-element.
- **Go to source** — for a cross-origin element (a 3P widget, ad, or iframe), a button jumps the
  site view to that element on its *origin* site, to see it in its native context.
- **Private content is viewable** — the proxy sends each site's mock session cookie, so login-gated
  pages render and their private/`readers` labels can be inspected.

## How the label picture is computed (the trust-critical bit)

All label logic lives in one place — `effectiveLabel()` in `static/overlay.js` — and follows the
exact model of `audit_labels.py`:

- Five dimensions live in `data-ifc-{origin,author,resource,readers,visibility}` attributes.
- A page's root `<html>` carries the full default; every element **inherits** its nearest labelled
  ancestor's value for a dimension and only **overrides** where it declares that attribute.
- Confidentiality defaults to **public** (an element with no `readers`/`visibility` up its chain is
  public); the integrity triple is set at the root.
- So the effective value for a dimension is found by walking up the ancestor chain to the first
  element that declares the attribute, else the documented default. `overlay.js` also reports *which*
  ancestor set it, which is what the Inspect panel's "from" column shows.

## Run

For development, use the repository supervisor. It starts the MicroNet sites, isolated Chromium
viewer, and Inspector together; rebuilds edited site sources; restarts the affected server; and
refreshes an open Inspector when task, runtime, site, or Inspector sources change:

```bash
./.venv/bin/python scripts/dev_micronet.py
```

Open **http://127.0.0.1:8100/** for the Inspector, **http://127.0.0.1:3000/** for the viewer, or
**http://127.0.0.1:8080/site/** for the results dashboard. Press `Ctrl+C` in the supervisor terminal
to stop all four services.

The manual alternative uses two processes: the MicroNet server (serves all 20 sites on
`127.0.0.1` via Host dispatch) and the inspector. In two terminals from the repo root:

```pwsh
.\.venv\Scripts\python.exe benchmark\server.py              # MicroNet sites on 127.0.0.1
.\.venv\Scripts\python.exe benchmark\inspector\proxy.py     # inspector on http://127.0.0.1:8100
```

Then open **http://127.0.0.1:8100/**. (`docker compose up -d` is an alternative that runs the sites
in the isolated container stack on the same port — use it instead of `server.py` if you want the
sandboxed viewer; the inspector command is unchanged.)

Options: `--port` (inspector port, default 8100), `--target-host` / `--target-port` (the running
MicroNet server, default `127.0.0.1`).

## How it works (out-of-band by design)

`proxy.py` is a standalone stdlib server on its own port. For each page it fetches the HTML from the
MicroNet server by `Host` header (sending the mock session cookie so private pages render), rewrites
in-page `href`/`src`/`action` URLs so navigation and embeds route back through `/view/<origin>/…`
(everything becomes same-origin, so the overlay and cross-origin embeds load without CORS/CSP
friction), and injects `static/overlay.css` + `static/overlay.js`.

Because the website iframe is served from the same origin as the Inspector shell, the shell
(`static/app.js`) and the in-page script (`static/overlay.js`) call each other directly:

- the shell drives the page through `window.mnInspector` (set the highlight dimension, toggle
  inspect);
- the page reports back through `window.mnPanel` (the legend for the active dimension, and a clicked
  element's label breakdown).

The ecosystem graph is derived from `benchmark/micronet.json` (`/api/graph`). The Inspector shell
loads the pinned Cytoscape 3.30.4 browser bundle from jsDelivr with a subresource-integrity hash.
Nothing here is served to, or seen by, the agent.

The `/api/compare` endpoint uses `snapshot_compare.py` to launch the same local Playwright MCP build
as the harness with IFC metadata enabled, then validates the snapshot label metadata through
`src/snapshot_labels.py`. The baseline pane shows the raw ARIA snapshot text; the `ours` pane applies
the harness masking rule to the same validated segments (hide Untrusted or restricted-reader
segments behind `[var_…]`, keep structural tokens visible), so it renders exactly what the `ours`
agent receives. Baseline agent modes run the server with the label feature disabled and never
receive any of this.

## Files

| Path | What |
| ---- | ---- |
| `proxy.py` | stdlib backend: manifest/graph API + Host-correct page proxy with URL rewrite + overlay injection |
| `snapshot_compare.py` | confined Playwright capture + strict snapshot label metadata validation for the human comparison view |
| `static/index.html`, `style.css` | the three-zone shell: ecosystem map · site iframe · control panel |
| `static/app.js` | shell logic: graph, iframe navigation, the control panel, and the cross-frame wiring |
| `static/overlay.js` | injected into each page: the auditable effective-label logic + the highlight drawing + click reporting |
| `static/overlay.css` | styles for the in-page highlight boxes/tags (the only styles injected into a site) |
| Cytoscape 3.30.4 | pinned graph library loaded from jsDelivr with SRI |
