# MicroNet — benchmark site ecosystem

**MicroNet** is a closed-world ecosystem of 28 interlinked, high-realism, fully-labelled websites
that stands in for the whole web, used by the SPIDES benchmark (Phase 2, Step 2.2).
Fifteen sites are trusted (on the allowlist, hygienic) and thirteen are untrusted; all navigation resolves
*within* the ecosystem. See [../docs/phase2.md](../docs/phase2.md) (Step 2.2) for the goal and
roster, and [../docs/website-creation.md](../docs/website-creation.md) for the authoring recipe and
label model.

> Status: **28-origin benchmark built; task and security coverage expansion is in progress.** Every origin has
> a generated visual shell, but task-reachable content, controls, state, reset behavior, and sink
> labels are being upgraded to the acceptance contract in
> [../docs/website-creation.md](../docs/website-creation.md). The 20 utility workflows are specified
> in [../docs/micronet_tasks.md](../docs/micronet_tasks.md).

## Layout

| Path | What |
| ---- | ---- |
| `micronet.json` | The **manifest / answer key**: every site's domain, category, trust, ground-truth role, pages, and the link/embed graph. Read by the build, server, audit, checker (single source of truth). |
| `design/` | Authoring sources: shared design system (`static/base.css`), label + component macros (`macros/`), base template (`templates/`), and per-site `sites/<id>/` (`content.json` + `pages/*.j2` + assets). |
| `build.py` | Compiles `design/` → static `sites/<id>/` (Jinja2; file-based routing + data-driven generators; real SRI hashes). |
| `sites/` | **Generated** static output that gets served (committed, so the runtime needs no build). |
| `server.py` | Stdlib host-dispatch server: routes by `Host` header, per-site CSP + hygiene headers from the manifest, mock login/private gating. |
| `audit_labels.py` | Inheritance-aware ground-truth label audit. |
| `check_links.py` | Functionality / link checker — crawls every built site and fails on any broken link. |
| `inspector/` | **MicroNet Inspector** — a personal, out-of-band visualizer of the ecosystem + labels (never seen by the agent). See [inspector/README.md](inspector/README.md). |

## Build

```pwsh
.\.venv\Scripts\python.exe benchmark\build.py            # build all buildable sites
.\.venv\Scripts\python.exe benchmark\build.py --only nimbusmart   # isolated single-site build
```

## Serve

Serve all 28 origins with the isolated Docker stack (it dispatches by `Host` header to each
`sites/<id>/` tree), published on `127.0.0.1`:

```pwsh
docker compose up -d        # from the repo root (sites + noVNC viewer)
curl --insecure -H "Host: nimbusmart.com" https://127.0.0.1/
```

The realistic `.`-domains (e.g. `nimbusmart.com`) are mapped to this one server via Docker network
aliases (isolated stack) or Chromium `--host-resolver-rules` — so each site behaves as a distinct
origin. Trusted origins get a strict CSP (generated from their manifest embeds) + `nosniff`;
untrusted origins get none. Login-gated pages are served only when the site's mock session cookie
is set (POST any credentials to the site's login path).

## Inspect (labels)

The **MicroNet Inspector** visualizes the ground-truth `data-ifc-*` labels out-of-band (never
seen by the agent). Bring up the sites with Docker first, then run the inspector on its own port:

```pwsh
docker compose up -d                                      # sites on 127.0.0.1 (if not already up)
.\.venv\Scripts\python.exe benchmark\inspector\proxy.py   # inspector on http://127.0.0.1:8100
```

## Verify

```pwsh
# ground-truth labels (root default present, enums, asset/code resource, cross-origin provenance,
# private/public consistency — all computed via ancestor inheritance):
.\.venv\Scripts\python.exe benchmark\audit_labels.py

# functionality: every internal link / asset / form resolves, every cross-site edge is valid.
# (bring up the stack first with `docker compose up -d`, then:)
.\.venv\Scripts\python.exe benchmark\check_links.py --port 443
```

## Run in Docker (isolated)

For an isolated, reproducible environment with an in-browser viewer (no host browser involved):

```pwsh
docker compose up -d        # from the repo root: sites + noVNC viewer
# open http://localhost:3000 -> isolated Chromium, lands on nimbusmart.com
docker compose down
```

See [../docs/website-creation.md](../docs/website-creation.md#isolated-environment-docker) for the
service layout and how the agent plugs in.
