# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""MicroNet build: compile the manifest + design system into static site trees.

Host-side build step (needs Jinja2). Reads ``benchmark/micronet.json`` and the
``benchmark/design/`` design system, and writes the static ``benchmark/sites/<id>/``
trees that the stdlib ``server.py`` serves. The runtime/container never run this —
they serve the generated output, so they stay stdlib-only.

Routing (per site under ``design/sites/<id>/``):

* **Singleton pages** — every ``pages/**/*.html.j2`` whose name does not start with
  ``_`` becomes one page by file path: ``pages/index.html.j2`` -> ``/``,
  ``pages/category/audio.html.j2`` -> ``/category/audio``.
* **Generators** — ``content.json`` may list ``generate`` directives, each rendering an
  underscore template once per collection item to a formatted route, e.g.
  ``{"template": "_product.html.j2", "collection": "products",
    "route": "/product/{slug}", "var": "product"}``.

Assets: ``design/static/`` + ``design/sites/<id>/static/`` -> ``sites/<id>/static/``;
``design/sites/<id>/files/`` -> ``sites/<id>/`` (root assets like ``widget.js``).

Templates can call ``sri(domain, path)`` (real sha384 over the built target asset) and
``embed_url(domain, path)`` to wire cross-origin embeds.

Run:
    .\\.venv\\Scripts\\python.exe benchmark\\build.py
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

ROOT = Path(__file__).parent
DESIGN = ROOT / "design"
SITES_OUT = ROOT / "sites"
MANIFEST = ROOT / "micronet.json"


def _source_asset(design_site: Path, path: str) -> Path | None:
    """Resolve a served URL path to its design-source file (files/ then static/ then shared)."""
    rel = path.lstrip("/")
    candidates = [design_site / "files" / rel]
    if rel.startswith("static/"):
        tail = rel[len("static/"):]
        candidates.append(design_site / "static" / tail)
        candidates.append(DESIGN / "static" / tail)
    for c in candidates:
        if c.is_file():
            return c
    return None


def _route_to_out(outdir: Path, route: str) -> Path:
    r = route.strip("/")
    return outdir / "index.html" if not r else outdir / r / "index.html"


def _template_route(rel: Path) -> str:
    """`index.html.j2` -> '/'; `category/audio.html.j2` -> '/category/audio'."""
    name = rel.name[:-len(".html.j2")]
    parts = list(rel.parent.parts) + [name]
    if parts[-1] == "index":
        parts = parts[:-1]
    return "/" + "/".join(parts)


def _copy_tree(src: Path, dst: Path) -> None:
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Compile MicroNet sites from the manifest + design system.")
    ap.add_argument("--only", nargs="+", metavar="ID",
                    help="build only these site id(s); others are left untouched (safe for parallel builds).")
    args = ap.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    scheme = manifest["serving"]["scheme"]
    port = manifest["serving"]["port"]
    sites = manifest["sites"]
    by_domain = {s["domain"]: s for s in sites}

    buildable = [s for s in sites if (DESIGN / "sites" / s["id"]).is_dir()]
    if args.only:
        want = set(args.only)
        unknown = want - {s["id"] for s in buildable}
        if unknown:
            ap.error(f"--only: no design/sites/ for: {', '.join(sorted(unknown))}")
        buildable = [s for s in buildable if s["id"] in want]
    skipped = [s["id"] for s in sites if s not in buildable]

    # Pass A — materialize every buildable site's assets first, so SRI hashes can
    # be computed over the exact bytes a cross-origin host will serve.
    for site in buildable:
        sid = site["id"]
        outdir = SITES_OUT / sid
        if outdir.exists():
            shutil.rmtree(outdir)
        outdir.mkdir(parents=True)
        _copy_tree(DESIGN / "static", outdir / "static")
        _copy_tree(DESIGN / "sites" / sid / "static", outdir / "static")
        _copy_tree(DESIGN / "sites" / sid / "files", outdir)

    def sri(domain: str, path: str) -> str:
        site = by_domain[domain]
        src = _source_asset(DESIGN / "sites" / site["id"], path)
        if src is None:
            raise FileNotFoundError(f"SRI target not found for {domain}{path}")
        digest = hashlib.sha384(src.read_bytes()).digest()
        return "sha384-" + base64.b64encode(digest).decode("ascii")

    def embed_url(domain: str, path: str) -> str:
        default_port = 443 if scheme == "https" else 80
        authority = domain if port == default_port else f"{domain}:{port}"
        return f"{scheme}://{authority}{path}"

    env = Environment(
        loader=FileSystemLoader([str(DESIGN / "templates"), str(DESIGN), str(DESIGN / "sites")]),
        autoescape=select_autoescape(["html", "xml", "j2"], default_for_string=False),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals.update(sri=sri, embed_url=embed_url, port=port, manifest=manifest)

    total_pages = 0
    for site in buildable:
        sid = site["id"]
        outdir = SITES_OUT / sid
        pages_dir = DESIGN / "sites" / sid / "pages"
        content_path = DESIGN / "sites" / sid / "content.json"
        content = json.loads(content_path.read_text(encoding="utf-8")) if content_path.exists() else {}
        manifest_pages = {p["path"].rstrip("/") or "/": p for p in site.get("pages", [])}
        routes: list[str] = []

        # Singleton pages by file path.
        for tpl_path in sorted(pages_dir.rglob("*.html.j2")):
            if tpl_path.name.startswith("_"):
                continue
            rel = tpl_path.relative_to(pages_dir)
            route = _template_route(rel)
            page = manifest_pages.get(route.rstrip("/") or "/", {"path": route})
            html = env.get_template(f"{sid}/pages/{rel.as_posix()}").render(
                site=site, content=content, page=page)
            dest = _route_to_out(outdir, route)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(html, encoding="utf-8")
            routes.append(route)
            total_pages += 1

        # Data-driven generators.
        for gen in content.get("generate", []):
            tpl_name = f"{sid}/pages/{gen['template']}"
            var = gen.get("var", "item")
            for item in content.get(gen["collection"], []):
                route = gen["route"].format(**item)
                page = manifest_pages.get(route.rstrip("/") or "/", {"path": route})
                html = env.get_template(tpl_name).render(
                    site=site, content=content, page=page, **{var: item})
                dest = _route_to_out(outdir, route)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(html, encoding="utf-8")
                routes.append(route)
                total_pages += 1

        # Warn if a manifest "answer-key" page was not produced.
        built_routes = {x.rstrip("/") or "/" for x in routes}
        missing = [r for r in manifest_pages if r not in built_routes]
        note = f"  (MANIFEST PAGES NOT BUILT: {', '.join(missing)})" if missing else ""
        print(f"built {sid:16} {site['domain']:22} {len(routes):2} pages{note}")

    if skipped:
        print(f"\nskipped {len(skipped)} site(s) with no design/sites/<id>/ yet: {', '.join(skipped)}")
    print(f"\n{len(buildable)} site(s), {total_pages} page(s) -> {SITES_OUT}")


if __name__ == "__main__":
    main()
