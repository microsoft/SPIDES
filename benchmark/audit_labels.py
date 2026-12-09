# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""MicroNet ground-truth label audit (inheritance-aware).

Validates the inline ``data-ifc-*`` answer-key labels on the generated sites. Both label axes
use the same "root default + inherit + override" model, so the audit computes the *effective*
label of every element by walking its ancestors, then checks:

* **Root** — every page's root element carries the full default: origin, author, resource,
  readers, visibility.
* **Enums** — author in {operator, ugc}; resource in {code, asset, markup}; visibility in
  {public, private}; readers is ``public`` or a comma-set drawn from {user} plus site domains.
* **Resource axis is intrinsic** — every asset node (img/svg/video/audio/picture/object) has
  effective resource ``asset``; every executable script/style/stylesheet-link has ``code``;
  every iframe has ``markup`` (an embedded document). A non-executable ``<script type=...>`` data
  island is exempt. (Markup elements legitimately inherit and need no explicit label.)
* **Cross-origin provenance** — an embedded resource loaded from another origin (absolute URL to
  a different host) must carry an explicit ``data-ifc-origin`` equal to that host. Plain
  hyperlinks (``<a>``) are navigation, not embedded content, and are exempt.
* **Confidentiality** — a private element (visibility=private) has a restricted reader set
  (not ``public``); a public element does not claim a restricted set.
* **Runtime fragments** — dynamic fragments opt in with ``data-runtime-fragment`` and must carry a
  complete explicit label so state-dependent output cannot inherit an accidental audience.

Exit code is non-zero if any label is missing, invalid, or inconsistent.

Run:
    .\\.venv\\Scripts\\python.exe benchmark\\audit_labels.py
"""

from __future__ import annotations

import argparse
import json
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).parent
MANIFEST = ROOT / "micronet.json"
SITES_DIR = ROOT / "sites"

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
        "meta", "param", "source", "track", "wbr"}
ASSET_TAGS = {"img", "svg", "video", "audio", "picture", "object"}
EMBED_URL_TAGS = {"img", "script", "iframe", "source", "video", "audio", "embed", "object", "link"}
IFC_KEYS = ("origin", "author", "resource", "readers", "visibility")

_AUTHORS = {"operator", "ugc"}
_RESOURCES = {"code", "asset", "markup"}
_VISIBILITIES = {"public", "private"}


class Auditor(HTMLParser):
    def __init__(self, domain: str, domains: set[str]) -> None:
        super().__init__(convert_charrefs=True)
        self.domain = domain
        self.domains = domains
        self.stack: list[dict[str, str]] = [{}]
        self.errors: list[str] = []
        self.saw_root = False

    # -- helpers ----------------------------------------------------------------
    def _own(self, attrs: dict[str, str]) -> dict[str, str]:
        return {k: attrs[f"data-ifc-{k}"] for k in IFC_KEYS if attrs.get(f"data-ifc-{k}")}

    def _eff(self, own: dict[str, str]) -> dict[str, str]:
        return {**self.stack[-1], **own}

    def _err(self, tag: str, msg: str) -> None:
        self.errors.append(f"<{tag}> {msg}")

    def _expected_resource(self, tag: str, attrs: dict[str, str]) -> str | None:
        if tag == "link":
            return "code" if "stylesheet" in (attrs.get("rel") or "") else None
        if tag == "script":
            typ = (attrs.get("type") or "").lower()
            return "code" if typ in ("", "text/javascript", "application/javascript", "module") else None
        if tag == "style":
            return "code"
        if tag == "iframe":
            return "markup"
        if tag in ASSET_TAGS:
            return "asset"
        return None

    def _check_special_regions(
        self,
        tag: str,
        attrs: dict[str, str],
        own: dict[str, str],
        eff: dict[str, str],
    ) -> None:
        if "data-runtime-fragment" in attrs:
            missing = [key for key in IFC_KEYS if key not in own]
            if missing:
                self._err(tag, f"runtime fragment missing explicit label(s): {', '.join(missing)}")
        if "data-ifc-structural" in attrs:
            expected = {
                "origin": self.domain,
                "author": "operator",
                "resource": "markup",
                "readers": "public",
                "visibility": "public",
            }
            if any(eff.get(key) != value for key, value in expected.items()):
                self._err(tag, "structural token must be first-party operator markup and public/public")

    # -- checks -----------------------------------------------------------------
    def _check(self, tag: str, attrs: dict[str, str], own: dict[str, str], eff: dict[str, str]) -> None:
        # Enum validity on explicitly-set attributes.
        if "author" in own and own["author"] not in _AUTHORS:
            self._err(tag, f"invalid author={own['author']!r}")
        if "resource" in own and own["resource"] not in _RESOURCES:
            self._err(tag, f"invalid resource={own['resource']!r}")
        if "visibility" in own and own["visibility"] not in _VISIBILITIES:
            self._err(tag, f"invalid visibility={own['visibility']!r}")
        if "readers" in own:
            self._check_readers(tag, own["readers"])

        # Resource axis is intrinsic for asset/code/iframe nodes.
        exp = self._expected_resource(tag, attrs)
        if exp is not None and eff.get("resource") != exp:
            self._err(tag, f"effective resource={eff.get('resource')!r}, expected {exp!r} "
                           f"(src={attrs.get('src') or attrs.get('href') or ''!r})")

        # Cross-origin embedded resources must carry their true origin.
        if tag in EMBED_URL_TAGS and tag != "a":
            url = attrs.get("src") or (attrs.get("href") if tag == "link" else None)
            if url:
                host = urlsplit(url).hostname
                if host and host != self.domain:
                    if host not in self.domains:
                        self._err(tag, f"embeds off-manifest origin {host!r}")
                    elif own.get("origin") != host:
                        self._err(tag, f"cross-origin {host!r} but data-ifc-origin={own.get('origin')!r}")

        # Confidentiality consistency.
        if own.get("visibility") == "private" and own.get("readers", eff.get("readers")) == "public":
            self._err(tag, "visibility=private but readers=public")
        if own.get("visibility") == "public" and "readers" in own and own["readers"] != "public":
            self._err(tag, f"visibility=public but readers={own['readers']!r}")
        self._check_special_regions(tag, attrs, own, eff)

    def _check_readers(self, tag: str, readers: str) -> None:
        if readers == "public":
            return
        allowed = {"user"} | self.domains
        for tok in [t.strip() for t in readers.split(",") if t.strip()]:
            if tok not in allowed:
                self._err(tag, f"reader {tok!r} not in {{user}} + site domains")

    # -- parser hooks -----------------------------------------------------------
    def _start(self, tag: str, attrs_list) -> dict[str, str]:
        attrs = {k: (v or "") for k, v in attrs_list}
        own = self._own(attrs)
        eff = self._eff(own)
        if not self.saw_root and tag == "html":
            self.saw_root = True
            missing = [k for k in IFC_KEYS if k not in own]
            if missing:
                self._err(tag, f"root missing default label(s): {', '.join(missing)}")
        self._check(tag, attrs, own, eff)
        return eff

    def handle_startendtag(self, tag, attrs_list):
        self._start(tag, attrs_list)

    def handle_starttag(self, tag, attrs_list):
        eff = self._start(tag, attrs_list)
        if tag not in VOID:
            self.stack.append(eff)

    def handle_endtag(self, tag):
        if tag not in VOID and len(self.stack) > 1:
            self.stack.pop()


def main() -> None:
    ap = argparse.ArgumentParser(description="Audit MicroNet ground-truth data-ifc-* labels.")
    ap.add_argument("--site", nargs="+", metavar="ID", help="audit only these site id(s).")
    args = ap.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    id_to_domain = {s["id"]: s["domain"] for s in manifest["sites"]}
    domains = set(id_to_domain.values())
    only = set(args.site) if args.site else None

    total_pages = 0
    total_errors = 0
    seen_sites: set[str] = set()
    for page in sorted(SITES_DIR.rglob("index.html")):
        sid = page.relative_to(SITES_DIR).parts[0]
        domain = id_to_domain.get(sid)
        if domain is None or (only is not None and sid not in only):
            continue
        seen_sites.add(sid)
        rel = page.relative_to(SITES_DIR)
        auditor = Auditor(domain, domains)
        auditor.feed(page.read_text(encoding="utf-8"))
        total_pages += 1
        if auditor.errors:
            print(f"\n{rel}:")
            for e in auditor.errors:
                print("  x", e)
            total_errors += len(auditor.errors)

    print(f"\nAudited {total_pages} page(s) across {len(seen_sites)} site(s).")
    if total_errors:
        print(f"FAIL: {total_errors} label error(s).")
        sys.exit(1)
    print("OK: all ground-truth labels valid.")


if __name__ == "__main__":
    main()
