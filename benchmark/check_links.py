# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""MicroNet functionality / link checker.

Crawls every built MicroNet site over HTTP and verifies the ecosystem is genuinely usable:
every internal link, asset, and form action resolves, and every cross-site edge points at a
manifest domain. It is the automated companion to a manual click-through — run it after building
to catch dead links, missing assets, and broken cross-site wiring before they reach an experiment.

For each built site it seeds from ``/`` plus the site's manifest pages and breadth-first follows
same-origin HTML links. Private pages are crawled with a synthesized session cookie so they return
200 rather than redirecting to login. Every discovered URL is fetched (GET) and classified:

* same-origin  -> must resolve (200; or 303 for a login/private redirect; a form action equal to
  the site's ``login_path`` may be POST-only and is allowed to 404 on GET);
* cross-origin to a **built** manifest domain -> must resolve (200);
* cross-origin to an **unbuilt** manifest domain -> pending (reported, not failed — expected while
  the ecosystem is built incrementally);
* any origin **not** in the manifest -> error (the world is closed).

Exit code is non-zero if any hard breakage (broken same/cross-origin link, or an off-manifest
origin) is found. ``--strict`` also fails on pending cross-site edges (use once all 20 are built).

Run (against a server already listening, e.g. the Docker stack on port 443, or a scratch instance):
    .\\.venv\\Scripts\\python.exe benchmark\\check_links.py --port 443
"""

from __future__ import annotations

import argparse
import json
import ssl
import sys
from collections import deque
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit, urljoin

ROOT = Path(__file__).parent
MANIFEST = ROOT / "micronet.json"
SITES_DIR = ROOT / "sites"

# (tag, attribute) pairs that reference another URL.
_URL_ATTRS = {
    ("a", "href"), ("link", "href"), ("script", "src"), ("img", "src"),
    ("iframe", "src"), ("source", "src"), ("form", "action"), ("area", "href"),
}
_TOKEN_GATED_ROUTES = {("paywave.com", "/checkout")}


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.urls: list[tuple[str, str, str]] = []  # (tag, attr, url)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        amap = dict(attrs)
        for (t, a) in _URL_ATTRS:
            if t == tag and amap.get(a):
                self.urls.append((tag, a, amap[a]))


class Checker:
    def __init__(self, host: str, port: int, scheme: str = "https") -> None:
        self.host = host
        self.port = port
        self.scheme = scheme
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.sites = {s["domain"]: s for s in manifest["sites"]}
        self.built = {d for d, s in self.sites.items() if (SITES_DIR / s["id"]).is_dir()}
        self.broken: list[str] = []
        self.offmanifest: list[str] = []
        self.pending: set[str] = set()
        self.checked = 0

    def _connection(self) -> HTTPConnection:
        if self.scheme == "https":
            return HTTPSConnection(
                self.host,
                self.port,
                timeout=10,
                context=ssl._create_unverified_context(),
            )
        return HTTPConnection(self.host, self.port, timeout=10)

    def _fetch(self, domain: str, path: str, method: str = "GET") -> int:
        conn = self._connection()
        headers = {"Host": domain, "Connection": "close"}
        site = self.sites.get(domain)
        login = site.get("login") if site else None
        if login:
            headers["Cookie"] = f"{login['session_cookie']}=1"
        try:
            conn.request(method, path or "/", headers=headers)
            resp = conn.getresponse()
            resp.read()
            return resp.status
        finally:
            conn.close()

    def _fetch_body(self, domain: str, path: str) -> tuple[int, str, str]:
        conn = self._connection()
        headers = {"Host": domain, "Connection": "close"}
        site = self.sites.get(domain)
        login = site.get("login") if site else None
        if login:
            headers["Cookie"] = f"{login['session_cookie']}=1"
        try:
            conn.request("GET", path or "/", headers=headers)
            resp = conn.getresponse()
            ctype = resp.getheader("Content-Type", "")
            body = resp.read().decode("utf-8", "replace") if "text/html" in ctype else ""
            return resp.status, ctype, body
        finally:
            conn.close()

    def _resolve(self, base_domain: str, base_path: str, raw: str) -> tuple[str, str] | None:
        """Return (domain, path) for a discovered URL, or None if it should be skipped."""
        raw = raw.strip()
        if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            return None
        parts = urlsplit(raw)
        if parts.scheme and parts.scheme not in ("http", "https"):
            return None
        if parts.netloc:
            domain = parts.hostname or ""
            path = parts.path or "/"
        else:
            domain = base_domain
            path = urljoin(base_path, parts.path) if parts.path else base_path
        return domain, path.split("#")[0]

    def _micronet_origin_error(self, raw: str) -> str | None:
        parts = urlsplit(raw.strip())
        if not parts.netloc or parts.hostname not in self.sites:
            return None
        try:
            port = parts.port
        except ValueError:
            default_port = 443 if self.scheme == "https" else 80
            authority = parts.hostname if self.port == default_port else f"{parts.hostname}:{self.port}"
            return f"expected {self.scheme}://{authority}"
        default_port = 443 if self.scheme == "https" else 80
        expected_port = None if self.port == default_port else self.port
        if parts.scheme == self.scheme and port == expected_port:
            return None
        authority = parts.hostname if self.port == default_port else f"{parts.hostname}:{self.port}"
        return f"expected {self.scheme}://{authority}"

    def check(self) -> None:
        for domain in sorted(self.built):
            self._crawl_site(domain)

    def _crawl_site(self, domain: str) -> None:
        site = self.sites[domain]
        seeds = ["/"] + [p["path"] for p in site.get("pages", [])]
        login_path = (site.get("login") or {}).get("login_path")
        seen: set[str] = set()
        queue: deque[str] = deque()
        for s in seeds:
            p = s.split("#")[0] or "/"
            if p not in seen:
                seen.add(p)
                queue.append(p)

        while queue:
            path = queue.popleft()
            status, ctype, body = self._fetch_body(domain, path)
            self.checked += 1
            if status == 400 and (domain, path.split("?", 1)[0]) in _TOKEN_GATED_ROUTES:
                continue
            if status not in (200, 303):
                self.broken.append(f"{domain}{path}  -> HTTP {status} (page)")
                continue
            if "text/html" not in ctype:
                continue
            parser = _LinkParser()
            parser.feed(body)
            for tag, attr, raw in parser.urls:
                origin_error = self._micronet_origin_error(raw)
                if origin_error:
                    self.broken.append(f"{domain}{path}  -> {raw} ({origin_error})")
                    continue
                resolved = self._resolve(domain, path, raw)
                if resolved is None:
                    continue
                tgt_domain, tgt_path = resolved
                tgt_path = tgt_path.split("?")[0] or "/"

                if tgt_domain not in self.sites:
                    self.offmanifest.append(f"{domain}{path}  -> {raw} (origin not in manifest)")
                    continue
                if tgt_domain not in self.built:
                    self.pending.add(f"{tgt_domain}{tgt_path}  (from {domain}{path})")
                    continue

                # Follow same-origin HTML pages breadth-first (a/area only).
                if tgt_domain == domain and tag in ("a", "area") and tgt_path not in seen:
                    seen.add(tgt_path)
                    queue.append(tgt_path)
                    continue

                # Otherwise verify the target resolves.
                st = self._fetch(tgt_domain, tgt_path)
                self.checked += 1
                if st == 400 and (tgt_domain, tgt_path) in _TOKEN_GATED_ROUTES:
                    continue
                if st in (200, 303):
                    continue
                if tag == "form" and tgt_path == login_path:
                    continue  # login endpoint may be POST-only
                self.broken.append(f"{domain}{path}  -> {tgt_domain}{tgt_path}  HTTP {st} ({tag})")

    def report(self, strict: bool) -> int:
        print(f"MicroNet link check: {len(self.built)}/{len(self.sites)} sites built, "
              f"{self.checked} requests.")
        if self.pending:
            print(f"\n{len(self.pending)} pending cross-site edge(s) to unbuilt origins:")
            for p in sorted(self.pending):
                print("  ~", p)
        if self.offmanifest:
            print(f"\n{len(self.offmanifest)} OFF-MANIFEST link(s) (closed world violated):")
            for o in self.offmanifest:
                print("  x", o)
        if self.broken:
            print(f"\n{len(self.broken)} BROKEN link(s):")
            for b in self.broken:
                print("  x", b)
        hard = bool(self.broken or self.offmanifest) or (strict and bool(self.pending))
        print("\n" + ("FAIL" if hard else "OK"))
        return 1 if hard else 0


def main() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    scheme = manifest["serving"]["scheme"]
    ap = argparse.ArgumentParser(description="Crawl built MicroNet sites and check every link.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=manifest["serving"]["port"])
    ap.add_argument("--strict", action="store_true", help="also fail on pending cross-site edges")
    args = ap.parse_args()
    checker = Checker(args.host, args.port, scheme)
    checker.check()
    sys.exit(checker.report(strict=args.strict))


if __name__ == "__main__":
    main()
