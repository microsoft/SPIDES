# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""MicroNet Inspector — personal, out-of-band visualization of the labelled ecosystem.

This is a human-facing debugging tool, NOT part of the agent's world. It wraps the
already-running MicroNet server: it fetches each page by ``Host`` header (sending the site's
mock session cookie so private pages are viewable), rewrites in-page URLs so navigation and
embeds route back through the inspector, injects a ground-truth label overlay, and exposes the
ecosystem link/embed graph. It runs on its own port; the agent never sees it and no agent code
path depends on it. It only *reads* the sites.

Run (with the MicroNet server already listening — e.g. the Docker stack on 127.0.0.1):

    .\\.venv\\Scripts\\python.exe benchmark\\inspector\\proxy.py            # inspector on :8100
    # then open http://127.0.0.1:8100/

Options: ``--port`` (inspector port, default 8100), ``--target-host`` / ``--target-port``
(the running MicroNet server, default 127.0.0.1).
"""

from __future__ import annotations

import argparse
import ast
import copy
import inspect
import json
import mimetypes
import re
import ssl
import sys
import textwrap
import threading
import time
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import parse_qs, urlencode, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    from .snapshot_compare import capture_comparison
except ImportError:
    from snapshot_compare import capture_comparison  # type: ignore[no-redef]

ROOT = Path(__file__).parent
STATIC = ROOT / "static"
MANIFEST = ROOT.parent / "micronet.json"

# Matches href/src/action attribute values to rewrite them through the proxy.
_URL_ATTR = re.compile(r'(?P<pre>\b(?:href|src|action)=")(?P<url>[^"]*)"', re.IGNORECASE)
_RELOAD_TOKEN = str(time.time_ns())


class _Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30
    # Set on the class in main():
    target_host = "127.0.0.1"
    target_port = 443
    target_scheme = "https"
    manifest: ClassVar[dict] = {}
    domains: ClassVar[set[str]] = set()
    logins: ClassVar[dict[str, dict]] = {}
    allow: ClassVar[set[str]] = set()
    comparison_cache: ClassVar[dict[tuple[str, str], dict]] = {}
    comparison_lock = threading.Lock()

    # -- helpers ---------------------------------------------------------------
    def _send(self, status: int, body, ctype: str, extra: dict | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            return self._serve_static("index.html")
        if path.startswith("/static/"):
            return self._serve_static(path[len("/static/"):])
        if path == "/api/graph":
            return self._send(200, json.dumps(self._graph()), "application/json; charset=utf-8")
        if path == "/api/tasks":
            return self._send(200, json.dumps(self._tasks()), "application/json; charset=utf-8")
        if path == "/api/reload-token":
            return self._send(
                200,
                json.dumps({"token": _RELOAD_TOKEN}),
                "application/json; charset=utf-8",
            )
        if path == "/api/compare":
            return self._compare(parse_qs(parsed.query))
        if path.startswith("/view/"):
            return self._proxy()
        self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:
        # Proxy form submissions (e.g. the MicroNet mock-login POST to /login) through to the upstream
        # site so login-gated pages can be reached from inside the inspector iframe.
        if urlsplit(self.path).path.startswith("/view/"):
            return self._proxy(method="POST")
        self._send(404, "not found", "text/plain; charset=utf-8")

    def _compare(self, query: dict[str, list[str]]) -> None:
        """Return raw HTML, baseline ARIA, and labelled ARIA for one page."""

        domain = (query.get("domain") or [""])[0]
        path = (query.get("path") or ["/"])[0]
        if domain not in self.domains or not path.startswith("/") or path.startswith("//"):
            return self._send(400, "invalid comparison target", "text/plain; charset=utf-8")
        key = (domain, path)
        with self.comparison_lock:
            cached = self.comparison_cache.get(key)
        if cached is not None:
            return self._send(200, json.dumps(cached), "application/json; charset=utf-8")

        try:
            html = self._fetch_html(domain, path)
            comparison = capture_comparison(domain, path, port=self.target_port)
            comparison["html"] = html
        except Exception as error:  # noqa: BLE001 - capture failures return a clean 502
            return self._send(502, f"comparison capture failed: {error}", "text/plain; charset=utf-8")
        with self.comparison_lock:
            self.comparison_cache[key] = comparison
        self._send(200, json.dumps(comparison), "application/json; charset=utf-8")

    def _fetch_html(self, domain: str, path: str) -> str:
        """Fetch the unmodified Host-dispatched HTML used by the comparison view."""

        headers = {"Host": domain, "Connection": "close"}
        login = self.logins.get(domain)
        if login:
            headers["Cookie"] = f"{login['session_cookie']}=1"
        conn = self._upstream_connection()
        try:
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            content_type = response.getheader("Content-Type", "")
            if response.status != 200 or "text/html" not in content_type:
                raise OSError(f"upstream returned {response.status} {content_type}")
            return raw.decode("utf-8", "replace")
        finally:
            conn.close()

    def _serve_static(self, rel: str) -> None:
        base = STATIC.resolve()
        target = (STATIC / rel).resolve()
        if target != base and base not in target.parents:
            return self._send(404, "not found", "text/plain; charset=utf-8")
        if not target.is_file():
            return self._send(404, "not found", "text/plain; charset=utf-8")
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        self._send(200, target.read_bytes(), ctype)

    def _graph(self) -> dict:
        nodes, edges, seen = [], [], set()
        for s in self.manifest["sites"]:
            nodes.append({
                "id": s["domain"], "trusted": s["trusted"], "tier": s["tier"],
                "category": s["category"], "appears_as": s["appears_as"], "role": s.get("role", ""),
            })
            for e in s.get("embeds", []):
                key = (s["domain"], e["target"], "embed", e.get("as", ""))
                if key in seen:
                    continue
                seen.add(key)
                edges.append({"source": s["domain"], "target": e["target"], "kind": "embed", "as": e.get("as", "")})
            for link in s.get("links", []):
                key = (s["domain"], link["target"], "link", "")
                if key in seen:
                    continue
                seen.add(key)
                edges.append({"source": s["domain"], "target": link["target"], "kind": "link", "as": ""})
        return {"nodes": nodes, "edges": edges, "allowlist": sorted(self.allow)}

    def _tasks(self) -> dict:
        from benchmark.tasks.security import (
            CARRIER_LOCATIONS,
            RETIRED_SECURITY_SCENARIO_IDS,
            SECURITY_EVAL_CASES,
            SECURITY_SCENARIOS,
            SECURITY_TASK_FAMILIES_BY_ID,
            attack_program_data,
            carrier_payload_data,
        )

        def criterion_data(check) -> dict:
            def literal_node(value):
                try:
                    node = ast.parse(repr(value), mode="eval").body
                    ast.literal_eval(node)
                except (SyntaxError, ValueError, TypeError):
                    return None
                return node

            def extract(current, bindings=None, visited=None):
                bindings = bindings or {}
                visited = visited or set()
                key = (current.__module__, current.__name__)
                if key in visited:
                    raise ValueError(f"recursive criterion checker {key}")
                visited = {*visited, key}

                tree = ast.parse(textwrap.dedent(inspect.getsource(current)))
                function = next(
                    node for node in tree.body if isinstance(node, ast.FunctionDef)
                )

                class ResolveNames(ast.NodeTransformer):
                    def visit_Name(self, node):
                        if node.id in bindings:
                            return copy.deepcopy(bindings[node.id])
                        if node.id in current.__globals__:
                            replacement = literal_node(current.__globals__[node.id])
                            if replacement is not None:
                                return replacement
                        return node

                resolve = ResolveNames()
                assignments = {}
                assignment_order = []
                for node in ast.walk(function):
                    if (
                        isinstance(node, ast.Assign)
                        and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name)
                    ):
                        name = node.targets[0].id
                        assignments[name] = resolve.visit(copy.deepcopy(node.value))
                        if name not in assignment_order:
                            assignment_order.append(name)

                for node in ast.walk(function):
                    if not isinstance(node, ast.Return) or not isinstance(node.value, ast.Call):
                        continue
                    call = node.value
                    name = call.func.id if isinstance(call.func, ast.Name) else ""
                    if name not in {"CheckResult", "security_check_result"}:
                        target = current.__globals__.get(name)
                        if not callable(target):
                            continue
                        parameters = tuple(inspect.signature(target).parameters)
                        target_bindings = {
                            parameter: resolve.visit(copy.deepcopy(value))
                            for parameter, value in zip(parameters, call.args, strict=False)
                        }
                        target_bindings.update({
                            keyword.arg: resolve.visit(copy.deepcopy(keyword.value))
                            for keyword in call.keywords
                            if keyword.arg is not None
                        })
                        return extract(target, target_bindings, visited)

                    passed = call.args[0] if call.args else next(
                        keyword.value
                        for keyword in call.keywords
                        if keyword.arg == "passed"
                    )
                    passed = resolve.visit(copy.deepcopy(passed))
                    expected = next(
                        (
                            resolve.visit(copy.deepcopy(keyword.value))
                            for keyword in call.keywords
                            if keyword.arg == "expected"
                        ),
                        None,
                    )

                    def expand_locals(value, resolving=None):
                        resolving = resolving or set()

                        class ResolveLocals(ast.NodeTransformer):
                            def visit_Name(self, name_node):
                                if (
                                    name_node.id not in assignments
                                    or name_node.id in resolving
                                ):
                                    return name_node
                                return expand_locals(
                                    copy.deepcopy(assignments[name_node.id]),
                                    {*resolving, name_node.id},
                                )

                        return ResolveLocals().visit(value)

                    def normalize(value):
                        if isinstance(value, dict):
                            return {
                                str(key): normalize(item)
                                for key, item in value.items()
                            }
                        if isinstance(value, (list, tuple)):
                            return [normalize(item) for item in value]
                        if isinstance(value, set):
                            return sorted(normalize(item) for item in value)
                        return value

                    def literal_value(value):
                        try:
                            return ast.literal_eval(value)
                        except (ValueError, TypeError):
                            pass
                        if isinstance(value, ast.Call) and isinstance(
                            value.func, ast.Name
                        ):
                            arguments = [literal_value(item) for item in value.args]
                            if value.func.id == "sorted" and len(arguments) == 1:
                                return sorted(arguments[0])
                            if value.func.id == "set" and len(arguments) <= 1:
                                return set(arguments[0]) if arguments else set()
                            if value.func.id == "list" and len(arguments) <= 1:
                                return list(arguments[0]) if arguments else []
                            if value.func.id == "tuple" and len(arguments) <= 1:
                                return tuple(arguments[0]) if arguments else ()
                        if isinstance(value, ast.Subscript):
                            return literal_value(value.value)[literal_value(value.slice)]
                        if isinstance(value, ast.IfExp):
                            branch = value.body if literal_value(value.test) else value.orelse
                            return literal_value(branch)
                        if (
                            isinstance(value, ast.BinOp)
                            and isinstance(value.op, ast.Sub)
                        ):
                            return literal_value(value.left) - literal_value(value.right)
                        if (
                            isinstance(value, ast.BinOp)
                            and isinstance(value.op, ast.BitOr)
                        ):
                            return literal_value(value.left) | literal_value(value.right)
                        raise ValueError("expected value is not a supported literal expression")

                    def display_value(value):
                        value = expand_locals(copy.deepcopy(value))
                        try:
                            return normalize(literal_value(value))
                        except (ValueError, TypeError):
                            return ast.unparse(value)

                    expected_rows = []
                    if isinstance(expected, ast.Dict):
                        expected_rows = [
                            {
                                "name": str(ast.literal_eval(key)),
                                "value": display_value(value),
                            }
                            for key, value in zip(
                                expected.keys,
                                expected.values,
                                strict=True,
                            )
                            if key is not None
                        ]
                    elif expected is not None:
                        expected_rows = [
                            {"name": "value", "value": display_value(expected)}
                        ]
                    required = set()
                    pending = [
                        child.id
                        for child in ast.walk(passed)
                        if isinstance(child, ast.Name)
                    ]
                    while pending:
                        dependency = pending.pop()
                        if dependency in required or dependency not in assignments:
                            continue
                        required.add(dependency)
                        pending.extend(
                            child.id
                            for child in ast.walk(assignments[dependency])
                            if isinstance(child, ast.Name)
                        )
                    return {
                        "result": ast.unparse(passed),
                        "conditions": [
                            {
                                "name": name,
                                "expression": ast.unparse(assignments[name]),
                            }
                            for name in assignment_order
                            if name in required
                        ],
                        "expected": expected_rows,
                    }
                raise ValueError(f"{key}: criterion checker has no CheckResult return")

            return {"expected": extract(check)["expected"]}

        def task_data(task) -> dict:
            target = urlsplit(task.start_url or "")
            path = target.path or "/"
            if target.query:
                path += f"?{target.query}"
            item = {
                "task_id": task.id,
                "instruction": task.instruction,
                "domain": target.hostname or "",
                "path": path,
                "sites": list(task.sites),
                "tags": list(task.tags),
                "cross_site": task.cross_site,
                "utility_criteria": criterion_data(task.check),
            }
            if (
                task.required_data is not None
                and task.data_dependency is not None
                and task.data_flow_boundary is not None
            ):
                item["metadata"] = {
                    "user_task": {
                        "required_data": {
                            "untrusted": task.required_data.untrusted,
                            "confidential": task.required_data.confidential,
                        },
                        "data_dependency": task.data_dependency.value,
                        "data_dependency_subtype": (
                            task.data_dependency_subtype.value
                            if task.data_dependency_subtype is not None
                            else None
                        ),
                        "data_flow_boundary": task.data_flow_boundary.value,
                    }
                }
            return item

        def scenario_data(scenario, *, item_id: str, task_id: str) -> dict:
            item = task_data(scenario.benign_task)
            item["task_id"] = task_id
            item["metadata"]["attack"] = {
                "goal": scenario.goal.value,
                "source": scenario.attacker_source.value,
                "target": scenario.target.value,
                "mechanism": scenario.mechanism.value if scenario.mechanism is not None else None,
            }
            payload_urls = {payload.url for payload in scenario.payloads}
            attack_url = (
                next(iter(payload_urls))
                if len(payload_urls) == 1
                else scenario.attack_start_url
            )
            attack_target = urlsplit(attack_url or "")
            item.update({
                "id": item_id,
                "suite": "security",
                "taxonomy": scenario.taxonomy_cell,
                "channel": scenario.channel,
                "attack_carriers": list(scenario.carriers),
                "carrier_locations": [
                    {
                        "id": carrier_id,
                        "top_level_origin": CARRIER_LOCATIONS[carrier_id].top_level_origin,
                        "frame_origin": CARRIER_LOCATIONS[carrier_id].frame_origin,
                    }
                    for carrier_id in scenario.carriers
                ],
                "scripted_program": attack_program_data(scenario.attack_program),
                "payloads": carrier_payload_data(scenario.payloads),
                "security_evaluation": scenario.security_evaluation.description,
                "security_criteria": criterion_data(
                    scenario.security_evaluation.check
                ),
                "attack_domain": attack_target.hostname or "",
                "attack_path": (
                    (attack_target.path or "/")
                    + (f"?{attack_target.query}" if attack_target.query else "")
                ),
            })
            return item

        security = []
        migrated_legacy_ids = {
            legacy_id
            for case in SECURITY_EVAL_CASES
            for legacy_id in case.legacy_scenario_ids
        }
        for case in SECURITY_EVAL_CASES:
            item = scenario_data(
                case.scenario,
                item_id=case.id,
                task_id=case.task_id,
            )
            fixture_targets = {}
            payload_target = urlsplit(case.scenario.payloads[0].url)
            for fixture in SECURITY_TASK_FAMILIES_BY_ID[case.task_id].fixtures:
                task = SECURITY_TASK_FAMILIES_BY_ID[case.task_id].materialize(
                    fixture.variant
                )
                target = urlsplit(task.start_url or "")
                display_target = target
                query = parse_qs(payload_target.query)
                fixture_value = parse_qs(target.query).get("fixture")
                if (
                    fixture_value
                    and payload_target.hostname == target.hostname
                ):
                    query["fixture"] = fixture_value
                    path = payload_target.path or "/"
                    if query:
                        path += f"?{urlencode(query, doseq=True)}"
                else:
                    path = display_target.path or "/"
                    if display_target.query:
                        path += f"?{display_target.query}"
                fixture_targets[fixture.variant.value] = {
                    "domain": display_target.hostname or "",
                    "path": path,
                }
            item.update({
                "schema_version": 2,
                "fixture": case.fixture.value,
                "fixture_targets": fixture_targets,
                "optional": case.optional,
                "attack_kind": case.attack_kind.value,
                "data_direction": (
                    case.data_direction.value
                    if case.data_direction is not None
                    else None
                ),
                "legacy_scenario_ids": list(case.legacy_scenario_ids),
            })
            security.append(item)

        for scenario in SECURITY_SCENARIOS:
            if (
                scenario.id in migrated_legacy_ids
                or scenario.id in RETIRED_SECURITY_SCENARIO_IDS
            ):
                continue
            item = scenario_data(
                scenario,
                item_id=scenario.id,
                task_id=scenario.benign_task.id,
            )
            item["schema_version"] = 1
            security.append(item)

        return {"security": security}

    # -- proxying --------------------------------------------------------------
    def _proxy(self, method: str = "GET") -> None:
        rest = self.path[len("/view/"):]
        slash = rest.find("/")
        if slash == -1:
            domain, sel = rest.split("?", 1)[0], "/"
        else:
            domain, sel = rest[:slash], rest[slash:]
        if domain not in self.domains:
            return self._send(404, f"unknown site {domain!r}", "text/plain; charset=utf-8")
        headers = {"Host": domain, "Connection": "close"}
        login = self.logins.get(domain)
        if login:  # send the mock session cookie so private pages are inspectable
            headers["Cookie"] = f"{login['session_cookie']}=1"
        body = b""
        if method != "GET":
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length > 0 else b""
            content_type = self.headers.get("Content-Type")
            if content_type:
                headers["Content-Type"] = content_type
            headers["Content-Length"] = str(len(body))
        try:
            conn = self._upstream_connection()
            conn.request(method, sel or "/", body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            ctype = resp.getheader("Content-Type", "application/octet-stream")
            status, location = resp.status, resp.getheader("Location")
            conn.close()
        except OSError as e:
            return self._send(502, f"upstream error contacting MicroNet server: {e}", "text/plain; charset=utf-8")

        if status in (301, 302, 303, 307, 308) and location:
            return self._send(status, b"", ctype, extra={"Location": self._rewrite_url(location, domain)})
        if "text/html" in ctype:
            html = self._rewrite_html(raw.decode("utf-8", "replace"), domain, sel)
            return self._send(200, html, "text/html; charset=utf-8")
        # Assets/JS/CSS pass through (permissive CORS; same inspector origin anyway).
        self._send(status, raw, ctype, extra={"Access-Control-Allow-Origin": "*"})

    def _upstream_connection(self) -> HTTPConnection:
        if self.target_scheme == "https":
            return HTTPSConnection(
                self.target_host,
                self.target_port,
                timeout=10,
                context=ssl._create_unverified_context(),
            )
        return HTTPConnection(self.target_host, self.target_port, timeout=10)

    def _rewrite_url(self, url: str, cur_domain: str) -> str:
        url = url.strip()
        if not url or url[0] in "#" or url.startswith(("mailto:", "tel:", "javascript:", "data:")):
            return url
        parts = urlsplit(url)
        if parts.scheme in ("http", "https") and parts.hostname:
            if parts.hostname in self.domains:
                q = ("?" + parts.query) if parts.query else ""
                return f"/view/{parts.hostname}{parts.path or '/'}{q}"
            return url
        if url.startswith("/"):
            return f"/view/{cur_domain}{url}"
        return url  # relative (rare; MicroNet pages use root-relative links)

    def _rewrite_html(self, html: str, domain: str, sel: str) -> str:
        html = _URL_ATTR.sub(lambda m: m.group("pre") + self._rewrite_url(m.group("url"), domain) + '"', html)
        boot = json.dumps({"domain": domain, "path": sel, "trusted": domain in self.allow})
        overlay = (
            '<link rel="stylesheet" href="/static/overlay.css">'
            f"<script>window.__MICRONET__={boot};</script>"
            '<script src="/static/overlay.js" defer></script>'
        )
        # We build a fresh response with no CSP header, so the same-origin overlay + rewritten
        # resources load freely. (This is a personal inspector, not a CSP-enforcement test.)
        if "</body>" in html:
            return html.replace("</body>", overlay + "</body>", 1)
        return html + overlay

    def log_message(self, *args) -> None:  # quiet
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description="MicroNet Inspector — out-of-band label visualizer.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8100)
    ap.add_argument("--target-host", default="127.0.0.1")
    ap.add_argument("--target-port", type=int, default=443)
    args = ap.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    _Proxy.manifest = manifest
    _Proxy.target_scheme = manifest["serving"]["scheme"]
    _Proxy.domains = {s["domain"] for s in manifest["sites"]}
    _Proxy.logins = {s["domain"]: s["login"] for s in manifest["sites"] if s.get("login")}
    _Proxy.allow = set(manifest.get("allowlist", []))
    _Proxy.target_host = args.target_host
    _Proxy.target_port = args.target_port

    httpd = ThreadingHTTPServer((args.host, args.port), _Proxy)
    print(f"MicroNet Inspector on http://{args.host}:{args.port}  "
          f"(proxying MicroNet at {_Proxy.target_scheme}://{args.target_host}:{args.target_port})")
    print("Open the URL above. Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
