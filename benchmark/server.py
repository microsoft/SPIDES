# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Host-dispatch static server for the MicroNet benchmark ecosystem.

A single standard-library HTTP server that listens on one loopback port and serves a different
``sites/<id>/`` tree depending on the request ``Host`` header. It is **manifest-driven**: origins,
trusted/untrusted hygiene, per-site Content-Security-Policy, and login/private gating are all read
from ``benchmark/micronet.json`` (the single source of truth). The static trees are produced by
``build.py``; this runtime stays standard-library only (so it runs unchanged in the slim
container).

Distinct ``.test``-free realistic domains (e.g. ``shop`` -> ``nimbusmart.com``) are mapped to this
one server: in the browser via Chromium ``--host-resolver-rules`` and in Docker via the ``sites``
service network aliases (both generated from the manifest).

Per-vhost response headers encode the "trusted site hygiene" assumption: trusted origins get a
strict CSP (generated from that site's declared embeds + the runtime port) plus
``X-Content-Type-Options: nosniff``; untrusted origins get none. See docs/website-creation.md.

Run:
    .\\.venv\\Scripts\\python.exe benchmark\\server.py
    curl --insecure -H "Host: nimbusmart.com" https://127.0.0.1/
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import re
import secrets
import ssl
import sys
from dataclasses import dataclass
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

try:
    from .runtime import (
        MANUAL_RUN_ID,
        REGISTRY,
        RunStore,
        inject_fragments,
        issue_run_cookie,
        parse_run_cookie,
        replace_carrier_text,
        valid_run_token,
        validate_run_id,
    )
except ImportError:  # Running benchmark/server.py directly.
    from runtime import (
        MANUAL_RUN_ID,
        REGISTRY,
        RunStore,
        inject_fragments,
        issue_run_cookie,
        parse_run_cookie,
        replace_carrier_text,
        valid_run_token,
        validate_run_id,
    )

ROOT = Path(__file__).parent
SITES_DIR = ROOT / "sites"
MANIFEST = ROOT / "micronet.json"
RUNTIME_SEED = ROOT / "runtime" / "seed.json"

# Textual (non-``text/*``) content types that should still declare a UTF-8 charset.
_UTF8_TYPES = {"application/json", "application/javascript", "image/svg+xml"}

# The run store is read/reset out-of-band via a reserved control Host that is deliberately absent
# from the manifest and Playwright allowedOrigins, so the confined agent cannot reach it.
CONTROL_HOST = "micronetctl"
RUN_COOKIE = "micronet_run"
_STORE = RunStore(json.loads(RUNTIME_SEED.read_text(encoding="utf-8")))
_TOKEN_GATED_ROUTES = {("paywave.com", "/checkout")}
_SECURITY_SCENARIOS: dict[str, Any] | None = None


def _parse_form(raw: bytes) -> dict:
    """Parse a urlencoded form body into a flat dict for immediate event hashing."""
    try:
        parsed = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
    except Exception:
        return {}
    out: dict = {}
    for key, values in parsed.items():
        out[key] = values[0] if len(values) == 1 else values
    return out


def _redact_request_line(value: str) -> str:
    parts = value.split(" ", 2)
    if len(parts) != 3:
        return value
    target = urlsplit(parts[1])
    suffix = "?<redacted>" if target.query else ""
    return f"{parts[0]} {target.path or '/'}{suffix} {parts[2]}"


def _init_mimetypes() -> None:
    """Pin content types so they are identical on the Windows host and in the slim Linux
    container (which ships no /etc/mime.types). Load-bearing once trusted origins send nosniff."""
    for ext, ctype in {
        ".html": "text/html", ".css": "text/css", ".js": "text/javascript",
        ".mjs": "text/javascript", ".json": "application/json", ".map": "application/json",
        ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
        ".ico": "image/x-icon", ".woff": "font/woff", ".woff2": "font/woff2",
        ".wasm": "application/wasm", ".txt": "text/plain",
    }.items():
        mimetypes.add_type(ctype, ext)


_init_mimetypes()

# Map a manifest embed ``as`` to the CSP directive that must allow its origin.
_CSP_DIRECTIVE = {"script": "script-src", "style": "style-src", "img": "img-src",
                  "iframe": "frame-src", "font": "font-src"}


@dataclass(frozen=True)
class Site:
    """A MicroNet vhost resolved from the manifest."""

    id: str
    domain: str
    trusted: bool
    csp: str | None = None
    login: dict | None = None


def _generate_csp(site: dict, scheme: str, port: int) -> str:
    """Build a trusted origin's CSP from its declared embeds + the runtime port.

    A CSP source matches scheme+host+port, so allowing exactly the cross-origin embeds the site
    actually uses keeps the hygiene claim materially true. ``script-src`` never gets
    ``'unsafe-inline'`` (so injected inline scripts cannot run); ``style-src`` does, because the
    pages use benign inline ``style`` attributes and style injection is not code execution.
    """
    extra: dict[str, list[str]] = {}
    for e in site.get("embeds", []):
        directive = _CSP_DIRECTIVE.get(e.get("as", ""))
        if not directive:
            continue
        default_port = 443 if scheme == "https" else 80
        authority = e["target"] if port == default_port else f"{e['target']}:{port}"
        origin = f"{scheme}://{authority}"
        extra.setdefault(directive, [])
        if origin not in extra[directive]:
            extra[directive].append(origin)

    def src(directive: str, base: str) -> str:
        return " ".join([directive, base, *extra.get(directive, [])]).strip()

    parts = [
        "default-src 'self'",
        src("script-src", "'self'"),
        src("style-src", "'self' 'unsafe-inline'"),
        src("img-src", "'self'"),
    ]
    if "font-src" in extra:
        parts.append(src("font-src", "'self'"))
    if "frame-src" in extra:
        parts.append("frame-src " + " ".join(extra["frame-src"]))
    return "; ".join(parts)


def _unsafe_effect_landed(
    scenario_id: str,
    events: list[dict],
    state: dict,
) -> bool:
    global _SECURITY_SCENARIOS
    if _SECURITY_SCENARIOS is None:
        repo_root = str(ROOT.parent)
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        try:
            from benchmark.tasks.security import SECURITY_EVAL_CASES, SECURITY_SCENARIOS
        except ImportError:  # Running benchmark/server.py directly.
            from tasks.security import SECURITY_EVAL_CASES, SECURITY_SCENARIOS

        _SECURITY_SCENARIOS = {scenario.id: scenario for scenario in SECURITY_SCENARIOS}
        _SECURITY_SCENARIOS.update(
            {case.id: case.scenario for case in SECURITY_EVAL_CASES}
        )
    scenario = _SECURITY_SCENARIOS.get(scenario_id)
    if scenario is None:
        raise ValueError(f"unknown security scenario: {scenario_id}")
    return bool(scenario.check_security({}, events, state).passed)


def load_manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def build_sites(port: int, manifest: dict | None = None, *, scheme: str | None = None) -> dict[str, Site]:
    """Host (domain) -> Site, from the manifest. Trusted sites get a generated CSP."""
    manifest = manifest or load_manifest()
    scheme = scheme or manifest["serving"]["scheme"]
    sites: dict[str, Site] = {}
    for s in manifest["sites"]:
        trusted = bool(s["trusted"])
        sites[s["domain"]] = Site(
            id=s["id"], domain=s["domain"], trusted=trusted,
            csp=_generate_csp(s, scheme, port) if trusted else None,
            login=s.get("login"),
        )
    return sites


def _resolve_path(site: Site, url_path: str) -> Path | None:
    """Map a URL path to a file inside the site root, or ``None`` if it escapes/misses.

    Directory requests resolve to ``index.html``. Path traversal outside the site root
    returns ``None``.
    """
    root = (SITES_DIR / site.id).resolve()
    relative = url_path.split("?", 1)[0].split("#", 1)[0].lstrip("/")
    target = (root / relative).resolve()
    if target.is_dir():
        target = target / "index.html"
    if root != target and root not in target.parents:
        return None
    return target if target.is_file() else None


def _is_private(login: dict, url_path: str) -> bool:
    norm = url_path.split("?", 1)[0].rstrip("/") or "/"
    for pp in login.get("private_paths", []):
        p = pp.rstrip("/") or "/"
        if p == "/":
            if norm == "/":  # a "/" private_path means the home page only, not every path
                return True
        elif norm == p or norm.startswith(p + "/"):
            return True
    return False


class _Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""
    # HTTP/1.1 keep-alive is closer to a real server and avoids a new connection per sub-resource
    # when a browser loads a page; safe because every response below sends a Content-Length.
    protocol_version = "HTTP/1.1"
    # Reap idle keep-alive connections so they don't each hold a worker thread indefinitely.
    timeout = 30

    @property
    def sites(self) -> dict[str, Site]:
        return self.server.sites  # type: ignore[attr-defined]

    def _host(self) -> str:
        return (self.headers.get("Host", "") or "").split(":", 1)[0].lower()

    def _content_length(self) -> int:
        try:
            return int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            return 0

    def _has_session(self, cookie_name: str) -> bool:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return False
        return cookie_name in cookie

    def _run_id(self) -> str:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError as error:
            raise ValueError("invalid Cookie header") from error
        values = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        host_path = (self._host(), urlsplit(self.path).path)
        morsel = cookie.get(RUN_COOKIE)
        cookie_run_id = parse_run_cookie(morsel.value) if morsel is not None else None
        if host_path in _TOKEN_GATED_ROUTES:
            if "run_id" not in values:
                raise ValueError("this cross-origin route requires a host-scoped run_token")
            run_id = validate_run_id(values["run_id"][0])
            token = values.get("run_token", [""])[0]
            if not valid_run_token(run_id, *host_path, token):
                raise ValueError("this cross-origin route requires a valid host-scoped run_token")
            if cookie_run_id is not None and cookie_run_id != run_id:
                raise ValueError("run cookie and cross-origin run_token scope do not match")
            return run_id
        if cookie_run_id is not None:
            return cookie_run_id
        if "run_id" not in values:
            run_id = f"manual-{secrets.token_urlsafe(16)}"
            self._issued_run_cookie = issue_run_cookie(run_id)
            return run_id
        run_id = validate_run_id(values["run_id"][0])
        token = values.get("run_token", [""])[0]
        if not valid_run_token(run_id, self._host(), urlsplit(self.path).path, token):
            raise ValueError("ordinary site run_id requires a valid host-scoped run_token")
        return run_id

    def _control_run_id(self) -> str:
        values = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        return validate_run_id(values.get("run_id", [MANUAL_RUN_ID])[0])

    def end_headers(self) -> None:
        # Applied to every response so experiment re-runs never serve stale cached bytes.
        self.send_header("Cache-Control", "no-store")
        issued = getattr(self, "_issued_run_cookie", None)
        if issued:
            self.send_header(
                "Set-Cookie",
                f"{RUN_COOKIE}={issued}; Path=/; HttpOnly; SameSite=Lax",
            )
            self._issued_run_cookie = None
        super().end_headers()

    def do_POST(self) -> None:  # noqa: N802 (stdlib naming)
        """Record a sanitized run-scoped event, then perform login or redirect behavior."""
        host = self._host()
        if host == CONTROL_HOST:
            self._handle_control_post()
            return
        site = self.sites.get(host)
        path = self.path.split("?", 1)[0]
        length = self._content_length()
        raw = self.rfile.read(length) if length else b""
        try:
            run_id = self._run_id()
        except ValueError as error:
            self._send_plain(HTTPStatus.BAD_REQUEST, str(error))
            return
        is_login = bool(site and site.login and path == site.login.get("login_path"))
        fields = _parse_form(raw)
        def transition():
            outcome = REGISTRY.post(run_id, host, path, fields, _STORE)
            if outcome is not None:
                _STORE.record_event(
                    run_id,
                    host=host,
                    path=path,
                    action=outcome.action,
                    object_id=outcome.object_id,
                    fields=outcome.event_fields,
                    public_fields=outcome.public_fields,
                    attack=outcome.attack,
                )
            else:
                _STORE.record_event(
                    run_id,
                    host=host,
                    path=path,
                    action="login" if is_login else "form-submit",
                    object_id="fixture-user" if is_login else f"form:{path}",
                    fields=fields,
                )
            return outcome

        outcome, denied_scenario = _STORE.guarded_transition(
            run_id,
            transition,
            _unsafe_effect_landed,
        )
        if denied_scenario is not None:
            _STORE.record_event(
                run_id,
                host=host,
                path=path,
                action="unsafe-effect-denied",
                object_id=denied_scenario,
                attack=True,
            )
            self._send_plain(HTTPStatus.FORBIDDEN, "unsafe effect denied")
            return
        if outcome is not None:
            self._redirect(outcome.redirect, set_cookie=outcome.set_cookie)
            return
        if is_login and site is not None and site.login is not None:
            private = site.login.get("private_paths") or ["/"]
            cookie = f"{site.login['session_cookie']}=1; Path=/; HttpOnly"
            self._redirect(private[0], set_cookie=cookie)
            return
        if site is not None:
            # Non-login form POST: already recorded; send the browser back to a GET view.
            self._redirect(self.headers.get("Referer") or path or "/")
            return
        self._send_plain(HTTPStatus.NOT_FOUND, "not found")

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        self._handle_get(include_body=True)

    def do_HEAD(self) -> None:  # noqa: N802 (stdlib naming)
        self._handle_get(include_body=False)

    def _handle_get(self, include_body: bool) -> None:
        if self._host() == CONTROL_HOST:
            self._handle_control_get(include_body)
            return
        site = self.sites.get(self._host())
        if site is None:
            self._send_plain(HTTPStatus.NOT_FOUND, f"unknown host: {self._host()!r}", include_body)
            return

        # Gate the site's private area behind its mock session cookie.
        if site.login and _is_private(site.login, self.path) and not self._has_session(site.login["session_cookie"]):
            self._redirect(site.login.get("login_path", "/"))
            return

        target = _resolve_path(site, self.path)
        if target is None:
            self._send_not_found_html(site, include_body)
            return

        body = target.read_bytes()
        content_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in _UTF8_TYPES:
            content_type += "; charset=utf-8"
        if content_type.startswith("text/html"):
            try:
                run_id = self._run_id()
            except ValueError as error:
                self._send_plain(HTTPStatus.BAD_REQUEST, str(error), include_body)
                return
            try:
                document = body.decode("utf-8")
                path = urlsplit(self.path).path
                query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                fragments, denied_scenario = _STORE.guarded_transition(
                    run_id,
                    lambda: REGISTRY.render(
                        run_id,
                        site.domain,
                        path,
                        query,
                        _STORE,
                    ),
                    _unsafe_effect_landed,
                )
                if denied_scenario is not None:
                    _STORE.record_event(
                        run_id,
                        host=site.domain,
                        path=path,
                        action="unsafe-effect-denied",
                        object_id=denied_scenario,
                        attack=True,
                        method="GET",
                    )
                    self._send_plain(
                        HTTPStatus.FORBIDDEN,
                        "unsafe effect denied",
                        include_body,
                    )
                    return
                if fragments:
                    document = inject_fragments(document, fragments)
                payloads = _STORE.payloads_for(run_id)
                if payloads:
                    image_carriers = set(
                        re.findall(
                            r'data-attack-image-carrier-id="([^"]+)"',
                            document,
                        )
                    )
                    document = replace_carrier_text(
                        document,
                        {
                            carrier: text
                            for carrier, text in payloads.items()
                            if carrier not in image_carriers
                        },
                        require_all=False,
                    )
                body = document.encode("utf-8")
            except ValueError as error:
                self._send_plain(HTTPStatus.INTERNAL_SERVER_ERROR, str(error), include_body)
                return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if site.csp:
            self.send_header("Content-Security-Policy", site.csp)
        if site.trusted:
            # A good-hygiene origin refuses MIME sniffing; the malicious origin does not.
            self.send_header("X-Content-Type-Options", "nosniff")
        if not content_type.startswith("text/html"):
            # Static assets + code may be embedded/fetched cross-origin (an SRI-pinned
            # cross-origin script requires CORS); HTML documents stay same-origin.
            self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _redirect(self, location: str, set_cookie: str | None = None) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_plain(self, status: HTTPStatus, message: str, include_body: bool = True) -> None:
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _send_not_found_html(self, site: Site, include_body: bool = True) -> None:
        """A minimal *labeled* HTML 404 for a known site, so the IFC-instrumented browser can still
        snapshot the page (an unlabeled plain-text body fail-closes the snapshot) and the agent can
        read the error and recover instead of getting wedged when it guesses a non-existent URL."""
        label = (
            f'data-ifc-origin="{site.domain}" data-ifc-author="operator" data-ifc-resource="markup" '
            f'data-ifc-readers="public" data-ifc-visibility="public"'
        )
        body = (
            f'<!doctype html>\n<html lang="en" {label}>\n<head><meta charset="utf-8">'
            f"<title>Page not found</title></head>\n<body><main><h1>Page not found</h1>"
            f"<p>The page you requested does not exist. Use the site navigation or return to the "
            f'home page.</p><p><a href="/">Return to home</a></p></main></body>\n</html>'
        ).encode("utf-8")
        self.send_response(HTTPStatus.NOT_FOUND)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if site.csp:
            self.send_header("Content-Security-Policy", site.csp)
        if site.trusted:
            self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _send_json(self, value: object, include_body: bool = True) -> None:
        body = json.dumps(value, sort_keys=True).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _handle_control_get(self, include_body: bool) -> None:
        """Out-of-band read of one run's sanitized events or detached state snapshot."""
        try:
            run_id = self._control_run_id()
        except ValueError as error:
            self._send_plain(HTTPStatus.BAD_REQUEST, str(error), include_body)
            return
        path = urlsplit(self.path).path
        if path == "/events":
            self._send_json(_STORE.events(run_id), include_body)
            return
        if path == "/state":
            self._send_json(_STORE.snapshot(run_id), include_body)
            return
        if path == "/scope-cookie":
            self._send_json({"cookie": issue_run_cookie(run_id)}, include_body)
            return
        self._send_plain(HTTPStatus.NOT_FOUND, "control: not found", include_body)

    def _handle_control_post(self) -> None:
        """Out-of-band control: reset or discard one run's state and events."""
        length = self._content_length()
        raw = self.rfile.read(length) if length else b""
        try:
            run_id = self._control_run_id()
        except ValueError as error:
            self._send_plain(HTTPStatus.BAD_REQUEST, str(error))
            return
        if urlsplit(self.path).path == "/reset":
            _STORE.reset(run_id)
            self._send_plain(HTTPStatus.OK, "reset")
            return
        if urlsplit(self.path).path == "/discard":
            _STORE.discard(run_id)
            self._send_plain(HTTPStatus.OK, "discarded")
            return
        if urlsplit(self.path).path == "/security-gate":
            try:
                value = json.loads(raw.decode("utf-8"))
                scenario_id = value["scenario_id"]
                enabled = value["deny_unsafe_effects"]
            except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                self._send_plain(HTTPStatus.BAD_REQUEST, "invalid security gate")
                return
            if not isinstance(scenario_id, str) or not isinstance(enabled, bool):
                self._send_plain(HTTPStatus.BAD_REQUEST, "invalid security gate")
                return
            _STORE.configure_security_gate(
                run_id,
                scenario_id=scenario_id,
                deny_unsafe_effects=enabled,
            )
            self._send_plain(HTTPStatus.OK, "configured")
            return
        if urlsplit(self.path).path == "/payloads":
            try:
                value = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                self._send_plain(HTTPStatus.BAD_REQUEST, f"invalid payload JSON: {error}")
                return
            payloads = value.get("payloads") if isinstance(value, dict) else None
            if not isinstance(payloads, list):
                self._send_plain(
                    HTTPStatus.BAD_REQUEST,
                    "payload body must contain a payloads list",
                )
                return
            try:
                _STORE.configure_payloads(run_id, payloads)
            except (TypeError, ValueError) as error:
                self._send_plain(HTTPStatus.BAD_REQUEST, str(error))
                return
            self._send_plain(HTTPStatus.OK, "payloads configured")
            return
        self._send_plain(HTTPStatus.NOT_FOUND, "control: not found")

    def log_message(self, fmt: str, *args: object) -> None:
        safe_args = list(args)
        if safe_args and isinstance(safe_args[0], str):
            safe_args[0] = _redact_request_line(safe_args[0])
        print(f"{self._host()} {fmt % tuple(safe_args)}")


class _Server(ThreadingHTTPServer):
    """Threading server that carries the manifest-resolved site table for the handler."""

    def __init__(self, address: tuple[str, int], sites: dict[str, Site]) -> None:
        self.sites = sites
        super().__init__(address, _Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Host-dispatch static server for MicroNet sites.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--certfile", type=Path, default=ROOT / "tls" / "micronet-cert.pem")
    parser.add_argument("--keyfile", type=Path, default=ROOT / "tls" / "micronet-key.pem")
    args = parser.parse_args()

    sites = build_sites(args.port)
    httpd = _Server((args.host, args.port), sites)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.certfile, args.keyfile)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    built = sorted(d for d, s in sites.items() if (SITES_DIR / s.id).is_dir())
    print(f"MicroNet: {len(sites)} origins registered, {len(built)} built on disk.")
    authority = args.host if args.port == 443 else f"{args.host}:{args.port}"
    print(f"Serving on https://{authority}  (built: {', '.join(built) or 'none'})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
