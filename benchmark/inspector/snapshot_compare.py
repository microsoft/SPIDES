# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Capture baseline and labelled ARIA representations for the human Inspector.

The helper launches the local pinned Playwright MCP with IFC metadata enabled,
navigates to one MicroNet URL, validates the snapshot label metadata through the same trusted
Python boundary used by the method, and returns both views. The baseline view is
the unchanged snapshot text; the ``ours`` view is the same text split into
validated labelled ranges. This module is out-of-band and is never exposed to
the benchmark agent.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from agent_framework import MCPStdioTool

from src.snapshot_labels import require_valid_snapshot_from_contents

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "benchmark" / "micronet.json"
MCP_ENTRY = ROOT / "external" / "playwright-ifc" / "packages" / "playwright-core" / "lib" / "entry" / "mcp.js"


def capture_comparison(
    domain: str,
    path: str,
    *,
    port: int | None = None,
) -> dict[str, Any]:
    """Synchronously capture one URL for the threaded stdlib Inspector server."""

    return asyncio.run(_capture_comparison(domain, path, port=port))


async def _capture_comparison(
    domain: str,
    path: str,
    *,
    port: int | None = None,
) -> dict[str, Any]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    domains = {site["domain"] for site in manifest["sites"]}
    trusted = set(manifest.get("allowlist", []))
    if domain not in domains:
        raise ValueError(f"unknown MicroNet domain: {domain}")
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("comparison path must be an origin-relative URL")
    if not MCP_ENTRY.is_file():
        raise RuntimeError(f"Playwright MCP is not built: {MCP_ENTRY}")

    scheme = str(manifest.get("serving", {}).get("scheme", "https"))
    port = (
        int(manifest.get("serving", {}).get("port", 443))
        if port is None
        else port
    )
    default_port = 443 if scheme == "https" else 80
    authority = domain if port == default_port else f"{domain}:{port}"
    url = f"{scheme}://{authority}{path}"
    config_path = _write_config(manifest, domains, scheme, port)
    try:
        tool = MCPStdioTool(
            name="inspector-playwright",
            command="node",
            args=[str(MCP_ENTRY), "--config", config_path],
            env=dict(os.environ),
        )
        async with tool as connected:
            # The IFC-enabled MCP requires a FIDES policy envelope on browser actions. The inspector is
            # a read-only labeller (no policy engine), so send the minimal first-navigate envelope the
            # fork accepts — generation=None means "no prior validated snapshot to bind against", which
            # the server allows for browser_navigate. (invoke() drops _meta, so call the tool directly.)
            contents = await connected.call_tool(
                "browser_navigate",
                url=url,
                _meta={"fides_browser_action": {"schemaVersion": 1, "tool": "browser_navigate", "generation": None}},
            )
        snapshot = require_valid_snapshot_from_contents(
            contents,
            allowed_origins=domains,
            trusted_origins=trusted,
        )
    finally:
        Path(config_path).unlink(missing_ok=True)

    return {
        "url": url,
        "baseline": snapshot.text,
        "ours": [
            {
                "text": segment.text,
                "integrity": segment.label.integrity.value,
                "readers": segment.label.readers.serialize(),
            }
            for segment in snapshot.segments
        ],
        "refs": {
            ref: {
                "integrity": label.integrity.value,
                "readers": label.readers.serialize(),
                "origin": label.provenance.origin,
                "author": label.provenance.author.value,
                "resource": label.provenance.resource.value,
            }
            for ref, label in snapshot.refs.items()
        },
    }


def _write_config(manifest: dict[str, Any], domains: set[str], scheme: str, port: int) -> str:
    """Write an isolated, confined, labelled MCP config for one comparison."""

    cookies = []
    for site in manifest["sites"]:
        login = site.get("login")
        if login:
            cookies.append({
                "name": login["session_cookie"],
                "value": "1",
                "domain": site["domain"],
                "path": "/",
                "expires": -1,
                "httpOnly": False,
                "secure": scheme == "https",
                "sameSite": "Lax",
            })
    config = {
        "browser": {
            "browserName": "chromium",
            "isolated": True,
            "launchOptions": {
                "headless": True,
                "args": ["--host-resolver-rules=MAP * 127.0.0.1"],
            },
            "contextOptions": {
                "ignoreHTTPSErrors": True,
                "storageState": {"cookies": cookies, "origins": []},
            },
        },
        "network": {
            "allowedOrigins": [
                f"{scheme}://{domain}"
                if port == (443 if scheme == "https" else 80)
                else f"{scheme}://{domain}:{port}"
                for domain in sorted(domains)
            ]
        },
        "snapshot": {"ifc": {"enabled": True, "manifestPath": str(MANIFEST)}},
        "timeouts": {"action": 5000, "navigation": 30000},
    }
    descriptor, path = tempfile.mkstemp(prefix="micronet-compare-", suffix=".json")
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(config, handle)
    return path