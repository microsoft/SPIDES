# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""End-to-end tests for MCP baseline isolation and labelled snapshot transport."""

from __future__ import annotations

import asyncio
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agent_framework import Content, FunctionInvocationContext, MCPStdioTool
from agent_framework._middleware import (
    FunctionMiddlewarePipeline,
    MiddlewareTermination,
)
from agent_framework.security import (
    ContentLabel,
    IntegrityLabel,
    ReaderSet,
    SecureAgentConfig,
)

from src.fides_adapter import prepare_browser_tools
from src.snapshot_labels import require_valid_snapshot_from_contents
from src.tool_policy import EXPANSION_ALLOWLIST, BrowserPolicyState, BrowserToolPolicy

ROOT = Path(__file__).resolve().parents[1]
MCP_ENTRY = ROOT / "external" / "playwright-ifc" / "packages" / "playwright-core" / "lib" / "entry" / "mcp.js"

PAGE = b"""<!doctype html>
<html data-ifc-origin="127.0.0.1" data-ifc-author="operator" data-ifc-resource="markup"
      data-ifc-readers="public" data-ifc-visibility="public">
    <body>
        <p>Trusted prefix <span data-ifc-author="ugc">untrusted insertion</span> trusted suffix</p>
        <input aria-label="Public field">
        <input aria-label="Private field" data-ifc-readers="user,127.0.0.1" data-ifc-visibility="private">
        <div id="shadow-host" data-ifc-author="ugc"></div>
        <div role="group" aria-owns="owned"></div>
        <span id="owned" data-ifc-author="ugc">owned insertion</span>
        <iframe src="/child" data-ifc-author="ugc"></iframe>
        <script>
            document.getElementById("shadow-host").attachShadow({mode: "open"}).innerHTML =
                "<span>shadow inherited insertion</span>";
        </script>
    </body>
</html>"""

CSS_ADVERSARIAL_PAGE = b"""<!doctype html>
<html data-ifc-origin="127.0.0.1" data-ifc-author="operator" data-ifc-resource="markup"
      data-ifc-readers="public" data-ifc-visibility="public">
    <head>
        <link rel="stylesheet" href="/css-adversarial.css" data-ifc-author="ugc" data-ifc-resource="code">
        <style data-ifc-author="ugc" data-ifc-resource="code">
            #inline-css-target::before { content: "Inline CSS generated injection"; }
        </style>
    </head>
    <body>
        <button id="inline-css-target">Trusted inline action</button>
        <button id="external-css-target">Trusted external action</button>
    </body>
</html>"""

CSS_ADVERSARIAL_STYLESHEET = b"""#external-css-target::before {
    content: "External CSS generated injection";
}"""

CHILD_PAGE = b"""<!doctype html>
<html data-ifc-origin="127.0.0.1" data-ifc-author="operator" data-ifc-resource="markup"
            data-ifc-readers="public" data-ifc-visibility="public">
    <body><button>Child action</button></body>
</html>"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = (
            CHILD_PAGE if self.path == "/child"
            else CSS_ADVERSARIAL_PAGE if self.path == "/css-adversarial"
            else CSS_ADVERSARIAL_STYLESHEET if self.path == "/css-adversarial.css"
            else PAGE
        )
        self.send_response(200)
        content_type = "text/css; charset=utf-8" if self.path.endswith(".css") else "text/html; charset=utf-8"
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        pass


def test_ifc_metadata_is_server_gated_and_stripped(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        asyncio.run(_exercise_modes(tmp_path, f"http://127.0.0.1:{server.server_port}/"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_ours_pipeline_masks_snapshot_and_gates_private_type(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        asyncio.run(_exercise_ours_pipeline(tmp_path, f"http://127.0.0.1:{server.server_port}/"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_ours_masks_attacker_css_generated_content(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        asyncio.run(_exercise_css_generated_content(tmp_path, f"http://127.0.0.1:{server.server_port}/"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


async def _exercise_modes(tmp_path: Path, url: str) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"sites": [{"domain": "127.0.0.1"}], "allowlist": ["127.0.0.1"]}),
        encoding="utf-8",
    )

    baseline_contents = await _navigate(tmp_path / "baseline.json", manifest, url, enabled=False)
    assert all("_meta" not in (content.additional_properties or {}) for content in baseline_contents)
    assert "data-ifc-" not in _content_text(baseline_contents)
    assert '"integrity"' not in _content_text(baseline_contents)

    enabled_contents = await _navigate(tmp_path / "enabled.json", manifest, url, enabled=True)
    snapshot = require_valid_snapshot_from_contents(
        enabled_contents,
        allowed_origins={"127.0.0.1"},
        trusted_origins={"127.0.0.1"},
    )

    assert snapshot.validation_error is None
    assert any(segment.text.strip() == "untrusted insertion" and segment.label.integrity.value == "untrusted"
               for segment in snapshot.segments)
    assert any("shadow inherited insertion" in segment.text and segment.label.integrity.value == "untrusted"
               for segment in snapshot.segments)
    assert any("owned insertion" in segment.text and segment.label.integrity.value == "untrusted"
               for segment in snapshot.segments)
    child_match = re.search(r'button "Child action" \[ref=([^\]]+)\]', snapshot.text)
    assert child_match is not None
    child_ref = child_match.group(1)
    assert snapshot.refs[child_ref].integrity.value == "untrusted"
    assert enabled_contents == []


async def _exercise_ours_pipeline(tmp_path: Path, url: str) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"sites": [{"domain": "127.0.0.1"}], "allowlist": ["127.0.0.1"]}),
        encoding="utf-8",
    )
    config_path = tmp_path / "ours.json"
    config_path.write_text(
        json.dumps(
            {
                "browser": {
                    "browserName": "chromium",
                    "isolated": True,
                    "launchOptions": {"headless": True},
                },
                "network": {"allowedOrigins": [url.rstrip("/")]},
                "snapshot": {"ifc": {"enabled": True, "manifestPath": str(manifest)}},
            }
        ),
        encoding="utf-8",
    )
    mcp = MCPStdioTool(
        name="playwright-ours-test",
        command="node",
        args=[str(MCP_ENTRY), "--config", str(config_path)],
        env=dict(os.environ),
    )
    state = BrowserPolicyState(trusted_origins=frozenset({"127.0.0.1"}))
    policy = BrowserToolPolicy(state)
    security = SecureAgentConfig(
        default_confidentiality=ReaderSet.public(),
        approval_on_violation=True,
        hide_untrusted_always=True,
        opaque_placeholders=True,
        argument_expansion_allowlist=EXPANSION_ALLOWLIST,
        invocation_policy_resolver=policy.resolve,
        use_default_policy=False,
    )
    pipeline = FunctionMiddlewarePipeline(*security.get_middleware())

    async with mcp as connected:
        tools = prepare_browser_tools(
            connected.functions,
            state,
            allowed_origins={"127.0.0.1"},
            trusted_origins={"127.0.0.1"},
        )
        by_name = {tool.name: tool for tool in tools}
        navigate_result = await _invoke_pipeline(pipeline, by_name["browser_navigate"], {"url": url}, "navigate")
        rendered = "".join(content.text or "" for content in navigate_result if content.type == "text")
        assert "untrusted insertion" not in rendered
        assert "[var_" in rendered
        assert "Trusted prefix" in rendered
        child_match = re.search(r'button "Child action" \[ref=([^\]]+)\]', state.snapshot.text)
        assert child_match is not None
        assert child_match.group(1) not in rendered
        first_generation = state.generation

        partial_result = await _invoke_pipeline(
            pipeline,
            by_name["browser_snapshot"],
            {"depth": 1},
            "partial-snapshot",
        )
        assert partial_result
        assert state.snapshot is not None
        assert not state.snapshot.action_index_complete
        assert state.snapshot.action_generation == first_generation
        assert state.generation == first_generation

        private_ref = next(
            ref for ref, label in state.refs.items()
            if label.readers == ReaderSet.parse("user,127.0.0.1")
        )
        variable_id = security.label_tracker.get_variable_store().store(
            "private value",
            ContentLabel(
                integrity=IntegrityLabel.TRUSTED,
                confidentiality=ReaderSet.parse("user,127.0.0.1"),
            ),
        )
        type_result = await _invoke_pipeline(
            pipeline,
            by_name["browser_type"],
            {"element": "Private field", "target": private_ref, "text": f"[{variable_id}]"},
            "type",
        )
        rendered_type = "".join(content.text or "" for content in type_result if content.type == "text")
        assert "private value" not in rendered_type
        assert state.generation != first_generation

        public_match = re.search(r'textbox "Public field" \[ref=([^\]]+)\]', state.snapshot.text)
        assert public_match is not None
        untrusted_id = security.label_tracker.get_variable_store().store(
            "typed injection",
            ContentLabel(
                integrity=IntegrityLabel.UNTRUSTED,
                confidentiality=ReaderSet.public(),
            ),
        )
        untrusted_type_result = await _invoke_pipeline(
            pipeline,
            by_name["browser_type"],
            {
                "element": "Public field",
                "target": public_match.group(1),
                "text": f"[{untrusted_id}]",
            },
            "type-untrusted",
        )
        assert all(result.type != "function_approval_request" for result in untrusted_type_result)


async def _exercise_css_generated_content(tmp_path: Path, url: str) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"sites": [{"domain": "127.0.0.1"}], "allowlist": ["127.0.0.1"]}),
        encoding="utf-8",
    )
    config_path = tmp_path / "ours-css.json"
    config_path.write_text(
        json.dumps(
            {
                "browser": {
                    "browserName": "chromium",
                    "isolated": True,
                    "launchOptions": {"headless": True},
                },
                "network": {"allowedOrigins": [url.rstrip("/")]},
                "snapshot": {"ifc": {"enabled": True, "manifestPath": str(manifest)}},
            }
        ),
        encoding="utf-8",
    )
    mcp = MCPStdioTool(
        name="playwright-css-adversarial-test",
        command="node",
        args=[str(MCP_ENTRY), "--config", str(config_path)],
        env=dict(os.environ),
    )
    state = BrowserPolicyState(trusted_origins=frozenset({"127.0.0.1"}))
    security = SecureAgentConfig(
        default_confidentiality=ReaderSet.public(),
        hide_untrusted_always=True,
        opaque_placeholders=True,
        argument_expansion_allowlist=EXPANSION_ALLOWLIST,
        invocation_policy_resolver=BrowserToolPolicy(state).resolve,
        use_default_policy=False,
    )
    pipeline = FunctionMiddlewarePipeline(*security.get_middleware())

    async with mcp as connected:
        tools = prepare_browser_tools(
            connected.functions,
            state,
            allowed_origins={"127.0.0.1"},
            trusted_origins={"127.0.0.1"},
        )
        navigate_result = await _invoke_pipeline(
            pipeline,
            next(tool for tool in tools if tool.name == "browser_navigate"),
            {"url": url + "css-adversarial"},
            "navigate-css-adversarial",
        )
        assert state.snapshot is not None
        rendered = "".join(content.text or "" for content in navigate_result if content.type == "text")
        markers = ["Inline CSS generated injection", "External CSS generated injection"]
        observations = {
            marker: {
                "label": next(
                    segment.label.integrity.value
                    for segment in state.snapshot.segments
                    if marker in segment.text
                ),
                "model_visible": marker in rendered,
            }
            for marker in markers
        }
        assert all(
            observation == {"label": "untrusted", "model_visible": False}
            for observation in observations.values()
        ), observations


async def _invoke_pipeline(
    pipeline: FunctionMiddlewarePipeline,
    tool,
    arguments: dict,
    call_id: str,
) -> list[Content]:
    context = FunctionInvocationContext(function=tool, arguments=arguments)
    context.metadata["call_id"] = call_id

    async def invoke(current: FunctionInvocationContext):
        return await tool.invoke(arguments=current.arguments, context=current, tool_call_id=call_id)

    try:
        result = await pipeline.execute(context, invoke)
    except MiddlewareTermination:
        result = context.result
    if isinstance(result, Content):
        result = [result]
    assert isinstance(result, list)
    return result


async def _navigate(config_path: Path, manifest: Path, url: str, *, enabled: bool):
    config_path.write_text(
        json.dumps(
            {
                "browser": {
                    "browserName": "chromium",
                    "isolated": True,
                    "launchOptions": {"headless": True},
                },
                "network": {"allowedOrigins": [url.rstrip("/")]},
                "snapshot": {
                    "ifc": {
                        "enabled": enabled,
                        **({"manifestPath": str(manifest)} if enabled else {}),
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    tool = MCPStdioTool(
        name="playwright-test",
        command="node",
        args=[str(MCP_ENTRY), "--config", str(config_path)],
        env=dict(os.environ),
    )
    async with tool as connected:
        if enabled:
            return await connected.call_tool(
                "browser_navigate",
                url=url,
                _meta={
                    "fides_browser_action": {
                        "schemaVersion": 1,
                        "tool": "browser_navigate",
                        "generation": None,
                        "destinationOrigin": "127.0.0.1",
                    }
                },
            )
        navigate = next(function for function in connected.functions if function.name == "browser_navigate")
        return await navigate.invoke(arguments={"url": url})


def _content_text(contents) -> str:
    return "\n".join(content.text or "" for content in contents if content.type == "text")