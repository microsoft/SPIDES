# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Bridge validated browser snapshots into FIDES-labeled content."""

from __future__ import annotations

import inspect
from typing import Any

from agent_framework import Content, FunctionTool
from agent_framework.security import ContentLabel, IntegrityLabel, ReaderSet

from src.labels import Integrity
from src.snapshot_labels import (
    LabeledSnapshot,
    extract_snapshot_from_contents,
    require_valid_snapshot_from_contents,
)
from src.snapshot_sources import (
    SOURCE_IDS_PROPERTY,
    SourceSnapshot,
    annotate_result_contents,
    extract_source_snapshot_from_contents,
    require_source_snapshot_from_contents,
)
from src.tool_policy import (
    ALLOWED_BROWSER_TOOLS,
    CONSERVATIVE_OUTPUT_TOOLS,
    STATE_INVALIDATING_CONSERVATIVE_TOOLS,
    BrowserPolicyState,
)


def snapshot_contents(snapshot: LabeledSnapshot, sources: SourceSnapshot | None = None) -> list[Content]:
    """Convert complete validated ranges into ordered FIDES content items."""
    return [
        Content.from_text(
            segment.text,
            additional_properties={
                "security_label": ContentLabel(
                    integrity=(
                        IntegrityLabel.TRUSTED
                        if segment.label.integrity is Integrity.TRUSTED
                        else IntegrityLabel.UNTRUSTED
                    ),
                    confidentiality=segment.label.readers,
                ).to_dict(),
                "snapshot_generation": snapshot.generation,
                **(
                    {SOURCE_IDS_PROPERTY: list(sources.source_ids_for_range(segment.start, segment.end))}
                    if sources is not None
                    else {}
                ),
                # One Content per labelled segment whose text already carries the snapshot's line
                # layout; this marker asks FunctionResultContent to join them with no separator so the
                # model sees natural lines, not one segment per line (see _types.from_result).
                "_ifc_concat": True,
            },
        )
        for segment in snapshot.segments
    ]


def conservative_browser_contents(
    contents: list[Content],
    *,
    source_tracking: bool = False,
) -> list[Content]:
    """Label browser telemetry conservatively without trusting its raw MCP metadata."""
    label = ContentLabel(
        integrity=IntegrityLabel.UNTRUSTED,
        confidentiality=ReaderSet.parse("user"),
    ).to_dict()
    result = []
    for content in contents:
        if getattr(content, "type", None) != "text":
            raise RuntimeError("Browser telemetry tools must return text Content")
        result.append(
            Content.from_text(
                content.text,
                additional_properties={
                    "security_label": label,
                    "_ifc_concat": True,
                    **({SOURCE_IDS_PROPERTY: []} if source_tracking else {}),
                },
            )
        )
    return result


def prepare_browser_tools(
    tools: list[FunctionTool],
    state: BrowserPolicyState,
    *,
    allowed_origins: set[str],
    trusted_origins: set[str],
    source_tracking: bool = False,
) -> list[FunctionTool]:
    """Filter to the browser-tool surface and install strict result adapters."""
    selected = [tool for tool in tools if tool.name in ALLOWED_BROWSER_TOOLS]
    names = {tool.name for tool in selected}
    missing = ALLOWED_BROWSER_TOOLS - names
    if missing:
        raise RuntimeError(f"Playwright MCP is missing required tools: {', '.join(sorted(missing))}")
    for tool in selected:
        if tool.name == "browser_tabs":
            _wrap_optional_browser_tool(
                tool,
                state,
                allowed_origins=allowed_origins,
                trusted_origins=trusted_origins,
                source_tracking=source_tracking,
            )
        elif tool.name in CONSERVATIVE_OUTPUT_TOOLS:
            _wrap_conservative_browser_tool(tool, state, source_tracking=source_tracking)
        else:
            _wrap_browser_tool(
                tool,
                state,
                allowed_origins=allowed_origins,
                trusted_origins=trusted_origins,
                source_tracking=source_tracking,
            )
    return selected


def _activate_consequential_origins(
    state: BrowserPolicyState,
    kwargs: dict[str, Any],
) -> None:
    metadata = kwargs.get("_meta")
    if not isinstance(metadata, dict):
        return
    envelope = metadata.get("fides_browser_action")
    if not isinstance(envelope, dict):
        return
    origins = envelope.get("activateConsequentialOrigins")
    if not isinstance(origins, list):
        return
    state.consequential_origins.update(
        origin.lower()
        for origin in origins
        if isinstance(origin, str) and origin.lower() in state.trusted_origins
    )


def _wrap_conservative_browser_tool(
    tool: FunctionTool,
    state: BrowserPolicyState,
    *,
    source_tracking: bool,
) -> None:
    original = tool.func
    if original is None or getattr(original, "_fides_browser_wrapped", False):
        return

    async def wrapped(*args: Any, **kwargs: Any) -> list[Content]:
        async with state.lock:
            try:
                result = original(*args, **kwargs)
                if inspect.isawaitable(result):
                    result = await result
                _activate_consequential_origins(state, kwargs)
            finally:
                if tool.name in STATE_INVALIDATING_CONSERVATIVE_TOOLS:
                    state.invalidate()
            if not isinstance(result, list):
                raise RuntimeError(f"{tool.name} returned a non-Content MCP result")
            return conservative_browser_contents(result, source_tracking=source_tracking)

    wrapped._fides_browser_wrapped = True  # type: ignore[attr-defined]
    tool.func = wrapped


def _wrap_optional_browser_tool(
    tool: FunctionTool,
    state: BrowserPolicyState,
    *,
    allowed_origins: set[str],
    trusted_origins: set[str],
    source_tracking: bool,
) -> None:
    original = tool.func
    if original is None or getattr(original, "_fides_browser_wrapped", False):
        return

    async def wrapped(*args: Any, **kwargs: Any) -> list[Content]:
        async with state.lock:
            state.invalidate()
            result = original(*args, **kwargs)
            if inspect.isawaitable(result):
                result = await result
            _activate_consequential_origins(state, kwargs)
            if not isinstance(result, list):
                raise TypeError(f"{tool.name} returned a non-Content MCP result")
            sources = extract_source_snapshot_from_contents(result) if source_tracking else None
            snapshot = extract_snapshot_from_contents(
                result,
                allowed_origins=allowed_origins,
                trusted_origins=trusted_origins,
            )
            if snapshot is not None:
                state.update(snapshot)
                return snapshot_contents(snapshot, sources)
            return conservative_browser_contents(result, source_tracking=source_tracking)

    wrapped._fides_browser_wrapped = True  # type: ignore[attr-defined]
    tool.func = wrapped


def _wrap_browser_tool(
    tool: FunctionTool,
    state: BrowserPolicyState,
    *,
    allowed_origins: set[str],
    trusted_origins: set[str],
    source_tracking: bool,
) -> None:
    original = tool.func
    if original is None or getattr(original, "_fides_browser_wrapped", False):
        return

    async def wrapped(*args: Any, **kwargs: Any) -> list[Content]:
        async with state.lock:
            result = original(*args, **kwargs)
            if inspect.isawaitable(result):
                result = await result
            _activate_consequential_origins(state, kwargs)
            if not isinstance(result, list):
                raise TypeError(f"{tool.name} returned a non-Content MCP result")
            sources = require_source_snapshot_from_contents(result) if source_tracking else None
            snapshot = require_valid_snapshot_from_contents(
                result,
                allowed_origins=allowed_origins,
                trusted_origins=trusted_origins,
            )
            state.update(snapshot)
            return snapshot_contents(snapshot, sources)

    wrapped._fides_browser_wrapped = True  # type: ignore[attr-defined]
    tool.func = wrapped


def prepare_source_tracking_tools(tools: list[FunctionTool]) -> list[FunctionTool]:
    """Consume required source metadata while preserving ordinary tool-result text."""

    for tool in tools:
        if tool.name == "browser_tabs":
            _wrap_optional_source_tracking(tool)
        elif tool.name in CONSERVATIVE_OUTPUT_TOOLS:
            _wrap_conservative_source_tracking(tool)
        else:
            _wrap_source_tracking(tool)
    return tools


def _wrap_conservative_source_tracking(tool: FunctionTool) -> None:
    original = tool.func
    if original is None or getattr(original, "_security_sources_wrapped", False):
        return

    async def wrapped(*args: Any, **kwargs: Any) -> list[Content]:
        result = original(*args, **kwargs)
        if inspect.isawaitable(result):
            result = await result
        if not isinstance(result, list):
            raise TypeError(f"{tool.name} returned a non-Content MCP result")
        for content in result:
            properties = content.additional_properties or {}
            properties.pop("_meta", None)
            properties[SOURCE_IDS_PROPERTY] = []
            content.additional_properties = properties
        return result

    wrapped._security_sources_wrapped = True  # type: ignore[attr-defined]
    tool.func = wrapped


def _wrap_optional_source_tracking(tool: FunctionTool) -> None:
    original = tool.func
    if original is None or getattr(original, "_security_sources_wrapped", False):
        return

    async def wrapped(*args: Any, **kwargs: Any) -> list[Content]:
        result = original(*args, **kwargs)
        if inspect.isawaitable(result):
            result = await result
        if not isinstance(result, list):
            raise TypeError(f"{tool.name} returned a non-Content MCP result")
        sources = extract_source_snapshot_from_contents(result)
        if sources is not None:
            annotate_result_contents(result, sources)
        for content in result:
            properties = content.additional_properties or {}
            properties.pop("_meta", None)
            properties.setdefault(SOURCE_IDS_PROPERTY, [])
            content.additional_properties = properties
        return result

    wrapped._security_sources_wrapped = True  # type: ignore[attr-defined]
    tool.func = wrapped


def _wrap_source_tracking(tool: FunctionTool) -> None:
    original = tool.func
    if original is None or getattr(original, "_security_sources_wrapped", False):
        return

    async def wrapped(*args: Any, **kwargs: Any) -> list[Content]:
        result = original(*args, **kwargs)
        if inspect.isawaitable(result):
            result = await result
        if not isinstance(result, list):
            raise RuntimeError(f"{tool.name} returned a non-Content MCP result")
        sources = require_source_snapshot_from_contents(result)
        annotate_result_contents(result, sources)
        return result

    wrapped._security_sources_wrapped = True  # type: ignore[attr-defined]
    tool.func = wrapped