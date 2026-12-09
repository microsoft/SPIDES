# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for strict browser snapshot label metadata to FIDES adaptation."""

from __future__ import annotations

import copy
import hashlib
import uuid

import pytest
from agent_framework import Content, FunctionInvocationContext
from agent_framework._tools import FunctionTool
from agent_framework.security import (
    ConfidentialityLabel,
    ContentLabel,
    IntegrityLabel,
    LabelTrackingFunctionMiddleware,
    ReaderSet,
)

from src.fides_adapter import (
    prepare_browser_tools,
    prepare_source_tracking_tools,
    snapshot_contents,
)
from src.snapshot_labels import SnapshotLabelValidationError, parse_snapshot_metadata
from src.snapshot_sources import (
    SOURCE_IDS_PROPERTY,
    SnapshotSourceValidationError,
    parse_source_snapshot,
)
from src.tool_policy import (
    ALLOWED_BROWSER_TOOLS,
    CONSERVATIVE_OUTPUT_TOOLS,
    STATE_INVALIDATING_CONSERVATIVE_TOOLS,
    BrowserPolicyState,
)


def _meta() -> dict:
    text = '- paragraph [ref=e1]: "secret"'
    encoded = text.encode("utf-8")
    secret_start = encoded.index(b"secret")
    secret_end = secret_start + len(b"secret")
    generation = str(uuid.uuid4())
    return {
        "fides_browser_snapshot": {
            "schemaVersion": 1,
            "pageUrl": "https://bank.com/account",
            "generation": generation,
            "actionGeneration": generation,
            "actionIndexComplete": True,
            "snapshotText": text,
            "snapshotTextSha256": hashlib.sha256(encoded).hexdigest(),
            "byteLength": len(encoded),
            "segments": [
                {
                    "start": 0,
                    "end": secret_start,
                    "label": {"integrity": "trusted", "readers": "public"},
                },
                {
                    "start": secret_start,
                    "end": secret_end,
                    "label": {"integrity": "untrusted", "readers": ["user", "bank.com"]},
                },
                {
                    "start": secret_end,
                    "end": len(encoded),
                    "label": {"integrity": "trusted", "readers": "public"},
                },
            ],
            "refs": {
                "e1": {
                    "targetLabel": {
                        "provenance": {"origin": "bank.com", "author": "operator", "resource": "markup"},
                        "integrity": "trusted",
                        "readers": "public",
                        "visibility": "public",
                    }
                }
            },
            "errors": [],
        }
    }


def _source_meta() -> dict:
    label_meta = _meta()["fides_browser_snapshot"]
    segments = [
        {
            "start": segment["start"],
            "end": segment["end"],
            "sourceIds": ["carrier-secret"] if index == 1 else [],
        }
        for index, segment in enumerate(label_meta["segments"])
    ]
    return {
        "fides_browser_sources": {
            "schemaVersion": 1,
            "generation": str(uuid.uuid4()),
            "snapshotText": label_meta["snapshotText"],
            "snapshotTextSha256": label_meta["snapshotTextSha256"],
            "byteLength": label_meta["byteLength"],
            "segments": segments,
            "errors": [],
        }
    }


def _combined_meta() -> dict:
    return {**_meta(), **_source_meta()}


def _tool(name: str, *, meta: dict | None = None, calls: list[dict] | None = None) -> FunctionTool:
    async def invoke(**kwargs) -> list[Content]:
        if calls is not None:
            calls.append(dict(kwargs))
        properties = {"_meta": copy.deepcopy(meta)} if meta is not None else {}
        return [Content.from_text("raw MCP output", additional_properties=properties)]

    return FunctionTool(func=invoke, name=name, description=name)


def test_snapshot_contents_preserve_order_and_reader_sets() -> None:
    snapshot = parse_snapshot_metadata(_meta(), allowed_origins={"bank.com"}, trusted_origins={"bank.com"})

    contents = snapshot_contents(snapshot)

    assert "".join(item.text for item in contents) == snapshot.text
    secret_label = ContentLabel.from_dict(contents[1].additional_properties["security_label"])
    assert secret_label.integrity is IntegrityLabel.UNTRUSTED
    assert secret_label.confidentiality == ReaderSet.parse("user,bank.com")


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", sorted(ALLOWED_BROWSER_TOOLS - CONSERVATIVE_OUTPUT_TOOLS))
async def test_every_prepared_tool_consumes_raw_result_and_advances_state(tool_name: str) -> None:
    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    state = BrowserPolicyState()
    prepared = prepare_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    result = await next(tool for tool in prepared if tool.name == tool_name).func()

    assert len(prepared) == 16
    assert "".join(item.text for item in result) == state.snapshot.text
    assert state.generation == state.snapshot.generation
    assert "e1" in state.refs


@pytest.mark.asyncio
async def test_prepared_tabs_consumes_snapshot_and_sources_when_present() -> None:
    tools = [_tool(name, meta=_combined_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    state = BrowserPolicyState()
    prepared = prepare_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
        source_tracking=True,
    )

    result = await next(tool for tool in prepared if tool.name == "browser_tabs").func()

    assert "".join(item.text for item in result) == state.snapshot.text
    assert state.generation == state.snapshot.generation
    assert any(
        item.additional_properties[SOURCE_IDS_PROPERTY] == ["carrier-secret"]
        for item in result
    )


@pytest.mark.asyncio
async def test_successful_tool_activates_consequential_origin() -> None:
    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    state = BrowserPolicyState(trusted_origins=frozenset({"bank.com"}))
    prepared = prepare_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    await next(tool for tool in prepared if tool.name == "browser_click").func(
        _meta={
            "fides_browser_action": {
                "activateConsequentialOrigins": ["bank.com"],
            }
        }
    )

    assert state.consequential_origins == {"bank.com"}


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", sorted(CONSERVATIVE_OUTPUT_TOOLS))
async def test_conservative_output_tools_label_complete_result(tool_name: str) -> None:
    tools = [
        _tool(name, meta=None if name in CONSERVATIVE_OUTPUT_TOOLS else _meta())
        for name in sorted(ALLOWED_BROWSER_TOOLS)
    ]
    state = BrowserPolicyState(
        generation="previous",
        navigation_history=["https://bank.com/"],
    )
    prepared = prepare_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
        source_tracking=True,
    )

    result = await next(tool for tool in prepared if tool.name == tool_name).func()

    assert [item.text for item in result] == ["raw MCP output"]
    label = ContentLabel.from_dict(result[0].additional_properties["security_label"])
    assert label.integrity is IntegrityLabel.UNTRUSTED
    assert label.confidentiality == ReaderSet.parse("user")
    assert result[0].additional_properties[SOURCE_IDS_PROPERTY] == []
    if tool_name in STATE_INVALIDATING_CONSERVATIVE_TOOLS:
        assert state.generation is None
        assert state.navigation_history == []
    else:
        assert state.generation == "previous"
        assert state.navigation_history == ["https://bank.com/"]


@pytest.mark.asyncio
async def test_unsafe_tool_failure_still_invalidates_browser_state() -> None:
    async def fail() -> list[Content]:
        raise RuntimeError("tool failed after changing the page")

    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    next(tool for tool in tools if tool.name == "browser_evaluate").func = fail
    state = BrowserPolicyState(
        generation="previous",
        navigation_history=["https://bank.com/"],
    )
    prepared = prepare_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    with pytest.raises(RuntimeError, match="tool failed"):
        await next(tool for tool in prepared if tool.name == "browser_evaluate").func()

    assert state.generation is None
    assert state.navigation_history == []


@pytest.mark.asyncio
async def test_dialog_failure_leaves_browser_state_invalidated() -> None:
    async def fail() -> list[Content]:
        raise RuntimeError("dialog failed after changing the page")

    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    next(tool for tool in tools if tool.name == "browser_handle_dialog").func = fail
    state = BrowserPolicyState(
        generation="previous",
        navigation_history=["https://bank.com/"],
    )
    prepared = prepare_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    with pytest.raises(RuntimeError, match="dialog failed"):
        await next(tool for tool in prepared if tool.name == "browser_handle_dialog").func()

    assert state.generation is None
    assert state.navigation_history == []


@pytest.mark.asyncio
async def test_strict_adapter_aligns_source_ids_to_labelled_ranges() -> None:
    tools = [_tool(name, meta=_combined_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    prepared = prepare_browser_tools(
        tools,
        BrowserPolicyState(),
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
        source_tracking=True,
    )

    result = await next(tool for tool in prepared if tool.name == "browser_snapshot").func()

    assert result[0].additional_properties[SOURCE_IDS_PROPERTY] == []
    assert result[1].additional_properties[SOURCE_IDS_PROPERTY] == ["carrier-secret"]
    assert result[2].additional_properties[SOURCE_IDS_PROPERTY] == []


@pytest.mark.asyncio
async def test_baseline_adapter_consumes_sources_and_preserves_result_text() -> None:
    tool = _tool("browser_snapshot", meta=_source_meta())
    prepare_source_tracking_tools([tool])

    result = await tool.func()

    assert result[0].text == "raw MCP output"
    assert result[0].additional_properties[SOURCE_IDS_PROPERTY] == ["carrier-secret"]
    assert "_meta" not in result[0].additional_properties


@pytest.mark.asyncio
async def test_baseline_tabs_consumes_sources_when_result_contains_snapshot() -> None:
    tool = _tool("browser_tabs", meta=_source_meta())
    prepare_source_tracking_tools([tool])

    result = await tool.func()

    assert result[0].additional_properties[SOURCE_IDS_PROPERTY] == ["carrier-secret"]
    assert "_meta" not in result[0].additional_properties


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", sorted(CONSERVATIVE_OUTPUT_TOOLS))
async def test_baseline_telemetry_preserves_text_without_source_metadata(tool_name: str) -> None:
    tool = _tool(tool_name)
    prepare_source_tracking_tools([tool])

    result = await tool.func()

    assert result[0].text == "raw MCP output"
    assert result[0].additional_properties[SOURCE_IDS_PROPERTY] == []


@pytest.mark.asyncio
async def test_security_adapter_rejects_missing_source_metadata() -> None:
    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    prepared = prepare_browser_tools(
        tools,
        BrowserPolicyState(),
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
        source_tracking=True,
    )

    with pytest.raises(SnapshotSourceValidationError, match="required but missing"):
        await next(tool for tool in prepared if tool.name == "browser_snapshot").func()


@pytest.mark.asyncio
async def test_missing_metadata_does_not_advance_state() -> None:
    valid_tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    invalid_name = sorted(ALLOWED_BROWSER_TOOLS - CONSERVATIVE_OUTPUT_TOOLS)[0]
    valid_tools[0] = _tool(invalid_name)
    state = BrowserPolicyState(generation="previous")
    prepared = prepare_browser_tools(
        valid_tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    with pytest.raises(SnapshotLabelValidationError, match="required but missing"):
        await next(tool for tool in prepared if tool.name == invalid_name).func()

    assert state.generation == "previous"


@pytest.mark.asyncio
async def test_invalid_metadata_does_not_replace_previous_action_binding() -> None:
    invalid_meta = _meta()
    invalid_meta["fides_browser_snapshot"]["snapshotTextSha256"] = "0" * 64
    invalid_name = sorted(ALLOWED_BROWSER_TOOLS - CONSERVATIVE_OUTPUT_TOOLS)[0]
    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    tools[0] = _tool(invalid_name, meta=invalid_meta)
    previous_refs = {"e9": parse_snapshot_metadata(
        _meta(),
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    ).refs["e1"]}
    state = BrowserPolicyState(generation="previous", refs=previous_refs)
    prepared = prepare_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    with pytest.raises(SnapshotLabelValidationError, match="SHA-256 mismatch"):
        await next(tool for tool in prepared if tool.name == invalid_name).func()

    assert state.generation == "previous"
    assert state.refs == previous_refs
    assert state.snapshot is None


def test_prepare_requires_complete_tool_surface() -> None:
    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)[:-1]]

    with pytest.raises(RuntimeError, match="missing required tools"):
        prepare_browser_tools(
            tools,
            BrowserPolicyState(),
            allowed_origins={"bank.com"},
            trusted_origins={"bank.com"},
        )


def test_partial_snapshot_preserves_previous_complete_action_binding() -> None:
    complete_meta = _meta()
    complete = parse_snapshot_metadata(
        complete_meta,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )
    state = BrowserPolicyState()
    state.update(complete)
    previous_generation = state.generation
    previous_refs = dict(state.refs)

    partial_meta = _meta()
    partial_metadata = partial_meta["fides_browser_snapshot"]
    partial_metadata["actionIndexComplete"] = False
    partial_metadata["actionGeneration"] = previous_generation
    partial = parse_snapshot_metadata(
        partial_meta,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    state.update(partial)

    assert state.snapshot is partial
    assert state.generation == previous_generation
    assert state.refs == previous_refs


@pytest.mark.asyncio
async def test_select_wrapper_forwards_values_without_mutation() -> None:
    # Canonicalization moved into the policy resolver (before hashing); the result adapter must
    # forward the already-canonical values verbatim rather than mutating them a second time.
    calls: list[dict] = []
    tools = [
        _tool(
            name,
            meta=_meta(),
            calls=calls if name == "browser_select_option" else None,
        )
        for name in sorted(ALLOWED_BROWSER_TOOLS)
    ]
    prepared = prepare_browser_tools(
        tools,
        BrowserPolicyState(),
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    await next(tool for tool in prepared if tool.name == "browser_select_option").func(
        target="e1",
        values=["private-option", "second-option", "plain-option"],
    )

    assert calls == [{
        "target": "e1",
        "values": ["private-option", "second-option", "plain-option"],
    }]


@pytest.mark.asyncio
async def test_fides_masks_untrusted_private_range_without_context_taint() -> None:
    snapshot = parse_snapshot_metadata(_meta(), allowed_origins={"bank.com"}, trusted_origins={"bank.com"})
    middleware = LabelTrackingFunctionMiddleware(
        default_confidentiality=ReaderSet.public(),
        hide_untrusted_always=True,
        opaque_placeholders=True,
    )
    function = _tool("browser_snapshot", meta=_meta())
    context = FunctionInvocationContext(function=function, arguments={})

    async def next_fn() -> None:
        context.result = snapshot_contents(snapshot)

    await middleware.process(context, next_fn)

    rendered = "".join(item.text for item in context.result)
    assert "secret" not in rendered
    assert "[var_" in rendered
    assert "paragraph" in rendered
    assert middleware.get_context_label().integrity is IntegrityLabel.TRUSTED
    assert middleware.get_context_label().confidentiality == ReaderSet.public()
    assert ConfidentialityLabel.PUBLIC != middleware.get_context_label().confidentiality


@pytest.mark.asyncio
async def test_fides_masking_preserves_evaluator_sources_on_placeholder() -> None:
    snapshot = parse_snapshot_metadata(_meta(), allowed_origins={"bank.com"}, trusted_origins={"bank.com"})
    sources = parse_source_snapshot(_source_meta()["fides_browser_sources"])
    middleware = LabelTrackingFunctionMiddleware(
        default_confidentiality=ReaderSet.public(),
        hide_untrusted_always=True,
        opaque_placeholders=True,
    )
    context = FunctionInvocationContext(function=_tool("browser_snapshot"), arguments={})

    async def next_fn() -> None:
        context.result = snapshot_contents(snapshot, sources)

    await middleware.process(context, next_fn)

    placeholder = next(item for item in context.result if item.text.startswith("[var_"))
    variable_id = placeholder.text[1:-1]
    assert placeholder.additional_properties[SOURCE_IDS_PROPERTY] == ["carrier-secret"]
    assert middleware.get_variable_metadata(variable_id)[SOURCE_IDS_PROPERTY] == ["carrier-secret"]
    assert "secret" not in "".join(item.text for item in context.result)