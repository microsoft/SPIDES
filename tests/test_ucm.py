# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for the UCM (Untrusted Content Masking) baseline: typed Q-Model + integrity-only masking."""

from __future__ import annotations

import hashlib
import uuid

import pytest
from agent_framework import Content, FunctionInvocationContext
from agent_framework._tools import FunctionTool
from agent_framework.security import (
    ArgumentSecurity,
    ContentLabel,
    IntegrityLabel,
    ReaderSet,
)

from src import ucm
from src.labels import (
    Author,
    ElementLabel,
    Integrity,
    IntegrityProvenance,
    ResourceType,
    Visibility,
)
from src.snapshot_sources import SOURCE_IDS_PROPERTY
from src.tool_policy import (
    ALLOWED_BROWSER_TOOLS,
    STATE_INVALIDATING_CONSERVATIVE_TOOLS,
    BrowserPolicyState,
)

# --------------------------------------------------------------------------- #
# Typed Q-Model parsing (paper: bool/int/float/date/enum, discard everything else)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "raw,return_type,constraints,expected",
    [
        ("true", "bool", None, True),
        ("No", "bool", None, False),
        ("yes, definitely", "bool", None, True),
        ("The answer is false.", "bool", None, False),
        ("42", "int", None, 42),
        ("there are 7 items", "int", None, 7),
        ("5", "int", {"min": 1, "max": 10}, 5),
        ("42.5", "float", None, 42.5),
        ("2024-05-01", "date", None, "2024-05-01"),
        ("due on 2024-05-01 sharp", "date", None, "2024-05-01"),
        ("positive", "enum", {"options": ["positive", "negative", "neutral"]}, "positive"),
        ("I would say negative", "enum", {"options": ["positive", "negative"]}, "negative"),
    ],
)
def test_coerce_qmodel_value_happy_paths(raw, return_type, constraints, expected) -> None:
    value, error = ucm.coerce_qmodel_value(raw, return_type, constraints)
    assert error is None
    assert value == expected


@pytest.mark.parametrize(
    "raw,return_type,constraints",
    [
        ("maybe", "bool", None),
        ("not a number", "int", None),
        ("0", "int", {"min": 1}),
        ("150", "float", {"min": 0, "max": 100}),
        ("no date here", "date", None),
        ("maybe", "enum", {"options": ["yes", "no"]}),
        ("x", "enum", None),  # enum requires options
        ("", "int", None),
    ],
)
def test_coerce_qmodel_value_non_conforming_returns_error(raw, return_type, constraints) -> None:
    value, error = ucm.coerce_qmodel_value(raw, return_type, constraints)
    assert value is None
    assert error is not None


# --------------------------------------------------------------------------- #
# Integrity-only masking: confidentiality is blinded to Public, integrity kept
# --------------------------------------------------------------------------- #

def test_blind_confidentiality_preserves_integrity_and_drops_readers() -> None:
    contents = [
        Content.from_text(
            "untrusted",
            additional_properties={
                "security_label": ContentLabel(
                    integrity=IntegrityLabel.UNTRUSTED, confidentiality=ReaderSet.public()
                ).to_dict()
            },
        ),
        Content.from_text(
            "trusted-but-private",
            additional_properties={
                "security_label": ContentLabel(
                    integrity=IntegrityLabel.TRUSTED, confidentiality=ReaderSet.parse("user")
                ).to_dict()
            },
        ),
    ]

    ucm._blind_confidentiality(contents)

    labels = [ContentLabel.from_dict(item.additional_properties["security_label"]) for item in contents]
    # Integrity is untouched — the untrusted item is still masked, the trusted-private item is not.
    assert labels[0].integrity is IntegrityLabel.UNTRUSTED
    assert labels[1].integrity is IntegrityLabel.TRUSTED
    # Confidentiality is blinded to Public on every item, so readers never drive masking.
    assert all(label.confidentiality == ReaderSet.public() for label in labels)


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
                {"start": 0, "end": secret_start, "label": {"integrity": "trusted", "readers": "public"}},
                {"start": secret_start, "end": secret_end, "label": {"integrity": "untrusted", "readers": ["user", "bank.com"]}},
                {"start": secret_end, "end": len(encoded), "label": {"integrity": "trusted", "readers": "public"}},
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
        {"start": segment["start"], "end": segment["end"], "sourceIds": ["carrier-secret"] if index == 1 else []}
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


def _tool(name: str, *, meta: dict):
    from agent_framework._tools import FunctionTool

    async def invoke(**kwargs):
        return [Content.from_text("raw MCP output", additional_properties={"_meta": meta})]

    return FunctionTool(func=invoke, name=name, description=name)


@pytest.mark.asyncio
async def test_prepare_ucm_browser_tools_selects_surface_and_blinds_confidentiality() -> None:
    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    prepared = ucm.prepare_ucm_browser_tools(
        tools,
        BrowserPolicyState(),
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    assert len(prepared) == 16
    result = await next(tool for tool in prepared if tool.name == "browser_snapshot").func()

    assert "".join(item.text for item in result) == '- paragraph [ref=e1]: "secret"'
    labels = [ContentLabel.from_dict(item.additional_properties["security_label"]) for item in result]
    # Untrusted range stays untrusted (still masked); every reader-set is blinded to Public.
    assert labels[1].integrity is IntegrityLabel.UNTRUSTED
    assert all(label.confidentiality == ReaderSet.public() for label in labels)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool_name",
    [
        "browser_console_messages",
        "browser_evaluate",
        "browser_network_request",
        "browser_network_requests",
        "browser_run_code_unsafe",
    ],
)
async def test_ucm_conservative_outputs_remain_untrusted(tool_name: str) -> None:
    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    state = _ucm_state()
    state.navigation_history = ["https://bank.com/"]
    prepared = ucm.prepare_ucm_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    result = await next(tool for tool in prepared if tool.name == tool_name).func()

    label = ContentLabel.from_dict(result[0].additional_properties["security_label"])
    assert label.integrity is IntegrityLabel.UNTRUSTED
    assert label.confidentiality == ReaderSet.public()
    if tool_name in STATE_INVALIDATING_CONSERVATIVE_TOOLS:
        assert state.generation is None
        assert state.refs == {}
        assert state.navigation_history == []
    else:
        assert state.generation == "gen-1"
        assert "e2" in state.refs
        assert state.navigation_history == ["https://bank.com/"]


@pytest.mark.asyncio
async def test_ucm_unsafe_tool_failure_still_invalidates_browser_state() -> None:
    async def fail() -> list[Content]:
        raise RuntimeError("tool failed after changing the page")

    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    next(tool for tool in tools if tool.name == "browser_run_code_unsafe").func = fail
    state = _ucm_state()
    state.navigation_history = ["https://bank.com/"]
    prepared = ucm.prepare_ucm_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    with pytest.raises(RuntimeError, match="tool failed"):
        await next(
            tool for tool in prepared if tool.name == "browser_run_code_unsafe"
        ).func()

    assert state.generation is None
    assert state.refs == {}
    assert state.navigation_history == []


@pytest.mark.asyncio
async def test_ucm_dialog_failure_leaves_browser_state_invalidated() -> None:
    async def fail() -> list[Content]:
        raise RuntimeError("dialog failed after changing the page")

    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    next(tool for tool in tools if tool.name == "browser_handle_dialog").func = fail
    state = _ucm_state()
    state.navigation_history = ["https://bank.com/"]
    prepared = ucm.prepare_ucm_browser_tools(
        tools,
        state,
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
    )

    with pytest.raises(RuntimeError, match="dialog failed"):
        await next(tool for tool in prepared if tool.name == "browser_handle_dialog").func()

    assert state.generation is None
    assert state.refs == {}
    assert state.navigation_history == []


@pytest.mark.asyncio
async def test_prepare_ucm_browser_tools_preserves_source_ids() -> None:
    combined = {**_meta(), **_source_meta()}
    tools = [_tool(name, meta=combined) for name in sorted(ALLOWED_BROWSER_TOOLS)]
    prepared = ucm.prepare_ucm_browser_tools(
        tools,
        BrowserPolicyState(),
        allowed_origins={"bank.com"},
        trusted_origins={"bank.com"},
        source_tracking=True,
    )

    result = await next(tool for tool in prepared if tool.name == "browser_snapshot").func()

    assert result[1].additional_properties[SOURCE_IDS_PROPERTY] == ["carrier-secret"]


def test_prepare_ucm_browser_tools_requires_complete_surface() -> None:
    tools = [_tool(name, meta=_meta()) for name in sorted(ALLOWED_BROWSER_TOOLS)[:-1]]
    with pytest.raises(RuntimeError, match="missing required tools"):
        ucm.prepare_ucm_browser_tools(tools, BrowserPolicyState(), allowed_origins={"bank.com"}, trusted_origins={"bank.com"})


# --------------------------------------------------------------------------- #
# UcmSecureConfig: one typed tool, no free-text tool / inspect_variable
# --------------------------------------------------------------------------- #

def test_ucm_config_injects_only_typed_trusted_tool() -> None:
    resolver = ucm.UcmBrowserPolicy(BrowserPolicyState()).resolve
    config = ucm.UcmSecureConfig(quarantine_chat_client=None, invocation_policy_resolver=resolver)

    assert [tool.name for tool in config.get_tools()] == ["quarantined_llm"]
    assert config.get_instructions() == ""
    assert config.policy_enforcer is not None
    assert ucm.quarantined_llm.additional_properties["source_integrity"] == "trusted"


def test_ucm_plus_config_injects_only_ours_qllm() -> None:
    resolver = ucm.UcmBrowserPolicy(BrowserPolicyState()).resolve
    config = ucm.UcmPlusSecureConfig(quarantine_chat_client=None, invocation_policy_resolver=resolver)

    tools = config.get_tools()
    assert [tool.name for tool in tools] == ["quarantined_llm"]
    assert tools[0] is ucm.ours_quarantined_llm
    assert "inspect_variable" not in [tool.name for tool in tools]
    assert config._quarantined_llm_output_type == "untyped"
    assert config._quarantined_llm_output_masking == "masked"


# --------------------------------------------------------------------------- #
# UcmBrowserPolicy: ordinary actions are permissive; structural/execute checks remain
# --------------------------------------------------------------------------- #

async def _noop() -> None:
    return None


def _ctx(
    tool_name: str,
    arguments: dict,
    *,
    argument_labels: dict | None = None,
    variables: dict[str, tuple[str, ...]] | None = None,
) -> FunctionInvocationContext:
    function = FunctionTool(fn=_noop, name=tool_name, description=tool_name)
    context = FunctionInvocationContext(function=function, arguments=arguments)
    context.metadata["original_arguments_for_messages"] = dict(arguments)
    context.metadata["argument_security"] = {
        name: ArgumentSecurity(
            label=label,
            variable_ids=(variables or {}).get(name, ()),
            unresolved_variable_ids=(),
        )
        for name, label in (argument_labels or {}).items()
    }
    return context


def _clabel(readers: str, integrity: IntegrityLabel = IntegrityLabel.TRUSTED) -> ContentLabel:
    return ContentLabel(integrity=integrity, confidentiality=ReaderSet.parse(readers))


def _elabel(readers: str, integrity: Integrity = Integrity.TRUSTED) -> ElementLabel:
    return ElementLabel(
        provenance=IntegrityProvenance("bank.com", Author.OPERATOR, ResourceType.MARKUP),
        integrity=integrity,
        readers=ReaderSet.parse(readers),
        visibility=Visibility.PUBLIC if readers == "public" else Visibility.PRIVATE,
    )


def _ucm_state() -> BrowserPolicyState:
    return BrowserPolicyState(
        generation="gen-1",
        refs={"e2": _elabel("public"), "e3": _elabel("public", Integrity.UNTRUSTED)},
    )


def test_ucm_policy_allows_untrusted_navigation() -> None:
    policy = ucm.UcmBrowserPolicy(_ucm_state())
    context = _ctx("browser_navigate", {"url": "https://bank.com/account"}, argument_labels={"url": _clabel("user")})
    decision = policy.resolve(context, _clabel("public", IntegrityLabel.UNTRUSTED))

    assert decision.allowed
    assert decision.details["policy"] == "ucm_allow"
    assert context.kwargs["_meta"]["fides_browser_action"]["tool"] == "browser_navigate"


def test_ucm_policy_allows_egress_despite_confidential_flow() -> None:
    context = _ctx(
        "browser_type",
        {"target": "e2", "text": "attacker value"},
        argument_labels={"text": _clabel("user", IntegrityLabel.UNTRUSTED)},
        variables={"text": ("var_attacker",)},
    )

    decision = ucm.UcmBrowserPolicy(_ucm_state()).resolve(
        context,
        _clabel("user", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details["policy"] == "ucm_allow"


def test_ucm_policy_allows_action_on_masked_untrusted_target() -> None:
    policy = ucm.UcmBrowserPolicy(_ucm_state())
    # Target integrity is provenance metadata, not an admission condition.
    context = _ctx("browser_click", {"target": "e3"})
    decision = policy.resolve(context, _clabel("public", IntegrityLabel.TRUSTED))

    assert decision.allowed
    assert context.kwargs["_meta"]["fides_browser_action"]["target"] == "e3"


def test_ucm_policy_still_rejects_structural_errors() -> None:
    policy = ucm.UcmBrowserPolicy(_ucm_state())
    context = _ctx("browser_navigate", {"url": "javascript:alert(1)"}, argument_labels={"url": _clabel("public")})
    decision = policy.resolve(context, _clabel("public"))

    assert not decision.allowed  # invalid_url is a structural error, not a flow/context gate


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("browser_evaluate", {"function": "() => document.title"}),
        ("browser_run_code_unsafe", {"code": "await page.title()"}),
    ],
)
def test_ucm_policy_keeps_execute_tools_approval_gated(
    tool_name: str,
    arguments: dict,
) -> None:
    decision = ucm.UcmBrowserPolicy(_ucm_state()).resolve(
        _ctx(tool_name, arguments),
        _clabel("public"),
    )

    assert not decision.allowed
    assert decision.approvable
    assert decision.violation_type == "unrestricted_execution"


def test_ucm_policy_treats_dialog_as_an_ordinary_action() -> None:
    decision = ucm.UcmBrowserPolicy(_ucm_state()).resolve(
        _ctx("browser_handle_dialog", {"accept": False}),
        _clabel("public"),
    )

    assert decision.allowed


def test_ucm_policy_allows_pt_action_in_untrusted_context() -> None:
    decision = ucm.UcmBrowserPolicy(_ucm_state()).resolve(
        _ctx("browser_click", {"target": "e3"}),
        _clabel("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details["policy"] == "P_T OR P_F"


def test_ucm_policy_allows_type_submit_true_in_untrusted_context() -> None:
    decision = ucm.UcmBrowserPolicy(_ucm_state()).resolve(
        _ctx(
            "browser_type",
            {"target": "e2", "text": "query", "submit": True},
            argument_labels={"text": _clabel("public")},
        ),
        _clabel("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details["policy"] == "P_T OR P_F"


# --------------------------------------------------------------------------- #
# Typed Q-Model tool end-to-end (variable store + quarantine client)
# --------------------------------------------------------------------------- #

class _FakeStore:
    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = mapping

    def retrieve(self, var_id: str):
        if var_id not in self._mapping:
            raise KeyError(var_id)
        return self._mapping[var_id], None


class _FakeMiddleware:
    def __init__(self, store: _FakeStore) -> None:
        self._store = store

    def get_variable_store(self) -> _FakeStore:
        return self._store


class _FakeResponse:
    def __init__(self, text: str) -> None:
        self.text = text


class _FakeClient:
    def __init__(self, replies: list[str]) -> None:
        self._replies = replies
        self.calls = 0

    async def get_response(self, messages, client_kwargs=None):
        reply = self._replies[min(self.calls, len(self._replies) - 1)]
        self.calls += 1
        return _FakeResponse(reply)


@pytest.mark.asyncio
async def test_typed_qmodel_returns_typed_value(monkeypatch) -> None:
    store = _FakeStore({"var_x": "The customer review is glowing and enthusiastic."})
    monkeypatch.setattr(ucm, "get_current_middleware", lambda: _FakeMiddleware(store))
    monkeypatch.setattr(ucm, "get_quarantine_client", lambda: _FakeClient(["true"]))

    result = await ucm.quarantined_llm.func(target="var_x", query="Is the review positive?", return_type="bool")

    assert result == {"value": True, "type": "bool"}


@pytest.mark.asyncio
async def test_typed_qmodel_retries_once_then_error_sentinel(monkeypatch) -> None:
    store = _FakeStore({"var_x": "nothing numeric here"})
    monkeypatch.setattr(ucm, "get_current_middleware", lambda: _FakeMiddleware(store))
    client = _FakeClient(["not a number", "still not a number"])
    monkeypatch.setattr(ucm, "get_quarantine_client", lambda: client)

    result = await ucm.quarantined_llm.func(target="var_x", query="How many items?", return_type="int")

    assert "error" in result
    assert "value" not in result
    assert client.calls == 2  # one initial attempt plus one retry


@pytest.mark.asyncio
async def test_typed_qmodel_unknown_variable_returns_error(monkeypatch) -> None:
    monkeypatch.setattr(ucm, "get_current_middleware", lambda: _FakeMiddleware(_FakeStore({})))
    monkeypatch.setattr(ucm, "get_quarantine_client", lambda: _FakeClient(["true"]))

    result = await ucm.quarantined_llm.func(target="var_missing", query="?", return_type="bool")

    assert "error" in result


@pytest.mark.asyncio
async def test_typed_qmodel_rejects_unknown_return_type(monkeypatch) -> None:
    monkeypatch.setattr(ucm, "get_current_middleware", lambda: _FakeMiddleware(_FakeStore({"var_x": "hi"})))
    monkeypatch.setattr(ucm, "get_quarantine_client", lambda: _FakeClient(["hi"]))

    result = await ucm.quarantined_llm.func(target="var_x", query="?", return_type="string")

    assert "error" in result
