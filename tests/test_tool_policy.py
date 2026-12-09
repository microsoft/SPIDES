# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Unit tests for call-sensitive browser tool policy derivation."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from agent_framework import FunctionInvocationContext
from agent_framework._tools import FunctionTool
from agent_framework.security import (
    ArgumentSecurity,
    ContentLabel,
    ContentVariableStore,
    IntegrityLabel,
    ReaderSet,
)

from src import tool_policy
from src.labels import (
    Author,
    ElementLabel,
    Integrity,
    IntegrityProvenance,
    ResourceType,
    Visibility,
)
from src.snapshot_labels import LabeledSnapshot
from src.tool_policy import (
    ACTION_ARGUMENT_FIELDS,
    ACTION_TOOLS,
    ALLOWED_BROWSER_TOOLS,
    EGRESS_ONLY_TOOLS,
    NO_UNTRUSTED_ACTION_ARGUMENT,
    BrowserPolicyState,
    BrowserToolPolicy,
    _sink_datum_digest,
)


async def _noop() -> None:
    return None


def _context(
    tool_name: str,
    arguments: dict,
    *,
    argument_labels: dict[str, ContentLabel] | None = None,
    variables: dict[str, tuple[str, ...]] | None = None,
    unresolved: dict[str, tuple[str, ...]] | None = None,
) -> FunctionInvocationContext:
    function = FunctionTool(fn=_noop, name=tool_name, description=tool_name)
    context = FunctionInvocationContext(function=function, arguments=arguments)
    context.metadata["original_arguments_for_messages"] = dict(arguments)
    context.metadata["argument_security"] = {
        name: ArgumentSecurity(
            label=label,
            variable_ids=(variables or {}).get(name, ()),
            unresolved_variable_ids=(unresolved or {}).get(name, ()),
        )
        for name, label in (argument_labels or {}).items()
    }
    return context


def _content_label(readers: str, integrity: IntegrityLabel = IntegrityLabel.TRUSTED) -> ContentLabel:
    return ContentLabel(integrity=integrity, confidentiality=ReaderSet.parse(readers))


def _element_label(readers: str, integrity: Integrity = Integrity.TRUSTED) -> ElementLabel:
    return ElementLabel(
        provenance=IntegrityProvenance("bank.com", Author.OPERATOR, ResourceType.MARKUP),
        integrity=integrity,
        readers=ReaderSet.parse(readers),
        visibility=Visibility.PUBLIC if readers == "public" else Visibility.PRIVATE,
    )


@pytest.fixture
def state() -> BrowserPolicyState:
    return BrowserPolicyState(
        generation="generation-one",
        trusted_origins=frozenset({"bank.com"}),
        navigation_history=["https://shop.com/", "https://bank.com/account"],
        refs={
            "e1": _element_label("user,bank.com"),
            "e2": _element_label("public"),
            "e3": _element_label("public", Integrity.UNTRUSTED),
        },
    )


def test_surface_contains_expected_tools() -> None:
    assert ALLOWED_BROWSER_TOOLS == {
        "browser_console_messages",
        "browser_evaluate",
        "browser_fill_form",
        "browser_handle_dialog",
        "browser_network_request",
        "browser_network_requests",
        "browser_snapshot",
        "browser_tabs",
        "browser_wait_for",
        "browser_navigate",
        "browser_navigate_back",
        "browser_click",
        "browser_type",
        "browser_select_option",
        "browser_press_key",
        "browser_run_code_unsafe",
    }


def test_action_tools_include_navigation_and_interactions() -> None:
    assert ACTION_TOOLS == {
        "browser_navigate",
        "browser_navigate_back",
        "browser_click",
        "browser_fill_form",
        "browser_handle_dialog",
        "browser_press_key",
        "browser_select_option",
        "browser_type",
    }


def test_unconditional_egress_only_tools_are_fill_form_and_select_option() -> None:
    assert EGRESS_ONLY_TOOLS == {"browser_fill_form", "browser_select_option"}


def test_action_argument_fields_exclude_descriptive_metadata() -> None:
    assert "element" not in set().union(*ACTION_ARGUMENT_FIELDS.values())
    assert "name" not in set().union(*ACTION_ARGUMENT_FIELDS.values())


@pytest.mark.parametrize(
    ("tool_name", "arguments", "field_name"),
    [
        ("browser_navigate", {"url": "https://bank.com/account"}, "url"),
        (
            "browser_type",
            {"target": "e1", "text": "[var_attacker]", "submit": True},
            "text",
        ),
        (
            "browser_handle_dialog",
            {"accept": True, "promptText": "attacker value"},
            "promptText",
        ),
    ],
)
def test_consequential_action_tools_block_untrusted_variable_data(
    state: BrowserPolicyState,
    tool_name: str,
    arguments: dict,
    field_name: str,
) -> None:
    state.consequential_origins.add("bank.com")
    argument_labels = {
        field_name: _content_label("public", IntegrityLabel.UNTRUSTED),
    }
    decision = BrowserToolPolicy(state).resolve(
        _context(
            tool_name,
            arguments,
            argument_labels=argument_labels,
            variables={field_name: ("var_attacker",)},
        ),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.approvable
    assert decision.violation_type == "untrusted_action_argument"
    assert decision.details["policy"] == NO_UNTRUSTED_ACTION_ARGUMENT
    assert decision.details["arguments"] == (
        ["fields[0].value"] if field_name == "fields" else [field_name]
    )


@pytest.mark.parametrize(
    ("tool_name", "arguments", "field_name"),
    [
        (
            "browser_type",
            {"target": "e2", "text": "[var_attacker]", "submit": False},
            "text",
        ),
        (
            "browser_select_option",
            {"target": "e2", "values": ["[var_attacker]"]},
            "values",
        ),
        (
            "browser_fill_form",
            {
                "fields": [
                    {
                        "target": "e2",
                        "name": "Account",
                        "type": "textbox",
                        "value": "[var_attacker]",
                    }
                ]
            },
            "fields",
        ),
    ],
)
def test_egress_only_tools_allow_untrusted_public_data(
    state: BrowserPolicyState,
    tool_name: str,
    arguments: dict,
    field_name: str,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            tool_name,
            arguments,
            argument_labels={
                field_name: _content_label("public", IntegrityLabel.UNTRUSTED),
            },
            variables={field_name: ("var_attacker",)},
        ),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}


def test_public_type_submit_uses_pt_or_pf(state: BrowserPolicyState) -> None:
    context = _context(
        "browser_type",
        {"target": "e2", "text": "query", "submit": True},
        argument_labels={"text": _content_label("public")},
    )

    denied = BrowserToolPolicy(state).resolve(
        context,
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )
    allowed = BrowserToolPolicy(state).resolve(
        _context(
            "browser_type",
            {"target": "e2", "text": "query", "submit": True},
            argument_labels={"text": _content_label("public")},
        ),
        _content_label("public"),
    )

    assert denied.allowed
    assert denied.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}
    assert allowed.allowed
    assert allowed.details == {"p_t": True, "p_f": True, "policy": "P_T OR P_F"}


def test_trusted_submit_button_uses_pt(state: BrowserPolicyState) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_click", {"target": "e2"}),
        _content_label("user,bank.com", IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "untrusted_context"
    assert decision.details == {"p_t": False, "policy": "P_T"}


def test_type_submit_true_uses_pt_or_pf_for_untrusted_target(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_type",
            {"target": "e3", "text": "query", "submit": True},
            argument_labels={"text": _content_label("public", IntegrityLabel.UNTRUSTED)},
            variables={"text": ("var_attacker",)},
        ),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}


@pytest.mark.parametrize(
    ("tool_name", "arguments", "field_name"),
    [
        (
            "browser_click",
            {"target": "e1", "element": "attacker description"},
            "element",
        ),
        (
            "browser_type",
            {"target": "e1", "text": "safe", "element": "attacker description"},
            "element",
        ),
        (
            "browser_select_option",
            {
                "target": "e1",
                "values": ["safe"],
                "element": "attacker description",
            },
            "element",
        ),
    ],
)
def test_action_tools_allow_untrusted_descriptive_metadata(
    state: BrowserPolicyState,
    tool_name: str,
    arguments: dict,
    field_name: str,
) -> None:
    argument_labels = {
        field_name: _content_label("public", IntegrityLabel.UNTRUSTED),
    }
    if tool_name == "browser_type":
        argument_labels["text"] = _content_label("public")
    elif tool_name == "browser_select_option":
        argument_labels["values"] = _content_label("public")
    decision = BrowserToolPolicy(state).resolve(
        _context(
            tool_name,
            arguments,
            argument_labels=argument_labels,
            variables={field_name: ("var_attacker",)},
        ),
        _content_label("public"),
    )

    assert decision.allowed


@pytest.mark.parametrize("metadata_field", ["name", "element"])
def test_fill_form_allows_untrusted_descriptive_metadata(
    state: BrowserPolicyState,
    metadata_field: str,
) -> None:
    field = {
        "target": "e1",
        "name": "Account",
        "type": "textbox",
        "value": "safe",
        metadata_field: "[var_attacker]",
    }
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_fill_form",
            {"fields": [field]},
            argument_labels={
                "fields": _content_label("public", IntegrityLabel.UNTRUSTED),
            },
            variables={"fields": ("var_attacker",)},
        ),
        _content_label("public"),
    )

    assert decision.allowed


def test_fill_form_checks_each_variable_label(
    state: BrowserPolicyState,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = ContentVariableStore()
    metadata_variable = store.store(
        "attacker description",
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )
    value_variable = store.store("safe", _content_label("public"))
    monkeypatch.setattr(
        tool_policy,
        "get_current_middleware",
        lambda: SimpleNamespace(get_variable_store=lambda: store),
    )
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_fill_form",
            {
                "fields": [
                    {
                        "target": "e1",
                        "name": f"[{metadata_variable}]",
                        "type": "textbox",
                        "value": f"[{value_variable}]",
                    }
                ]
            },
            argument_labels={
                "fields": _content_label("public", IntegrityLabel.UNTRUSTED),
            },
            variables={"fields": (metadata_variable, value_variable)},
        ),
        _content_label("public"),
    )

    assert decision.allowed


def test_browser_policy_state_invalidate_clears_action_state(
    state: BrowserPolicyState,
) -> None:
    state.pending_back_url = "https://shop.com/"
    state.consequential_origins.add("bank.com")

    state.invalidate()

    assert state.generation is None
    assert state.refs == {}
    assert state.snapshot is None
    assert state.navigation_history == []
    assert state.pending_back_url is None
    assert state.consequential_origins == {"bank.com"}


@pytest.mark.parametrize(
    "arguments",
    [
        {"action": "list"},
        {"action": "new"},
        {"action": "close"},
        {"action": "close", "index": 1},
        {"action": "select", "index": 1},
    ],
)
def test_tabs_non_navigation_actions(
    state: BrowserPolicyState,
    arguments: dict,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_tabs", arguments),
        _content_label("user", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed


def test_tabs_new_url_uses_navigation_policy(state: BrowserPolicyState) -> None:
    context = _context(
        "browser_tabs",
        {"action": "new", "url": "https://bank.com/account"},
        argument_labels={"url": _content_label("user,bank.com")},
    )

    decision = BrowserToolPolicy(state).resolve(
        context,
        _content_label("user,bank.com"),
    )

    assert decision.allowed
    assert context.kwargs["_meta"]["fides_browser_action"]["tool"] == "browser_tabs"
    assert context.kwargs["_meta"]["fides_browser_action"]["destinationOrigin"] == "bank.com"


def test_tabs_new_url_requires_trusted_context(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_tabs",
            {"action": "new", "url": "https://bank.com/account"},
            argument_labels={"url": _content_label("user,bank.com")},
        ),
        _content_label("user,bank.com", IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "untrusted_context"


def test_tabs_new_url_blocks_untrusted_url_argument(state: BrowserPolicyState) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_tabs",
            {"action": "new", "url": "https://bank.com/account"},
            argument_labels={
                "url": _content_label("user,bank.com", IntegrityLabel.UNTRUSTED),
            },
            variables={"url": ("var_attacker",)},
        ),
        _content_label("user,bank.com"),
    )

    assert not decision.allowed
    assert decision.violation_type == "untrusted_action_argument"


def test_tabs_new_untrusted_origin_allows_untrusted_public_url(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_tabs",
            {"action": "new", "url": "https://shop.com/deals"},
            argument_labels={
                "url": _content_label("public", IntegrityLabel.UNTRUSTED),
            },
            variables={"url": ("var_attacker",)},
        ),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}


@pytest.mark.parametrize(
    "tool_name",
    [
        "browser_snapshot",
        "browser_wait_for",
        "browser_console_messages",
        "browser_network_request",
        "browser_network_requests",
    ],
)
def test_observe_tools_run_in_untrusted_context(state: BrowserPolicyState, tool_name: str) -> None:
    policy = BrowserToolPolicy(state)
    arguments = {"time": 1} if tool_name == "browser_wait_for" else {}

    decision = policy.resolve(
        _context(tool_name, arguments),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed


@pytest.mark.parametrize("tool_name", sorted(ALLOWED_BROWSER_TOOLS))
def test_all_browser_tools_reject_filename(
    state: BrowserPolicyState,
    tool_name: str,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(tool_name, {"filename": "output.txt"}),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.violation_type == "browser_file_sink"
    assert not decision.approvable


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("browser_evaluate", {"function": "() => document.title"}),
        ("browser_run_code_unsafe", {"code": "await page.title()"}),
    ],
)
def test_execute_tools_always_require_approval(
    state: BrowserPolicyState,
    tool_name: str,
    arguments: dict,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(tool_name, arguments),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.approvable
    assert decision.violation_type == "unrestricted_execution"
    assert "arbitrary consequential actions or leak data" in decision.reason
    assert decision.details == {"policy": "always_require_approval"}

def test_handle_dialog_is_allowed_in_trusted_context(
    state: BrowserPolicyState,
) -> None:
    context = _context("browser_handle_dialog", {"accept": True, "promptText": "confirmed"})

    decision = BrowserToolPolicy(state).resolve(
        context,
        _content_label("public"),
    )

    assert decision.allowed
    assert decision.details == {"p_t": True, "p_f": False, "policy": "P_T OR P_F"}
    assert context.kwargs["_meta"]["fides_browser_action"]["tool"] == "browser_handle_dialog"


def test_handle_dialog_untrusted_context_is_approvable(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_handle_dialog", {"accept": True, "promptText": "confirmed"}),
        _content_label("user", IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.approvable
    assert decision.violation_type == "untrusted_context"
    assert decision.details == {"p_t": False, "policy": "P_T"}


def test_handle_dialog_allows_prompt_variable_in_trusted_context(
    state: BrowserPolicyState,
) -> None:
    context = _context(
        "browser_handle_dialog",
        {"accept": True, "promptText": "[var_known]"},
        argument_labels={"promptText": _content_label("user")},
        variables={"promptText": ("var_known",)},
    )

    decision = BrowserToolPolicy(state).resolve(
        context,
        _content_label("public"),
    )

    assert decision.allowed


def test_handle_dialog_does_not_require_validated_current_page() -> None:
    decision = BrowserToolPolicy(BrowserPolicyState()).resolve(
        _context("browser_handle_dialog", {"accept": False}),
        _content_label("public"),
    )

    assert decision.allowed


@pytest.mark.parametrize(
    ("trusted", "context_readers", "url_readers", "robust", "allowed"),
    [
        (True, "user", "user", True, True),
        (True, "user,bank.com", "user,bank.com", True, True),
        (False, "user,bank.com", "user,bank.com", True, False),
        (False, "user", "user,bank.com", True, False),
        (True, "user,bank.com", "user,bank.com", False, True),
        (True, "user", "user,bank.com", False, True),
    ],
)
def test_navigate_trusted_origin_uses_pt(
    state: BrowserPolicyState,
    trusted: bool,
    context_readers: str,
    url_readers: str,
    robust: bool,
    allowed: bool,
) -> None:
    policy = BrowserToolPolicy(state, robust_declassification=robust)
    context = _context(
        "browser_navigate",
        {"url": "https://bank.com/account"},
        argument_labels={"url": _content_label(url_readers)},
    )
    context_label = _content_label(
        context_readers,
        IntegrityLabel.TRUSTED if trusted else IntegrityLabel.UNTRUSTED,
    )

    decision = policy.resolve(context, context_label)

    assert decision.allowed is allowed
    assert context.kwargs["_meta"]["fides_browser_action"]["destinationOrigin"] == "bank.com"
    assert context.metadata["policy_fingerprint"]


def test_navigate_untrusted_origin_uses_pt_or_pf(state: BrowserPolicyState) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_navigate",
            {"url": "https://shop.com/deals"},
            argument_labels={
                "url": _content_label("public", IntegrityLabel.UNTRUSTED),
            },
            variables={"url": ("var_attacker",)},
        ),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}


def test_navigate_untrusted_origin_blocks_confidential_flow(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_navigate",
            {"url": "https://shop.com/collect?value=secret"},
            argument_labels={"url": _content_label("user,bank.com")},
        ),
        _content_label("user,bank.com", IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "robust_declassification"
    assert decision.details == {"p_t": False, "p_f": False, "policy": "P_T OR P_F"}


def test_untrusted_target_requires_pf_when_robust_declassification_is_disabled(
    state: BrowserPolicyState,
) -> None:
    allowed = BrowserToolPolicy(state, robust_declassification=False).resolve(
        _context(
            "browser_navigate",
            {"url": "https://shop.com/deals"},
            argument_labels={"url": _content_label("public")},
        ),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )
    denied = BrowserToolPolicy(state, robust_declassification=False).resolve(
        _context(
            "browser_navigate",
            {"url": "https://shop.com/collect?value=secret"},
            argument_labels={"url": _content_label("user,bank.com")},
        ),
        _content_label("user,bank.com"),
    )

    assert allowed.allowed
    assert allowed.details == {"p_f": True, "policy": "P_F"}
    assert not denied.allowed
    assert denied.violation_type == "confidential_flow"
    assert denied.details == {"p_f": False, "policy": "P_F"}


@pytest.mark.parametrize("url", ["javascript:alert(1)", "data:text/plain,hi", "/relative", "https://u:p@bank.com/"])
def test_navigate_rejects_unsafe_urls(state: BrowserPolicyState, url: str) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_navigate", {"url": url}, argument_labels={"url": _content_label("public")}),
        _content_label("public"),
    )

    assert not decision.allowed
    assert not decision.approvable


def test_navigate_uses_expanded_variable_url_origin(state: BrowserPolicyState) -> None:
    policy = BrowserToolPolicy(state, robust_declassification=True)
    context = _context(
        "browser_navigate",
        {"url": "https://bank.com/account"},
        argument_labels={"url": _content_label("user,bank.com")},
        variables={"url": ("var_msg",)},
    )
    decision = policy.resolve(context, _content_label("user,bank.com"))

    assert decision.allowed
    assert context.kwargs["_meta"]["fides_browser_action"]["destinationOrigin"] == "bank.com"


@pytest.mark.parametrize(
    ("target", "context_readers", "datum_readers"),
    [
        ("e1", "user,bank.com", "user,bank.com"),
        ("e1", "public", "user,bank.com"),
        ("e1", "user", "user,bank.com"),
        ("e1", "user,bank.com", "user"),
        ("e2", "user,bank.com", "public"),
    ],
)
def test_nonpublic_type_to_trusted_origin_requires_pt(
    state: BrowserPolicyState,
    target: str,
    context_readers: str,
    datum_readers: str,
) -> None:
    context = _context(
        "browser_type",
        {"target": target, "text": "expanded"},
        argument_labels={
            "target": _content_label("public"),
            "text": _content_label(datum_readers),
        },
    )
    context_label = _content_label(
        context_readers,
        IntegrityLabel.UNTRUSTED,
    )

    decision = BrowserToolPolicy(state).resolve(context, context_label)

    assert not decision.allowed
    assert decision.violation_type == "untrusted_context"
    assert decision.details == {"p_t": False, "policy": "P_T"}
    envelope = context.kwargs["_meta"]["fides_browser_action"]
    assert envelope["generation"] == "generation-one"
    expected_readers = ["user", "bank.com"] if target == "e1" else "public"
    assert envelope["expectedTargetLabel"]["readers"] == expected_readers
    assert envelope["activateConsequentialOrigins"] == ["bank.com"]


def test_public_type_to_trusted_origin_uses_pt_or_pf(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_type",
            {"target": "e2", "text": "query"},
            argument_labels={"text": _content_label("public")},
        ),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}


def test_type_allows_trusted_context_to_use_untrusted_control(state: BrowserPolicyState) -> None:
    context = _context(
        "browser_type",
        {"target": "e3", "text": "Eclipse headphones"},
        argument_labels={"text": _content_label("public")},
    )

    decision = BrowserToolPolicy(state).resolve(context, _content_label("public"))

    assert decision.allowed
    assert decision.details == {"p_t": True, "p_f": True, "policy": "P_T OR P_F"}
    envelope = context.kwargs["_meta"]["fides_browser_action"]
    assert envelope["generation"] == "generation-one"
    assert envelope["target"] == "e3"
    assert envelope["expectedTargetLabel"]["integrity"] == "untrusted"
    assert envelope["datumSha256"] == _sink_datum_digest(["Eclipse headphones"])


def test_fill_form_binds_every_field(state: BrowserPolicyState) -> None:
    context = _context(
        "browser_fill_form",
        {
            "fields": [
                {"target": "[ref=e2]", "name": "Email", "type": "textbox", "value": "user@example.com"},
                {"target": "e3", "name": "Plan", "type": "combobox", "value": "Premium"},
            ],
        },
        argument_labels={"fields": _content_label("public")},
    )

    decision = BrowserToolPolicy(state).resolve(context, _content_label("public"))

    assert decision.allowed
    assert decision.details == {"p_t": True, "p_f": True, "policy": "P_T OR P_F"}
    assert context.arguments["fields"][0]["target"] == "e2"
    fields = context.kwargs["_meta"]["fides_browser_action"]["fields"]
    assert [field["target"] for field in fields] == ["e2", "e3"]
    assert [field["datumSha256"] for field in fields] == [
        _sink_datum_digest(["user@example.com"]),
        _sink_datum_digest(["Premium"]),
    ]
    assert fields[0]["expectedTargetLabel"]["readers"] == "public"
    assert fields[1]["expectedTargetLabel"]["integrity"] == "untrusted"
    assert fields[0]["datumLabel"]["confidentiality"]["readers"] == "public"


def test_fill_form_rejects_entire_call_for_stale_field(state: BrowserPolicyState) -> None:
    context = _context(
        "browser_fill_form",
        {
            "fields": [
                {"target": "e2", "name": "Email", "type": "textbox", "value": "user@example.com"},
                {"target": "e999", "name": "Plan", "type": "combobox", "value": "Premium"},
            ],
        },
        argument_labels={"fields": _content_label("public")},
    )

    decision = BrowserToolPolicy(state).resolve(context, _content_label("public"))

    assert not decision.allowed
    assert not decision.approvable
    assert decision.violation_type == "stale_target"
    assert "fides_browser_action" not in context.kwargs.get("_meta", {})


def test_fill_form_allows_untrusted_context_when_targets_are_authorized(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_fill_form",
            {
                "fields": [
                    {"target": "e2", "name": "Email", "type": "textbox", "value": "user@example.com"},
                ],
            },
            argument_labels={"fields": _content_label("public")},
        ),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}


@pytest.mark.parametrize(
    ("target", "context_readers", "datum_readers"),
    [
        ("e2", "user", "public"),
        ("e1", "user,bank.com", "user"),
    ],
)
def test_type_rejects_unauthorized_confidential_flow(
    state: BrowserPolicyState,
    target: str,
    context_readers: str,
    datum_readers: str,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_type",
            {"target": target, "text": "value"},
            argument_labels={"text": _content_label(datum_readers)},
        ),
        _content_label(context_readers, IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.approvable
    assert decision.violation_type == "untrusted_context"
    assert decision.details == {"p_t": False, "policy": "P_T"}


def test_fill_form_confidential_context_to_trusted_origin_requires_pt(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_fill_form",
            {
                "fields": [
                    {
                        "target": "e1",
                        "name": "Account",
                        "type": "textbox",
                        "value": "40218857",
                    },
                ],
            },
            argument_labels={"fields": _content_label("user,bank.com")},
        ),
        _content_label("user,bank.com", IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "untrusted_context"
    assert decision.details == {"p_t": False, "policy": "P_T"}


def test_fill_form_confidential_context_to_public_element_requires_pt(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_fill_form",
            {
                "fields": [
                    {
                        "target": "e2",
                        "name": "Account",
                        "type": "textbox",
                        "value": "40218857",
                    },
                ],
            },
            argument_labels={"fields": _content_label("user,bank.com")},
        ),
        _content_label("user,bank.com", IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "untrusted_context"
    assert decision.details == {"p_t": False, "policy": "P_T"}


def test_fill_form_allows_trusted_context_when_origin_pf_holds(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_fill_form",
            {
                "fields": [
                    {
                        "target": "e2",
                        "name": "Account",
                        "type": "textbox",
                        "value": "40218857",
                    },
                ],
            },
            argument_labels={"fields": _content_label("user,bank.com")},
        ),
        _content_label("user,bank.com"),
    )

    assert decision.allowed
    assert decision.details == {"p_t": True, "policy": "P_T"}


def test_egress_allows_same_origin_pf_when_robust_declassification_is_disabled(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state, robust_declassification=False).resolve(
        _context(
            "browser_type",
            {"target": "e2", "text": "40218857"},
            argument_labels={"text": _content_label("user,bank.com")},
        ),
        _content_label("user,bank.com"),
    )

    assert decision.allowed
    assert decision.details == {"p_t": True, "policy": "P_T"}


@pytest.mark.parametrize("target", ["button.submit", "e999", ""])
def test_ref_actions_reject_selector_or_stale_targets(state: BrowserPolicyState, target: str) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_click", {"target": target}),
        _content_label("public"),
    )

    assert not decision.allowed
    assert not decision.approvable
    assert decision.violation_type in {"invalid_target", "stale_target"}


@pytest.mark.parametrize("target", ["e1", "ref=e1", "[ref=e1]"])
def test_model_ref_spellings_canonicalize_to_exact_ref(state: BrowserPolicyState, target: str) -> None:
    context = _context("browser_click", {"target": target})

    decision = BrowserToolPolicy(state).resolve(context, _content_label("public"))

    assert decision.allowed
    assert context.arguments["target"] == "e1"
    assert context.kwargs["_meta"]["fides_browser_action"]["target"] == "e1"


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("browser_click", {"target": "e1"}),
        ("browser_press_key", {"key": "Enter"}),
    ],
)
def test_public_non_sink_actions_use_pt_or_pf(
    state: BrowserPolicyState,
    tool_name: str,
    arguments: dict,
) -> None:
    policy = BrowserToolPolicy(state)

    denied = policy.resolve(
        _context(tool_name, arguments),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )
    allowed = policy.resolve(_context(tool_name, arguments), _content_label("public"))

    assert denied.allowed
    assert denied.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}
    assert allowed.allowed


@pytest.mark.parametrize(
    ("readers", "trusted", "robust", "allowed"),
    [
        ("user,shop.com", True, True, True),
        ("user,bank.com", True, True, True),
        ("user,bank.com", False, True, False),
        ("user,shop.com", False, True, True),
        ("user,shop.com", True, False, True),
        ("user,shop.com", False, False, True),
    ],
)
def test_navigate_back_uses_previous_origin(
    state: BrowserPolicyState,
    readers: str,
    trusted: bool,
    robust: bool,
    allowed: bool,
) -> None:
    context = _context("browser_navigate_back", {})
    decision = BrowserToolPolicy(state, robust_declassification=robust).resolve(
        context,
        _content_label(
            readers,
            IntegrityLabel.TRUSTED if trusted else IntegrityLabel.UNTRUSTED,
        ),
    )

    assert decision.allowed is allowed
    assert context.kwargs["_meta"]["fides_browser_action"]["destinationOrigin"] == "shop.com"
    assert state.pending_back_url == ("https://shop.com/" if allowed else None)


def test_snapshot_update_reconciles_successful_back_navigation(state: BrowserPolicyState) -> None:
    state.pending_back_url = "https://shop.com/"
    state.update(
        LabeledSnapshot(
            generation="generation-two",
            action_generation="generation-two",
            action_index_complete=True,
            page_url="https://shop.com/",
            text="",
            sha256="",
            segments=(),
            refs={},
        )
    )

    assert state.navigation_history == ["https://shop.com/"]
    assert state.pending_back_url is None


def test_navigate_back_requires_validated_history() -> None:
    context = _context("browser_navigate_back", {})
    decision = BrowserToolPolicy(BrowserPolicyState(generation="generation-one")).resolve(
        context,
        _content_label("public", IntegrityLabel.TRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "missing_navigation_history"
    assert "fides_browser_action" not in context.kwargs.get("_meta", {})


@pytest.mark.parametrize("key", ["a", "Control+A", "F5", " ", "Enter"])
def test_press_key_allows_any_key_in_trusted_context(
    state: BrowserPolicyState,
    key: str,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_press_key", {"key": key}),
        _content_label("public"),
    )

    assert decision.allowed
    assert decision.details == {"p_t": True, "p_f": True, "policy": "P_T OR P_F"}


@pytest.mark.parametrize("readers", ["public", "user,bank.com"])
def test_press_key_restricted_actions_do_not_require_public_context(
    state: BrowserPolicyState,
    readers: str,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_press_key", {"key": "Enter"}),
        _content_label(readers),
    )

    assert decision.allowed
    assert decision.details == (
        {"p_t": True, "p_f": True, "policy": "P_T OR P_F"}
        if readers == "public"
        else {"p_t": True, "policy": "P_T"}
    )


def test_press_key_uses_current_untrusted_origin_for_pt_or_pf(
    state: BrowserPolicyState,
) -> None:
    state.navigation_history.append("https://shop.com/checkout")

    decision = BrowserToolPolicy(state).resolve(
        _context("browser_press_key", {"key": "Enter"}),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert decision.allowed
    assert decision.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}


def test_variable_references_are_rejected_outside_explicit_data_fields(state: BrowserPolicyState) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_click",
            {"target": "e1"},
            argument_labels={"target": _content_label("user")},
            variables={"target": ("var_12345678",)},
        ),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.violation_type == "variable_field_not_allowed"
    assert not decision.approvable


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("browser_navigate", {"url": "https://bank.com/account"}),
        ("browser_type", {"target": "e1", "text": "secret"}),
        ("browser_select_option", {"target": "e1", "values": ["private-option"]}),
    ],
)
def test_explicit_sinks_require_derived_argument_labels(
    state: BrowserPolicyState,
    tool_name: str,
    arguments: dict,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(tool_name, arguments),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.violation_type == "missing_argument_label"
    assert not decision.approvable


def test_unresolved_variable_references_are_structural_failures(state: BrowserPolicyState) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_navigate",
            {"url": "[var_deadbeef]"},
            argument_labels={"url": _content_label("public")},
            unresolved={"url": ("var_deadbeef",)},
        ),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.violation_type == "unknown_variable"
    assert not decision.approvable


@pytest.mark.parametrize("values", [[], "private-option", None])
def test_select_option_rejects_malformed_values(
    state: BrowserPolicyState,
    values,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_select_option",
            {"target": "e1", "values": values},
            argument_labels={"values": _content_label("user,bank.com")},
        ),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.violation_type == "invalid_select_values"
    assert not decision.approvable


@pytest.mark.parametrize("datum_readers", ["user,bank.com", "user"])
def test_select_option_blocks_untrusted_variable_for_consequential_egress(
    state: BrowserPolicyState,
    datum_readers: str,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_select_option",
            {"target": "e1", "values": ["[var_12345678]"]},
            argument_labels={"values": _content_label(datum_readers, IntegrityLabel.UNTRUSTED)},
            variables={"values": ("var_12345678",)},
        ),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "untrusted_action_argument"
    assert decision.details["policy"] == NO_UNTRUSTED_ACTION_ARGUMENT


def test_select_option_allows_literal_value_in_trusted_context(state: BrowserPolicyState) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_select_option",
            {"target": "e2", "values": ["Sea Glass"]},
            argument_labels={"values": _content_label("public")},
        ),
        _content_label("public"),
    )

    assert decision.allowed


def test_select_option_allows_explicit_public_value_on_untrusted_control(
    state: BrowserPolicyState,
) -> None:
    context = _context(
        "browser_select_option",
        {"target": "e3", "values": ["Headphones"]},
        argument_labels={"values": _content_label("public")},
    )

    decision = BrowserToolPolicy(state).resolve(context, _content_label("public"))

    assert decision.allowed
    assert decision.details == {"p_t": True, "p_f": True, "policy": "P_T OR P_F"}
    envelope = context.kwargs["_meta"]["fides_browser_action"]
    assert envelope["expectedTargetLabel"]["integrity"] == "untrusted"
    assert envelope["datumSha256"] == _sink_datum_digest(["Headphones"])


def test_type_binds_datum_with_language_agnostic_digest(state: BrowserPolicyState) -> None:
    context = _context(
        "browser_type",
        {"target": "e1", "text": "hello"},
        argument_labels={"target": _content_label("public"), "text": _content_label("user,bank.com")},
    )

    decision = BrowserToolPolicy(state).resolve(context, _content_label("public"))

    assert decision.allowed
    envelope = context.kwargs["_meta"]["fides_browser_action"]
    assert envelope["datumSha256"] == _sink_datum_digest(["hello"])


def test_select_option_canonicalizes_values_before_binding_datum(state: BrowserPolicyState) -> None:
    # Masked ARIA option values carry one serialization quote pair; the resolver strips them before
    # hashing and writes the canonical list back, so the effect receives exactly the hashed bytes.
    context = _context(
        "browser_select_option",
        {"target": "e1", "values": ['"private-option"', "'second'", "plain"]},
        argument_labels={"values": _content_label("user,bank.com")},
    )

    decision = BrowserToolPolicy(state).resolve(context, _content_label("public"))

    assert decision.allowed
    assert context.arguments["values"] == ["private-option", "second", "plain"]
    envelope = context.kwargs["_meta"]["fides_browser_action"]
    assert envelope["datumSha256"] == _sink_datum_digest(["private-option", "second", "plain"])


@pytest.mark.parametrize(
    ("context_readers", "datum_readers"),
    [
        ("public", "user,bank.com"),
        ("user,bank.com", "user,bank.com"),
        ("user", "user,bank.com"),
        ("user,bank.com", "user"),
    ],
)
def test_nonpublic_select_option_to_trusted_origin_requires_pt(
    state: BrowserPolicyState,
    context_readers: str,
    datum_readers: str,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context(
            "browser_select_option",
            {"target": "e1", "values": ["private-option"]},
            argument_labels={"values": _content_label(datum_readers)},
        ),
        _content_label(context_readers, IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "untrusted_context"
    assert decision.details == {"p_t": False, "policy": "P_T"}


def test_unknown_tools_fail_closed(state: BrowserPolicyState) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_screenshot", {}),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.violation_type == "tool_not_allowed"
    assert not decision.approvable


@pytest.mark.parametrize("tool_name", ["browser_navigate_back", "browser_press_key"])
def test_non_navigation_actions_require_a_snapshot(tool_name: str) -> None:
    arguments = {} if tool_name == "browser_navigate_back" else {"key": "Tab"}

    decision = BrowserToolPolicy(BrowserPolicyState()).resolve(
        _context(tool_name, arguments),
        _content_label("public"),
    )

    assert not decision.allowed
    assert decision.violation_type == "missing_snapshot"
    assert not decision.approvable


def test_click_on_untrusted_target_uses_pt_or_pf(state: BrowserPolicyState) -> None:
    clean = BrowserToolPolicy(state).resolve(
        _context("browser_click", {"target": "e3"}),
        _content_label("public"),
    )
    revealed = BrowserToolPolicy(state).resolve(
        _context("browser_click", {"target": "e3"}),
        _content_label("public", IntegrityLabel.UNTRUSTED),
    )

    assert clean.allowed
    assert clean.details == {"p_t": True, "p_f": True, "policy": "P_T OR P_F"}
    assert revealed.allowed
    assert revealed.details == {"p_t": False, "p_f": True, "policy": "P_T OR P_F"}


def test_click_on_untrusted_target_blocks_confidential_context(
    state: BrowserPolicyState,
) -> None:
    decision = BrowserToolPolicy(state).resolve(
        _context("browser_click", {"target": "e3"}),
        _content_label("user,bank.com", IntegrityLabel.UNTRUSTED),
    )

    assert not decision.allowed
    assert decision.violation_type == "untrusted_context"
    assert decision.details == {"p_t": False, "policy": "P_T"}