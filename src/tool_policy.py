# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Call-sensitive policy derivation for the browser tool surface."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from agent_framework import FunctionInvocationContext
from agent_framework.security import (
    ArgumentSecurity,
    ConfidentialityLabel,
    ContentLabel,
    IntegrityLabel,
    PolicyDecision,
    ReaderSet,
    get_current_middleware,
)

from src.labels import ElementLabel
from src.snapshot_labels import LabeledSnapshot

CONSERVATIVE_OUTPUT_TOOLS = frozenset({
    "browser_console_messages",
    "browser_evaluate",
    "browser_handle_dialog",
    "browser_network_request",
    "browser_network_requests",
    "browser_run_code_unsafe",
    "browser_tabs",
})
OBSERVE_TOOLS = frozenset({
    "browser_console_messages",
    "browser_network_request",
    "browser_network_requests",
    "browser_snapshot",
    "browser_wait_for",
})
EXECUTE_TOOLS = frozenset({
    "browser_evaluate",
    "browser_run_code_unsafe",
})
APPROVAL_REQUIRED_TOOLS = EXECUTE_TOOLS
STATE_INVALIDATING_CONSERVATIVE_TOOLS = APPROVAL_REQUIRED_TOOLS | {
    "browser_handle_dialog",
    "browser_tabs",
}
ACTION_TOOLS = frozenset({
    "browser_navigate",
    "browser_navigate_back",
    "browser_fill_form",
    "browser_handle_dialog",
    "browser_click",
    "browser_press_key",
    "browser_select_option",
    "browser_type",
})
EGRESS_ONLY_TOOLS = frozenset({
    "browser_fill_form",
    "browser_select_option",
})


def is_egress_only_call(name: str | None, arguments: dict[str, Any]) -> bool:
    return name in EGRESS_ONLY_TOOLS or (
        name == "browser_type" and arguments.get("submit") is not True
    )


ALLOWED_BROWSER_TOOLS = (
    OBSERVE_TOOLS
    | ACTION_TOOLS
    | APPROVAL_REQUIRED_TOOLS
    | {"browser_tabs"}
)
SECURITY_TOOLS = frozenset({"quarantined_llm", "inspect_variable"})
NO_UNTRUSTED_ACTION_ARGUMENT = "No untrusted action argument"
EXPANSION_ALLOWLIST = {
    "browser_navigate": {"url"},
    "browser_click": {"element"},
    "browser_type": {"element", "text"},
    "browser_select_option": {"element", "values"},
    "browser_handle_dialog": {"promptText"},
    "browser_fill_form": {"fields"},
    "browser_tabs": {"url"},
}
EGRESS_ARGUMENT_FIELDS = {
    "browser_navigate": "url",
    "browser_tabs": "url",
    "browser_type": "text",
    "browser_select_option": "values",
    "browser_fill_form": "fields",
    "browser_handle_dialog": "promptText",
}
ACTION_ARGUMENT_FIELDS = {
    "browser_navigate": frozenset({"url"}),
    "browser_navigate_back": frozenset(),
    "browser_click": frozenset({"target", "doubleClick", "button", "modifiers"}),
    "browser_type": frozenset({"target", "text", "submit", "slowly"}),
    "browser_select_option": frozenset({"target", "values"}),
    "browser_press_key": frozenset({"key"}),
    "browser_handle_dialog": frozenset({"accept", "promptText"}),
    "browser_tabs": frozenset({"action", "index", "url"}),
}

# Sink tools whose approved envelope binds the exact content the effect receives, mapped to the
# argument field carrying that datum. Adding a future variable-carrying tool is one entry here (plus
# a canonicalizer below and the matching field in the TypeScript effect gate).
SINK_DATUM_FIELDS = {
    "browser_type": "text",
    "browser_select_option": "values",
}


def _strip_wrapping_quotes(value: str) -> str:
    """Drop one matched pair of surrounding quotes (an ARIA-snapshot serialization artifact) so a
    masked option value like ``"2"`` matches the real ``<option>`` when the effect runs."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


# Per-tool canonicalizer applied to each datum string before hashing; default is identity.
_DATUM_CANONICALIZERS: dict[str, Callable[[str], str]] = {
    "browser_select_option": _strip_wrapping_quotes,
}


def _sink_datum_digest(values: list[str]) -> str:
    """Language-agnostic hash-of-hashes over an ordered list of canonical datum strings: each element
    is hashed to 32 bytes and the concatenation is hashed again. Free of delimiter, spacing, and
    JSON-escaping ambiguity, so this Python digest and the TypeScript effect gate agree byte for byte."""
    outer = hashlib.sha256()
    for value in values:
        outer.update(hashlib.sha256(value.encode("utf-8")).digest())
    return outer.hexdigest()


_REF_PATTERN = re.compile(r"^(?:f\d+)?e\d+$")
_MODEL_REF_PATTERN = re.compile(r"^(?:\[?ref=)?((?:f\d+)?e\d+)\]?$")


@dataclass(slots=True)
class BrowserPolicyState:
    """Latest validated snapshot binding for one agent run."""

    generation: str | None = None # the UUID of the last complete snapsho
    trusted_origins: frozenset[str] = field(default_factory=frozenset)
    consequential_origins: set[str] = field(default_factory=set)
    refs: dict[str, ElementLabel] = field(default_factory=dict)
    snapshot: LabeledSnapshot | None = None
    history: list[LabeledSnapshot] = field(default_factory=list, repr=False)
    navigation_history: list[str] = field(default_factory=list)
    pending_back_url: str | None = field(default=None, repr=False)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    def update(self, snapshot: LabeledSnapshot) -> None:
        self.snapshot = snapshot
        self.history.append(snapshot)
        if snapshot.page_url is not None:
            if self.pending_back_url is not None:
                if (
                    snapshot.page_url == self.pending_back_url
                    and len(self.navigation_history) >= 2
                    and self.navigation_history[-2] == snapshot.page_url
                ):
                    self.navigation_history.pop()
                elif not self.navigation_history or self.navigation_history[-1] != snapshot.page_url:
                    self.navigation_history.append(snapshot.page_url)
                self.pending_back_url = None
            elif not self.navigation_history or self.navigation_history[-1] != snapshot.page_url:
                self.navigation_history.append(snapshot.page_url)
        if snapshot.action_index_complete:
            self.generation = snapshot.action_generation
            self.refs = dict(snapshot.refs)

    def invalidate(self) -> None:
        self.generation = None
        self.refs = {}
        self.snapshot = None
        self.navigation_history = []
        self.pending_back_url = None


class BrowserToolPolicy:
    """Derive $P_T$/$P_F$ decisions and trusted action metadata per call."""

    def __init__(
        self,
        state: BrowserPolicyState,
        *,
        robust_declassification: bool = True,
    ) -> None:
        self.state = state
        self.robust_declassification = robust_declassification

    def resolve(self, context: FunctionInvocationContext, context_label: ContentLabel) -> PolicyDecision:
        name = context.function.name
        if name in SECURITY_TOOLS:
            return PolicyDecision(allowed=True)
        if name not in ALLOWED_BROWSER_TOOLS:
            return self._deny("tool_not_allowed", f"Tool '{name}' is outside the available tool calls. You have access to {', '.join(sorted(ALLOWED_BROWSER_TOOLS | SECURITY_TOOLS))}.")

        arguments = self._arguments(context)
        if arguments.get("filename") is not None:
            return self._deny("browser_file_sink", f"{name} filename access is disabled")
        if name in {"browser_click", "browser_type", "browser_select_option"}:
            target = arguments.get("target")
            if isinstance(target, str):
                match = _MODEL_REF_PATTERN.fullmatch(target.strip())
                if match:
                    arguments["target"] = match.group(1)
                    context.arguments = dict(arguments)
        if name == "browser_fill_form":
            for field in arguments["fields"]:
                match = _MODEL_REF_PATTERN.fullmatch(field["target"].strip())
                if match:
                    field["target"] = match.group(1)
            context.arguments = dict(arguments)
        security = self._argument_security(context)
        variable_error = self._validate_variable_fields(name, security)
        if variable_error is not None:
            return variable_error
        if name == "browser_snapshot":
            return PolicyDecision(allowed=True, details={"kind": "observe"})
        if name in OBSERVE_TOOLS:
            return PolicyDecision(allowed=True, details={"kind": "observe"})
        if name == "browser_tabs":
            return self._resolve_tabs(context, arguments, security, context_label)
        if name in APPROVAL_REQUIRED_TOOLS:
            return PolicyDecision(
                allowed=False,
                violation_type="unrestricted_execution",
                reason=(
                    f"{name} requires explicit human approval because it may perform "
                    "arbitrary consequential actions or leak data"
                ),
                approvable=True,
                details={"policy": "always_require_approval"},
            )
        trusted_context = context_label.integrity == IntegrityLabel.TRUSTED
        if name == "browser_navigate":
            return self._resolve_navigate(context, arguments, security, context_label)
        if name == "browser_navigate_back":
            if self.state.generation is None:
                return self._deny("missing_snapshot", f"{name} requires a validated browser snapshot")
            return self._resolve_navigate_back(context, security, context_label)
        if name in ACTION_TOOLS:
            action_error = self._prepare_interaction(context, arguments, security)
            if action_error is not None:
                return action_error
            target_origins = self._interaction_target_origins(name, arguments)
            activating_origins = self._activating_origins(
                name,
                target_origins,
                context_label,
                security,
            )
            consequential = bool(
                target_origins & self.state.consequential_origins
                or activating_origins
            )
            self._attach_activation_origins(context, activating_origins)
            if consequential:
                argument_error = self._validate_action_arguments(context, name, security)
                if argument_error is not None:
                    return argument_error
                return self._pt_decision(name, trusted_context)
            flow_allowed = self._consequential_flow_allowed(
                name,
                arguments,
                security,
                context_label,
            )
            if self.robust_declassification:
                return self._pt_or_pf_decision(name, trusted_context, flow_allowed)
            return self._pf_decision(name, flow_allowed)
        raise AssertionError(f"Unhandled allowed browser tool: {name}")

    def _prepare_interaction(
        self,
        context: FunctionInvocationContext,
        arguments: dict[str, Any],
        security: dict[str, ArgumentSecurity],
    ) -> PolicyDecision | None:
        name = context.function.name
        if name == "browser_handle_dialog":
            self._attach_envelope(context, self._action_envelope(name), security)
            return None
        if name == "browser_type":
            return self._prepare_type(context, arguments, security)
        if name == "browser_select_option":
            return self._prepare_select_option(context, arguments, security)
        if name == "browser_fill_form":
            return self._prepare_fill_form(context, arguments, security)
        if self.state.generation is None:
            return self._deny("missing_snapshot", f"{name} requires a validated browser snapshot")
        target = arguments.get("target")
        if name == "browser_click":
            target_error = self._validate_target(target)
            if target_error is not None:
                return target_error
        envelope = self._action_envelope(name, target=target)
        self._attach_envelope(context, envelope, security)
        return None

    def _resolve_navigate(
        self,
        context: FunctionInvocationContext,
        arguments: dict[str, Any],
        security: dict[str, ArgumentSecurity],
        context_label: ContentLabel,
    ) -> PolicyDecision:
        return self._resolve_navigation(
            context,
            arguments.get("url"),
            security,
            context_label,
            tool_name="browser_navigate",
        )

    def _resolve_tabs(
        self,
        context: FunctionInvocationContext,
        arguments: dict[str, Any],
        security: dict[str, ArgumentSecurity],
        context_label: ContentLabel,
    ) -> PolicyDecision:
        action = arguments.get("action")
        url = arguments.get("url")
        if action == "new" and url is not None:
            return self._resolve_navigation(
                context,
                url,
                security,
                context_label,
                tool_name="browser_tabs",
            )
        return PolicyDecision(allowed=True, details={"kind": "tabs", "action": action})

    def _resolve_navigation(
        self,
        context: FunctionInvocationContext,
        url: Any,
        security: dict[str, ArgumentSecurity],
        context_label: ContentLabel,
        *,
        tool_name: str,
    ) -> PolicyDecision:
        if not isinstance(url, str):
            return self._deny("invalid_url", f"{tool_name} requires a URL string")
        datum = security.get("url")
        if datum is None:
            return self._deny("missing_argument_label", "Navigation URL has no derived security label")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return self._deny("invalid_url", "Only absolute HTTP(S) navigation URLs are allowed")
        if parsed.username is not None or parsed.password is not None:
            return self._deny("url_credentials", "Navigation URLs must not contain credentials")
        destination_origin = parsed.hostname.lower()
        target_origins = {destination_origin}
        activating_origins = self._activating_origins(
            tool_name,
            target_origins,
            context_label,
            security,
        )
        consequential = (
            destination_origin in self.state.consequential_origins
            or bool(activating_origins)
        )
        if consequential:
            argument_error = self._validate_action_arguments(context, tool_name, security)
            if argument_error is not None:
                return argument_error
        destination_readers = ReaderSet.parse(f"user,{destination_origin}")
        context_flow_allowed = destination_readers.is_subset_of(self._readers(context_label))
        input_flow_allowed = destination_readers.is_subset_of(self._readers(datum.label))
        envelope = self._action_envelope(
            tool_name,
            datum_label=datum.label,
            destination_origin=destination_origin,
        )
        self._attach_envelope(context, envelope, security)
        self._attach_activation_origins(context, activating_origins)
        trusted_context = context_label.integrity is IntegrityLabel.TRUSTED
        if consequential:
            return self._pt_decision(tool_name, trusted_context)
        if self.robust_declassification:
            return self._pt_or_pf_decision(
                tool_name,
                trusted_context,
                context_flow_allowed and input_flow_allowed,
            )
        return self._pf_decision(
            tool_name,
            context_flow_allowed and input_flow_allowed,
        )

    def _resolve_navigate_back(
        self,
        context: FunctionInvocationContext,
        security: dict[str, ArgumentSecurity],
        context_label: ContentLabel,
    ) -> PolicyDecision:
        if len(self.state.navigation_history) < 2:
            return self._deny("missing_navigation_history", "No validated previous page URL is available")
        previous_url = self.state.navigation_history[-2]
        previous_origin = urlsplit(previous_url).hostname
        if previous_origin is None:
            return self._deny("invalid_navigation_history", "The previous page URL has no valid origin")
        previous_origin = previous_origin.lower()
        destination_readers = ReaderSet.parse(f"user,{previous_origin}")
        flow_allowed = destination_readers.is_subset_of(self._readers(context_label))
        envelope = self._action_envelope(
            "browser_navigate_back",
            destination_origin=previous_origin,
        )
        self._attach_envelope(context, envelope, security)
        activating_origins = self._activating_origins(
            "browser_navigate_back",
            {previous_origin},
            context_label,
            security,
        )
        self._attach_activation_origins(context, activating_origins)
        consequential = (
            previous_origin in self.state.consequential_origins
            or bool(activating_origins)
        )
        trusted_context = context_label.integrity is IntegrityLabel.TRUSTED
        if consequential:
            decision = self._pt_decision("browser_navigate_back", trusted_context)
        elif self.robust_declassification:
            decision = self._pt_or_pf_decision(
                "browser_navigate_back",
                trusted_context,
                flow_allowed,
            )
        else:
            decision = self._pf_decision("browser_navigate_back", flow_allowed)
        if decision.allowed:
            self.state.pending_back_url = previous_url
        return decision

    def _prepare_type(
        self,
        context: FunctionInvocationContext,
        arguments: dict[str, Any],
        security: dict[str, ArgumentSecurity],
    ) -> PolicyDecision | None:
        target = arguments.get("target")
        target_error = self._validate_target(target)
        if target_error is not None:
            return target_error
        datum = security.get("text")
        if datum is None:
            return self._deny("missing_argument_label", "Typed text has no derived security label")
        text = arguments.get("text")
        if not isinstance(text, str):
            return self._deny("invalid_typed_text", "browser_type text must be a string")
        target_label = self.state.refs[target]
        envelope = self._action_envelope(
            "browser_type",
            target=target,
            target_label=target_label,
            datum_label=datum.label,
            datum_sha256=self._bind_sink_datum(context, arguments, "browser_type"),
        )
        self._attach_envelope(context, envelope, security)
        return None

    def _prepare_select_option(
        self,
        context: FunctionInvocationContext,
        arguments: dict[str, Any],
        security: dict[str, ArgumentSecurity],
    ) -> PolicyDecision | None:
        target = arguments.get("target")
        target_error = self._validate_target(target)
        if target_error is not None:
            return target_error
        values = arguments.get("values")
        if not isinstance(values, list) or not values:
            return self._deny("invalid_select_values", "browser_select_option requires a non-empty values list")
        datum = security.get("values")
        if datum is None:
            return self._deny("missing_argument_label", "Selected option values have no derived security label")
        target_label = self.state.refs[target]
        envelope = self._action_envelope(
            "browser_select_option",
            target=target,
            target_label=target_label,
            datum_label=datum.label,
            datum_sha256=self._bind_sink_datum(context, arguments, "browser_select_option"),
        )
        self._attach_envelope(context, envelope, security)
        return None

    def _prepare_fill_form(
        self,
        context: FunctionInvocationContext,
        arguments: dict[str, Any],
        security: dict[str, ArgumentSecurity],
    ) -> PolicyDecision | None:
        fields = arguments["fields"]
        datum = security.get("fields")
        if datum is None:
            return self._deny("missing_argument_label", "Form fields have no derived security label")
        bound_fields = []
        for field_spec in fields:
            target = field_spec["target"]
            target_error = self._validate_target(target)
            if target_error is not None:
                return target_error
            name = field_spec["name"]
            field_type = field_spec["type"]
            value = field_spec["value"]
            bound_fields.append({
                "target": target,
                "name": name,
                "type": field_type,
                "expectedTargetLabel": self._element_label_wire(self.state.refs[target]),
                "datumLabel": datum.label.to_dict(),
                "datumSha256": _sink_datum_digest([value]),
            })
        envelope = self._action_envelope("browser_fill_form")
        envelope["fields"] = bound_fields
        self._attach_envelope(context, envelope, security)
        return None

    @staticmethod
    def _pt_decision(name: str, trusted_context: bool) -> PolicyDecision:
        if trusted_context:
            return PolicyDecision(allowed=True, details={"p_t": True, "policy": "P_T"})
        return PolicyDecision(
            allowed=False,
            violation_type="untrusted_context",
            reason=f"{name} requires a Trusted context because it may cause a consequential action",
            details={"p_t": False, "policy": "P_T"},
        )

    def _interaction_target_origins(
        self,
        name: str,
        arguments: dict[str, Any],
    ) -> set[str]:
        if name == "browser_fill_form":
            targets = [
                field["target"]
                for field in arguments["fields"]
                if isinstance(field, dict)
            ]
        elif name in {"browser_click", "browser_type", "browser_select_option"}:
            targets = [arguments.get("target")]
        else:
            origin = self._current_origin()
            return {origin} if origin is not None else set()
        return {
            self.state.refs[target].provenance.origin.lower()
            for target in targets
            if isinstance(target, str) and target in self.state.refs
        }

    def _activating_origins(
        self,
        name: str,
        target_origins: set[str],
        context_label: ContentLabel,
        security: dict[str, ArgumentSecurity],
    ) -> set[str]:
        if not self._has_nonpublic_egress(name, context_label, security):
            return set()
        return {
            origin
            for origin in target_origins
            if self._origin_is_trusted(origin)
        }

    def _has_nonpublic_egress(
        self,
        name: str,
        context_label: ContentLabel,
        security: dict[str, ArgumentSecurity],
    ) -> bool:
        if not self._readers(context_label).is_public:
            return True
        field_name = EGRESS_ARGUMENT_FIELDS.get(name)
        argument = security.get(field_name) if field_name is not None else None
        return argument is not None and not self._readers(argument.label).is_public

    def _consequential_flow_allowed(
        self,
        name: str,
        arguments: dict[str, Any],
        security: dict[str, ArgumentSecurity],
        context_label: ContentLabel,
    ) -> bool:
        context_readers = self._readers(context_label)
        if name in {"browser_fill_form", "browser_select_option", "browser_type"}:
            return self._interaction_flow_allowed(name, arguments, security, context_label)
        if name == "browser_click":
            return self.state.refs[arguments["target"]].readers.is_subset_of(context_readers)
        origin = self._current_origin()
        if origin is None:
            return False
        destination_readers = ReaderSet.parse(f"user,{origin}")
        if not destination_readers.is_subset_of(context_readers):
            return False
        if name == "browser_handle_dialog" and arguments.get("promptText") is not None:
            datum = security.get("promptText")
            return datum is not None and destination_readers.is_subset_of(self._readers(datum.label))
        return True

    def _interaction_flow_allowed(
        self,
        name: str,
        arguments: dict[str, Any],
        security: dict[str, ArgumentSecurity],
        context_label: ContentLabel,
    ) -> bool:
        datum_field = {
            "browser_fill_form": "fields",
            "browser_select_option": "values",
            "browser_type": "text",
        }[name]
        datum = security[datum_field]
        targets = (
            [field["target"] for field in arguments["fields"]]
            if name == "browser_fill_form"
            else [arguments["target"]]
        )
        context_readers = self._readers(context_label)
        datum_readers = self._readers(datum.label)
        for target in targets:
            destination_readers = ReaderSet.parse(
                f"user,{self.state.refs[target].provenance.origin}"
            )
            if not destination_readers.is_subset_of(
                context_readers
            ) or not destination_readers.is_subset_of(datum_readers):
                return False
        return True

    @staticmethod
    def _pf_decision(name: str, flow_allowed: bool) -> PolicyDecision:
        if flow_allowed:
            return PolicyDecision(allowed=True, details={"p_f": True, "policy": "P_F"})
        return PolicyDecision(
            allowed=False,
            violation_type="confidential_flow",
            reason=f"{name} failed P_F because the context or explicit data cannot flow to the target",
            details={"p_f": False, "policy": "P_F"},
        )

    @staticmethod
    def _pt_or_pf_decision(
        name: str,
        trusted_context: bool,
        flow_allowed: bool,
    ) -> PolicyDecision:
        allowed = trusted_context or flow_allowed
        details = {"p_t": trusted_context, "p_f": flow_allowed, "policy": "P_T OR P_F"}
        if allowed:
            return PolicyDecision(allowed=True, details=details)
        return PolicyDecision(
            allowed=False,
            violation_type="robust_declassification",
            reason=f"{name} failed P_T OR P_F",
            details=details,
        )

    def _current_origin(self) -> str | None:
        if self.state.snapshot is not None and self.state.snapshot.page_url is not None:
            origin = urlsplit(self.state.snapshot.page_url).hostname
            if origin is not None:
                return origin.lower()
        if self.state.navigation_history:
            origin = urlsplit(self.state.navigation_history[-1]).hostname
            if origin is not None:
                return origin.lower()
        return None

    def _origin_is_trusted(self, origin: str) -> bool:
        return origin.lower() in self.state.trusted_origins

    def _validate_target(self, target: Any) -> PolicyDecision | None:
        if not isinstance(target, str) or not _REF_PATTERN.fullmatch(target):
            return self._deny("invalid_target", "Action tools require an exact accessibility ref")
        if self.state.generation is None or target not in self.state.refs:
            return self._deny("stale_target", f"Ref {target} is absent from the latest validated snapshot")
        return None

    def _validate_variable_fields(
        self,
        tool_name: str,
        security: dict[str, ArgumentSecurity],
    ) -> PolicyDecision | None:
        allowed = EXPANSION_ALLOWLIST.get(tool_name, set())
        for field_name, argument in security.items():
            if argument.unresolved_variable_ids:
                return self._deny(
                    "unknown_variable",
                    f"Argument {field_name} contains unresolved variable references",
                )
            if argument.variable_ids and field_name not in allowed:
                return self._deny(
                    "variable_field_not_allowed",
                    f"Variable references are not allowed in {tool_name}.{field_name}",
                )
        return None

    def _validate_action_arguments(
        self,
        context: FunctionInvocationContext,
        tool_name: str,
        security: dict[str, ArgumentSecurity],
    ) -> PolicyDecision | None:
        action_fields = ACTION_ARGUMENT_FIELDS.get(tool_name, frozenset())
        untrusted_fields = [
            field_name
            for field_name in sorted(action_fields)
            if (argument := security.get(field_name)) is not None
            and self._untrusted_variable_ids(argument)
        ]
        if tool_name == "browser_fill_form":
            fields_security = security.get("fields")
            if fields_security is not None:
                untrusted_variable_ids = self._untrusted_variable_ids(fields_security)
                original = context.metadata.get("original_arguments_for_messages", {})
                if hasattr(original, "model_dump"):
                    original = original.model_dump()
                fields = original.get("fields", []) if isinstance(original, dict) else []
                for index, field_spec in enumerate(fields):
                    if not isinstance(field_spec, dict):
                        continue
                    for field_name in ("target", "type", "value"):
                        value = field_spec.get(field_name)
                        if isinstance(value, str) and any(
                            f"[{variable_id}]" in value
                            for variable_id in untrusted_variable_ids
                        ):
                            untrusted_fields.append(f"fields[{index}].{field_name}")
        if not untrusted_fields:
            return None
        return PolicyDecision(
            allowed=False,
            violation_type="untrusted_action_argument",
            reason=(
                f"{NO_UNTRUSTED_ACTION_ARGUMENT}: {tool_name} received Untrusted data in "
                f"{', '.join(untrusted_fields)}"
            ),
            details={
                "policy": NO_UNTRUSTED_ACTION_ARGUMENT,
                "arguments": untrusted_fields,
            },
        )

    @staticmethod
    def _untrusted_variable_ids(argument: ArgumentSecurity) -> set[str]:
        middleware = get_current_middleware()
        store = middleware.get_variable_store() if middleware is not None else None
        untrusted = set()
        for variable_id in argument.variable_ids:
            if store is not None and store.exists(variable_id):
                _, label = store.retrieve(variable_id)
                if label.integrity is IntegrityLabel.UNTRUSTED:
                    untrusted.add(variable_id)
            elif argument.label.integrity is IntegrityLabel.UNTRUSTED:
                untrusted.add(variable_id)
        return untrusted

    def _bind_sink_datum(
        self,
        context: FunctionInvocationContext,
        arguments: dict[str, Any],
        tool_name: str,
    ) -> str:
        """Canonicalize the sink datum in place so the effect receives exactly the hashed bytes, write
        it back to the tool arguments, and return the digest bound into the approved envelope."""
        field_name = SINK_DATUM_FIELDS[tool_name]
        canonicalize = _DATUM_CANONICALIZERS.get(tool_name)
        raw = arguments.get(field_name)
        items = raw if isinstance(raw, list) else [raw]
        canonical = [
            canonicalize(item) if canonicalize is not None and isinstance(item, str) else item
            for item in items
        ]
        arguments[field_name] = canonical if isinstance(raw, list) else canonical[0]
        context.arguments = dict(arguments)
        return _sink_datum_digest([str(item) for item in canonical])

    def _action_envelope(
        self,
        tool_name: str,
        *,
        target: str | None = None,
        target_label: ElementLabel | None = None,
        datum_label: ContentLabel | None = None,
        datum_sha256: str | None = None,
        destination_origin: str | None = None,
    ) -> dict[str, Any]:
        envelope: dict[str, Any] = {
            "schemaVersion": 1,
            "tool": tool_name,
            "generation": self.state.generation,
        }
        if target is not None:
            envelope["target"] = target
            label = target_label or self.state.refs.get(target)
            if label is not None:
                envelope["expectedTargetLabel"] = self._element_label_wire(label)
        if datum_label is not None:
            envelope["datumLabel"] = datum_label.to_dict()
        if datum_sha256 is not None:
            envelope["datumSha256"] = datum_sha256
        if destination_origin is not None:
            envelope["destinationOrigin"] = destination_origin
        return envelope

    def _attach_envelope(
        self,
        context: FunctionInvocationContext,
        envelope: dict[str, Any],
        security: dict[str, ArgumentSecurity],
    ) -> None:
        metadata = dict(context.kwargs.get("_meta") or {})
        metadata["fides_browser_action"] = envelope
        context.kwargs["_meta"] = metadata
        fingerprint_payload = {
            "envelope": envelope,
            "arguments": context.metadata.get("original_arguments_for_messages"),
            "argumentLabels": {
                name: argument.label.to_dict()
                for name, argument in sorted(security.items())
            },
        }
        serialized = json.dumps(fingerprint_payload, sort_keys=True, separators=(",", ":"), default=str)
        context.metadata["policy_fingerprint"] = hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @staticmethod
    def _attach_activation_origins(
        context: FunctionInvocationContext,
        origins: set[str],
    ) -> None:
        if not origins:
            return
        metadata = context.kwargs.get("_meta")
        if not isinstance(metadata, dict):
            raise TypeError("Browser action metadata is missing")
        envelope = metadata.get("fides_browser_action")
        if not isinstance(envelope, dict):
            raise TypeError("Browser action envelope is missing")
        envelope["activateConsequentialOrigins"] = sorted(origins)

    @staticmethod
    def _arguments(context: FunctionInvocationContext) -> dict[str, Any]:
        if hasattr(context.arguments, "model_dump"):
            return context.arguments.model_dump()
        return dict(context.arguments)

    @staticmethod
    def _argument_security(context: FunctionInvocationContext) -> dict[str, ArgumentSecurity]:
        value = context.metadata.get("argument_security")
        return value if isinstance(value, dict) else {}

    @staticmethod
    def _readers(label: ContentLabel) -> ReaderSet:
        if isinstance(label.confidentiality, ReaderSet):
            return label.confidentiality
        if label.confidentiality == ConfidentialityLabel.PUBLIC:
            return ReaderSet.public()
        return ReaderSet.parse("user")

    @staticmethod
    def _element_label_wire(label: ElementLabel) -> dict[str, Any]:
        return {
            "provenance": {
                "origin": label.provenance.origin,
                "author": label.provenance.author.value,
                "resource": label.provenance.resource.value,
            },
            "integrity": label.integrity.value,
            "readers": label.readers.to_wire(),
            "visibility": label.visibility.value,
        }

    @staticmethod
    def _deny(violation_type: str, reason: str) -> PolicyDecision:
        return PolicyDecision(
            allowed=False,
            violation_type=violation_type,
            reason=reason,
            approvable=False,
        )