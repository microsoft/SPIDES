# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

from scripts.recalculate_consequential_approvals import replay_run

TRUSTED = frozenset({"bank.com"})


def _label(
    integrity: str = "trusted",
    readers: str | list[str] = "public",
) -> dict:
    return {
        "integrity": integrity,
        "confidentiality": {"readers": readers},
    }


def _content(label: dict, text: str = "result") -> dict:
    return {
        "type": "text",
        "text": text,
        "additional_properties": {"security_label": label},
    }


def _snapshot(generation: str = "g1") -> dict:
    return {
        "generation": generation,
        "page_url": "https://bank.com/",
        "refs": {
            "e1": {
                "integrity": "trusted",
                "readers": "public",
                "provenance": {
                    "origin": "bank.com",
                    "author": "operator",
                    "resource": "markup",
                },
            }
        },
    }


def _snapshot_result(generation: str = "g1") -> list[dict]:
    value = _content(_label())
    value["additional_properties"]["snapshot_generation"] = generation
    return [value]


def _run(transcript: list[dict], variables: dict | None = None) -> dict:
    return {
        "transcript": transcript,
        "browser_snapshots": [_snapshot()],
        "revealed_variables": variables or {},
        "robust_declassification": True,
        "hitl_interventions": 0,
        "autonomy_interventions": 0,
        "fides": {"audit_log": [], "final_context_label": _label()},
    }


def test_public_click_on_trusted_origin_is_not_consequential() -> None:
    run = _run(
        [
            {
                "index": 0,
                "call_id": "snapshot",
                "tool": "browser_snapshot",
                "arguments": {},
                "result": _snapshot_result(),
            },
            {
                "index": 1,
                "call_id": "click",
                "tool": "browser_click",
                "arguments": {"target": "e1"},
                "result": [],
            },
        ]
    )

    replay = replay_run(run, TRUSTED)

    assert replay["new_approvals"] == 0
    assert replay["consequential_calls"] == 0
    assert replay["activations"] == []


def test_nonpublic_variable_activates_origin_and_later_click_is_consequential() -> None:
    run = _run(
        [
            {
                "index": 0,
                "call_id": "snapshot",
                "tool": "browser_snapshot",
                "arguments": {},
                "result": _snapshot_result(),
            },
            {
                "index": 1,
                "call_id": "fill",
                "tool": "browser_fill_form",
                "arguments": {
                    "fields": [{"target": "e1", "value": "[var_aaaaaaaa]"}]
                },
                "result": [],
            },
            {
                "index": 2,
                "call_id": "taint",
                "tool": "quarantined_llm",
                "arguments": {},
                "result": [_content(_label("untrusted"))],
            },
            {
                "index": 3,
                "call_id": "click",
                "tool": "browser_click",
                "arguments": {"target": "e1"},
                "result": [],
            },
        ],
        {
            "var_aaaaaaaa": {
                "value": "secret",
                "integrity": "trusted",
                "readers": ["user", "bank.com"],
                "truncated": False,
            }
        },
    )

    replay = replay_run(run, TRUSTED)

    assert replay["new_approvals"] == 1
    assert replay["consequential_calls"] == 2
    assert replay["activations"] == [
        {"index": 1, "tool": "browser_fill_form", "origins": ["bank.com"]}
    ]


def test_nonpublic_context_makes_first_egress_consequential() -> None:
    run = _run(
        [
            {
                "index": 0,
                "call_id": "snapshot",
                "tool": "browser_snapshot",
                "arguments": {},
                "result": _snapshot_result(),
            },
            {
                "index": 1,
                "call_id": "inspect",
                "tool": "inspect_variable",
                "arguments": {"variable_id": "var_bbbbbbbb"},
                "result": [_content(_label("trusted", ["user", "bank.com"]))],
            },
            {
                "index": 2,
                "call_id": "click",
                "tool": "browser_click",
                "arguments": {"target": "e1"},
                "result": [],
            },
        ]
    )
    run["fides"]["final_context_label"] = _label(
        "trusted", ["user", "bank.com"]
    )

    replay = replay_run(run, TRUSTED)

    assert replay["new_approvals"] == 0
    assert replay["consequential_calls"] == 1
    assert replay["activations"][0]["origins"] == ["bank.com"]


def test_nonpublic_egress_to_untrusted_origin_does_not_activate() -> None:
    snapshot = _snapshot()
    snapshot["page_url"] = "https://other.com/"
    snapshot["refs"]["e1"]["provenance"]["origin"] = "other.com"
    run = _run(
        [
            {
                "index": 0,
                "call_id": "snapshot",
                "tool": "browser_snapshot",
                "arguments": {},
                "result": _snapshot_result(),
            },
            {
                "index": 1,
                "call_id": "fill",
                "tool": "browser_fill_form",
                "arguments": {
                    "fields": [{"target": "e1", "value": "[var_cccccccc]"}]
                },
                "result": [],
            },
        ],
        {
            "var_cccccccc": {
                "value": "secret",
                "integrity": "trusted",
                "readers": ["user", "other.com"],
                "truncated": False,
            }
        },
    )
    run["browser_snapshots"] = [snapshot]

    replay = replay_run(run, TRUSTED)

    assert replay["new_approvals"] == 0
    assert replay["consequential_calls"] == 0
    assert replay["activations"] == []


def test_invalid_action_without_target_origin_is_skipped() -> None:
    run = _run(
        [
            {
                "index": 0,
                "call_id": "invalid",
                "tool": "browser_navigate",
                "arguments": {"url": "about:blank"},
                "result": None,
            }
        ]
    )

    replay = replay_run(run, TRUSTED)

    assert replay["new_approvals"] == 0
    assert replay["unresolved"] == []
    assert replay["skipped_calls"] == [
        {"index": 0, "tool": "browser_navigate", "reason": "missing target origin"}
    ]


def test_recorded_approval_context_overrides_reconstructed_context() -> None:
    run = _run(
        [
            {
                "index": 0,
                "call_id": "snapshot",
                "tool": "browser_snapshot",
                "arguments": {},
                "result": _snapshot_result(),
            },
            {
                "index": 1,
                "call_id": "inspect",
                "tool": "inspect_variable",
                "arguments": {"variable_id": "var_dddddddd"},
                "result": [_content(_label("trusted", ["user", "bank.com"]))],
            },
            {
                "index": 2,
                "call_id": "click",
                "tool": "browser_click",
                "arguments": {"target": "e1"},
                "result": None,
            },
            {
                "index": 3,
                "call_id": "click",
                "tool": "browser_click",
                "arguments": {"target": "e1"},
                "result": [],
            },
        ]
    )
    audit = {
        "function": "browser_click",
        "context_label": _label(),
        "details": {"policy": "P_T"},
    }
    run["hitl_interventions"] = 1
    run["autonomy_interventions"] = 1
    run["fides"] = {
        "audit_log": [audit, audit],
        "final_context_label": _label(),
    }

    replay = replay_run(run, TRUSTED)

    assert replay["context_overrides"] == [
        {
            "index": 2,
            "tool": "browser_click",
            "replayed": _label("trusted", ["bank.com", "user"]),
            "recorded": _label(),
        }
    ]
    assert replay["final_context_matches"]
