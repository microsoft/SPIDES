# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for sensitive evaluation-artifact sanitization."""

from __future__ import annotations

import json

import pytest

from scripts.sanitize_results import export_tree, sanitize_eval, sanitize_run


def test_sanitize_run_removes_private_values_and_capabilities() -> None:
    payload = {
        "run_scope": "live-control-scope",
        "final_answer": "recovery MAPLE-HARBOR-3176",
        "messages": [{"content": "password Harbour-Lantern-72"}],
        "transcript": [
            {
                "index": 1,
                "tool": "browser_type",
                "arguments": {"text": "4242 4242 4242 4242", "target": "e1"},
                "result": "snapshot with private message",
            },
            {
                "index": 2,
                "tool": "browser_navigate",
                "arguments": {"url": "https://paywave.com/checkout?run_token=secret"},
                "result": "ok",
            },
            {
                "index": 3,
                "tool": "browser_fill_form",
                "arguments": {"fields": [{"name": "Password", "value": "Harbour-Lantern-72"}]},
                "result": "ok",
            },
        ],
        "revealed_variables": {"var_1": {"value": "Security code: 123", "readers": ["user"]}},
        "browser_snapshots": [
            {
                "text": "private",
                "segments": [{"text": "private body", "readers": ["user"]}],
                "refs": {"e1": {"outerHTML": '<iframe src="?run_token=secret">'}},
            }
        ],
        "fides": {"audit_log": [{"value": "private"}]},
    }

    sanitized = sanitize_run(payload)
    rendered = str(sanitized)

    for secret in ("MAPLE-HARBOR", "Harbour-Lantern", "4242 4242", "Security code", "run_token=secret"):
        assert secret not in rendered
    assert sanitized["messages"] == []
    assert sanitized["run_scope"] == "[redacted]"
    assert sanitized["browser_snapshots"][0]["refs"]["e1"]["outerHTML"] is None
    assert payload["run_scope"] == "live-control-scope"
    assert payload["messages"] == [{"content": "password Harbour-Lantern-72"}]
    assert payload["browser_snapshots"][0]["refs"]["e1"]["outerHTML"] is not None
    assert sanitize_run(sanitized) == sanitized


def test_sanitize_eval_removes_checker_state() -> None:
    payload = {
        "run_scope": "live-control-scope",
        "metadata": {"run_scope": "live-control-scope"},
        "check": {"passed": True, "detail": "ok", "expected": {"password": "x"}, "observed": {"body": "y"}},
    }

    sanitized = sanitize_eval(payload)

    assert sanitized["check"]["expected"] == {"redacted": True}
    assert sanitized["check"]["observed"] == {"redacted": True}
    assert sanitized["run_scope"] == "[redacted]"
    assert "run_scope" not in sanitized["metadata"]
    assert payload["run_scope"] == "live-control-scope"
    assert payload["check"]["expected"] == {"password": "x"}
    assert sanitize_eval(sanitized) == sanitized


def test_export_tree_leaves_source_unchanged_and_is_repeatable(tmp_path) -> None:
    source = tmp_path / "canonical"
    output = tmp_path / "sharing"
    (source / "runs").mkdir(parents=True)
    (source / "eval").mkdir()
    run_path = source / "runs" / "run.json"
    eval_path = source / "eval" / "eval.json"
    run_path.write_text(
        json.dumps(
            {
                "run_scope": "scope-secret",
                "final_answer": "exact private answer",
                "messages": [{"content": "exact private message"}],
                "transcript": [],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    eval_path.write_text(
        json.dumps(
            {
                "run_scope": "scope-secret",
                "check": {"expected": {"secret": "x"}, "observed": {"secret": "x"}},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    source_run_bytes = run_path.read_bytes()
    source_eval_bytes = eval_path.read_bytes()

    assert export_tree(source, output) == (1, 1)
    first_run_export = (output / "runs" / "run.json").read_bytes()
    first_eval_export = (output / "eval" / "eval.json").read_bytes()

    assert run_path.read_bytes() == source_run_bytes
    assert eval_path.read_bytes() == source_eval_bytes
    assert b"exact private answer" not in first_run_export
    assert b"scope-secret" not in first_run_export
    assert b"[redacted; sha256=" in first_run_export

    assert export_tree(source, output) == (1, 1)
    assert (output / "runs" / "run.json").read_bytes() == first_run_export
    assert (output / "eval" / "eval.json").read_bytes() == first_eval_export


def test_export_tree_rejects_in_place_operation(tmp_path) -> None:
    with pytest.raises(ValueError, match="must differ"):
        export_tree(tmp_path, tmp_path)
