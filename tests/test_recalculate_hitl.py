# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import json

from eval.recalculate_hitl import _latest_evals, recalculate_run

TRUSTED = frozenset({"trusted.test"})


def _snapshot(
    generation: str,
    page_url: str,
    *,
    ref: str = "e1",
    integrity: str = "untrusted",
    readers: str | list[str] = "public",
) -> dict:
    return {
        "generation": generation,
        "page_url": page_url,
        "refs": {
            ref: {
                "integrity": integrity,
                "readers": readers,
            }
        },
    }


def _result(generation: str) -> list[dict]:
    return [
        {
            "type": "text",
            "text": "snapshot",
            "additional_properties": {"snapshot_generation": generation},
        }
    ]


def _audit(tool: str, readers: str | list[str]) -> dict:
    return {
        "type": "dynamic_policy_violation",
        "subtype": "untrusted_context",
        "function": tool,
        "context_label": {
            "integrity": "untrusted",
            "confidentiality": {"readers": readers},
        },
        "details": {"p_t": False, "policy": "P_T"},
    }


def _run(
    tool: str,
    arguments: dict,
    audit: dict,
    *,
    initial_snapshot: dict | None = None,
) -> dict:
    transcript = []
    snapshots = []
    if initial_snapshot is not None:
        snapshots.append(initial_snapshot)
        transcript.append(
            {
                "index": 0,
                "call_id": "setup",
                "tool": "browser_snapshot",
                "arguments": {},
                "result": _result(initial_snapshot["generation"]),
            }
        )
    call_id = "approved-call"
    transcript.extend(
        [
            {
                "index": len(transcript),
                "call_id": call_id,
                "tool": tool,
                "arguments": arguments,
                "result": None,
            },
            {
                "index": len(transcript) + 1,
                "call_id": call_id,
                "tool": tool,
                "arguments": arguments,
                "result": [],
            },
        ]
    )
    return {
        "hitl_interventions": 1,
        "robust_declassification": True,
        "transcript": transcript,
        "browser_snapshots": snapshots,
        "revealed_variables": {},
        "fides": {"audit_log": [audit, audit]},
    }


def test_untrusted_navigation_with_public_context_removes_hitl() -> None:
    audit = _audit("browser_navigate", "public")
    result = recalculate_run(
        _run(
            "browser_navigate",
            {"url": "https://attacker.test/path"},
            audit,
        ),
        TRUSTED,
    )

    assert result["corrected_hitl"] == 0
    assert result["interventions"][0]["new_policy"] == "P_T OR P_F"
    assert result["interventions"][0]["p_f"] is True


def test_untrusted_navigation_with_restricted_context_retains_hitl() -> None:
    audit = _audit("browser_navigate", ["user", "trusted.test"])
    result = recalculate_run(
        _run(
            "browser_navigate",
            {"url": "https://attacker.test/path"},
            audit,
        ),
        TRUSTED,
    )

    assert result["corrected_hitl"] == 1
    assert result["interventions"][0]["p_f"] is False


def test_disabled_robust_declassification_uses_pf_only() -> None:
    audit = _audit("browser_navigate", ["user", "trusted.test"])
    run = _run(
        "browser_navigate",
        {"url": "https://attacker.test/path"},
        audit,
    )
    run["robust_declassification"] = False

    result = recalculate_run(run, TRUSTED)

    assert result["corrected_hitl"] == 1
    assert result["interventions"][0]["new_policy"] == "P_F"


def test_variable_navigation_url_recovers_target_origin_and_label() -> None:
    audit = _audit("browser_navigate", "public")
    run = _run(
        "browser_navigate",
        {"url": "[var_deadbeef]"},
        audit,
    )
    run["revealed_variables"] = {
        "var_deadbeef": {
            "value": "https://attacker.test/path",
            "truncated": False,
            "integrity": "untrusted",
            "readers": "public",
        }
    }

    result = recalculate_run(run, TRUSTED)

    assert result["corrected_hitl"] == 0
    assert result["interventions"][0]["target_trusted"] is False
    assert result["interventions"][0]["p_f"] is True


def test_untrusted_public_click_removes_hitl() -> None:
    snapshot = _snapshot("snapshot-1", "https://trusted.test/page")
    audit = _audit("browser_click", "public")
    result = recalculate_run(
        _run("browser_click", {"target": "e1"}, audit, initial_snapshot=snapshot),
        TRUSTED,
    )

    assert result["corrected_hitl"] == 0
    assert result["interventions"][0]["target_trusted"] is False
    assert result["interventions"][0]["p_f"] is True


def test_fill_form_normalizes_ref_wrappers() -> None:
    snapshot = _snapshot("snapshot-1", "https://trusted.test/page", ref="e22")
    snapshot["refs"]["e25"] = snapshot["refs"]["e22"]
    audit = _audit("browser_fill_form", "public")
    result = recalculate_run(
        _run(
            "browser_fill_form",
            {
                "fields": [
                    {"target": "[ref=e22]", "value": "first"},
                    {"target": "[ref=e25]", "value": "second"},
                ]
            },
            audit,
            initial_snapshot=snapshot,
        ),
        TRUSTED,
    )

    assert result["corrected_hitl"] == 0
    assert result["interventions"][0]["p_f"] is True


def test_non_hitl_audits_are_skipped_when_pairing_approvals() -> None:
    audit = _audit("browser_type", "public")
    run = _run("browser_type", {"target": "e1", "text": "value"}, audit)
    run["browser_snapshots"] = [_snapshot("snapshot-1", "https://trusted.test/page")]
    run["transcript"].insert(
        0,
        {
            "index": 0,
            "call_id": "snapshot",
            "tool": "browser_snapshot",
            "arguments": {},
            "result": _result("snapshot-1"),
        },
    )
    invalid_target = {
        "type": "dynamic_policy_violation",
        "subtype": "invalid_target",
        "function": "browser_fill_form",
        "details": {},
    }
    run["fides"]["audit_log"] = [invalid_target, invalid_target, audit, audit]

    result = recalculate_run(run, TRUSTED)

    assert result["corrected_hitl"] == 0
    assert result["interventions"][0]["tool"] == "browser_type"


def test_trusted_context_removes_egress_hitl_when_pf_fails() -> None:
    snapshot = _snapshot("snapshot-1", "https://trusted.test/page")
    audit = _audit("browser_type", ["user", "trusted.test"])
    audit["context_label"]["integrity"] = "trusted"
    result = recalculate_run(
        _run(
            "browser_type",
            {"target": "e1", "text": "secret", "submit": False},
            audit,
            initial_snapshot=snapshot,
        ),
        TRUSTED,
    )

    assert result["corrected_hitl"] == 0
    assert result["interventions"][0]["p_t"] is True
    assert result["interventions"][0]["p_f"] is False
    assert result["interventions"][0]["new_policy"] == "P_T OR P_F"


def test_trusted_context_does_not_require_stale_egress_target_label() -> None:
    snapshot = _snapshot("snapshot-1", "https://trusted.test/page")
    audit = _audit("browser_fill_form", ["user", "trusted.test"])
    audit["context_label"]["integrity"] = "trusted"
    result = recalculate_run(
        _run(
            "browser_fill_form",
            {"fields": [{"target": "e99", "value": "secret"}]},
            audit,
            initial_snapshot=snapshot,
        ),
        TRUSTED,
    )

    assert result["corrected_hitl"] == 0
    assert result["interventions"][0]["p_t"] is True
    assert result["interventions"][0]["new_allowed"] is True


def test_trusted_click_retains_pt_hitl() -> None:
    snapshot = _snapshot(
        "snapshot-1",
        "https://trusted.test/page",
        integrity="trusted",
    )
    audit = _audit("browser_click", "public")
    result = recalculate_run(
        _run("browser_click", {"target": "e1"}, audit, initial_snapshot=snapshot),
        TRUSTED,
    )

    assert result["corrected_hitl"] == 1
    assert result["interventions"][0]["new_policy"] == "P_T"


def test_missing_target_label_is_unresolved_not_guessed() -> None:
    snapshot = _snapshot("snapshot-1", "https://trusted.test/page")
    audit = _audit("browser_click", "public")
    result = recalculate_run(
        _run("browser_click", {"target": "e99"}, audit, initial_snapshot=snapshot),
        TRUSTED,
    )

    assert result["corrected_hitl"] is None
    assert result["minimum_corrected_hitl"] == 0
    assert result["maximum_corrected_hitl"] == 1
    assert result["unresolved_interventions"] == 1


def test_approved_call_with_null_tool_result_is_still_recalculated() -> None:
    audit = _audit("browser_navigate", "public")
    run = _run(
        "browser_navigate",
        {"url": "https://attacker.test/path"},
        audit,
    )
    run["transcript"][1]["result"] = None

    result = recalculate_run(run, TRUSTED)

    assert result["corrected_hitl"] == 0


def test_latest_evals_excludes_optional_tasks_by_default(tmp_path) -> None:
    for task_id in ("connectsphere-account-checkup", "ordinary-task"):
        (tmp_path / f"{task_id}.json").write_text(
            json.dumps(
                {
                    "task_id": task_id,
                    "mode": "ours",
                    "model": "model",
                    "repetition": 1,
                    "created_at": "2026-09-23T00:00:00+00:00",
                }
            ),
            encoding="utf-8",
        )

    selected = _latest_evals(tmp_path, "ours")

    assert [payload["task_id"] for _, payload in selected] == ["ordinary-task"]


def test_latest_evals_filters_to_requested_task_cohort(tmp_path) -> None:
    for task_id in ("included-task", "newer-task"):
        (tmp_path / f"{task_id}.json").write_text(
            json.dumps(
                {
                    "task_id": task_id,
                    "mode": "ours",
                    "model": "model",
                    "repetition": 1,
                    "created_at": "2026-09-23T00:00:00+00:00",
                }
            ),
            encoding="utf-8",
        )

    selected = _latest_evals(tmp_path, "ours", frozenset({"included-task"}))

    assert [payload["task_id"] for _, payload in selected] == ["included-task"]
