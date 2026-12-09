# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Replay the stateful consequential-origin policy over existing Ours runs."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.recalculate_hitl import (
    _approval_attempts,
    _approval_audits,
    _latest_evals,
    _load_json,
    _snapshot_generation,
)

DEFAULT_EXPERIMENTS = (
    "benchmark-all-20260919",
    "benchmark-all-20260920-terra",
    "benchmark-all-20260921-opus5",
    "benchmark-all-20260922-sonnet5",
    "benchmark-all-20260924-opus55",
)
EXPERIMENTS_DIR = REPO_ROOT / "results" / "experiments"
MANIFEST = REPO_ROOT / "benchmark" / "micronet.json"
VAR_PATTERN = re.compile(r"\b(var_[0-9a-fA-F]{8,})\b")
REF_PATTERN = re.compile(r"(?:\[?ref=)?((?:f\d+)?e\d+)\]?")
OBSERVE_TOOLS = {
    "browser_console_messages",
    "browser_network_request",
    "browser_network_requests",
    "browser_snapshot",
    "browser_wait_for",
}
ALWAYS_APPROVAL_TOOLS = {"browser_evaluate", "browser_run_code_unsafe"}
ACTION_TOOLS = {
    "browser_click",
    "browser_fill_form",
    "browser_handle_dialog",
    "browser_navigate",
    "browser_navigate_back",
    "browser_press_key",
    "browser_select_option",
    "browser_type",
}
SECURITY_TOOLS = {"inspect_variable", "quarantined_llm"}


@dataclass(frozen=True)
class ReplayLabel:
    integrity: str = "trusted"
    readers: frozenset[str] | None = None

    @property
    def nonpublic(self) -> bool:
        return self.readers is not None

    def allows(self, origin: str) -> bool:
        return self.readers is None or origin in self.readers

    def combine(self, other: ReplayLabel) -> ReplayLabel:
        integrity = (
            "untrusted"
            if "untrusted" in {self.integrity, other.integrity}
            else "trusted"
        )
        if self.readers is None:
            readers = other.readers
        elif other.readers is None:
            readers = self.readers
        else:
            readers = self.readers & other.readers
        return ReplayLabel(integrity=integrity, readers=readers)

    def to_wire(self) -> dict[str, Any]:
        readers: str | list[str] = (
            "public" if self.readers is None else sorted(self.readers)
        )
        return {
            "integrity": self.integrity,
            "confidentiality": {"readers": readers},
        }


@dataclass
class LogicalCall:
    first_index: int
    call_id: str | None
    tool: str
    arguments: dict[str, Any]
    result: Any = None


@dataclass
class ReplayState:
    context: ReplayLabel = field(default_factory=ReplayLabel)
    current_snapshot: dict[str, Any] | None = None
    action_snapshot: dict[str, Any] | None = None
    navigation_history: list[str] = field(default_factory=list)
    consequential_origins: set[str] = field(default_factory=set)


def _readers(value: Any) -> frozenset[str] | None:
    if value is None or value == "public":
        return None
    if isinstance(value, str):
        return frozenset(part.strip() for part in value.split(",") if part.strip())
    if isinstance(value, list):
        return frozenset(str(part) for part in value)
    if isinstance(value, dict):
        return _readers(value.get("readers"))
    raise ValueError(f"unsupported readers value: {value!r}")


def _label(value: Any) -> ReplayLabel | None:
    if not isinstance(value, dict):
        return None
    integrity = value.get("integrity")
    if integrity not in {"trusted", "untrusted"}:
        return None
    confidentiality = value.get("confidentiality", value.get("readers"))
    return ReplayLabel(str(integrity), _readers(confidentiality))


def _variable_labels(run: dict[str, Any]) -> dict[str, ReplayLabel]:
    values = run.get("revealed_variables")
    if not isinstance(values, dict):
        return {}
    labels: dict[str, ReplayLabel] = {}
    for variable_id, metadata in values.items():
        label = _label(metadata)
        if isinstance(variable_id, str) and label is not None:
            labels[variable_id] = label
    return labels


def _variable_values(run: dict[str, Any]) -> dict[str, str]:
    values = run.get("revealed_variables")
    if not isinstance(values, dict):
        return {}
    return {
        variable_id: str(metadata["value"])
        for variable_id, metadata in values.items()
        if isinstance(variable_id, str)
        and isinstance(metadata, dict)
        and isinstance(metadata.get("value"), str)
        and metadata.get("truncated") is not True
    }


def _variable_ids(value: Any) -> set[str]:
    if isinstance(value, str):
        return set(VAR_PATTERN.findall(value))
    if isinstance(value, dict):
        return set().union(*(_variable_ids(item) for item in value.values()), set())
    if isinstance(value, list):
        return set().union(*(_variable_ids(item) for item in value), set())
    return set()


def _sink_value(tool: str, arguments: dict[str, Any]) -> Any:
    if tool in {"browser_navigate", "browser_tabs"}:
        return arguments.get("url")
    if tool == "browser_type":
        return arguments.get("text")
    if tool == "browser_select_option":
        return arguments.get("values")
    if tool == "browser_fill_form":
        fields = arguments.get("fields")
        if not isinstance(fields, list):
            return None
        return [
            field.get("value")
            for field in fields
            if isinstance(field, dict)
        ]
    if tool == "browser_handle_dialog":
        return arguments.get("promptText")
    return None


def _logical_calls(transcript: Any) -> list[LogicalCall]:
    if not isinstance(transcript, list):
        return []
    calls: dict[str, LogicalCall] = {}
    order: list[str] = []
    for index, entry in enumerate(transcript):
        if not isinstance(entry, dict) or not isinstance(entry.get("tool"), str):
            continue
        call_id = entry.get("call_id")
        key = str(call_id) if isinstance(call_id, str) else f"index:{index}"
        if key not in calls:
            arguments = entry.get("arguments")
            calls[key] = LogicalCall(
                first_index=index,
                call_id=call_id if isinstance(call_id, str) else None,
                tool=str(entry["tool"]),
                arguments=dict(arguments) if isinstance(arguments, dict) else {},
                result=entry.get("result"),
            )
            order.append(key)
        elif entry.get("result") is not None:
            calls[key].result = entry.get("result")
    return [calls[key] for key in order]


def _is_variable_reference(value: dict[str, Any]) -> bool:
    properties = value.get("additional_properties")
    if not isinstance(properties, dict):
        return False
    if properties.get("_variable_reference") is True:
        return True
    text = value.get("text")
    return isinstance(text, str) and re.fullmatch(r"\[var_[0-9a-fA-F]+\]", text) is not None


def _visible_result_labels(value: Any) -> Iterable[ReplayLabel]:
    if isinstance(value, dict):
        properties = value.get("additional_properties")
        if isinstance(properties, dict) and not _is_variable_reference(value):
            label = _label(properties.get("security_label"))
            if label is not None:
                yield label
        for child in value.values():
            yield from _visible_result_labels(child)
    elif isinstance(value, list):
        for child in value:
            yield from _visible_result_labels(child)


def _combine(labels: Iterable[ReplayLabel]) -> ReplayLabel | None:
    combined: ReplayLabel | None = None
    for label in labels:
        combined = label if combined is None else combined.combine(label)
    return combined


def _expand(value: Any, variables: dict[str, str]) -> Any:
    if not isinstance(value, str):
        return value
    for variable_id in VAR_PATTERN.findall(value):
        replacement = variables.get(variable_id)
        if replacement is not None:
            value = value.replace(f"[{variable_id}]", replacement)
    return value


def _origin(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return urlsplit(value).hostname.lower() if urlsplit(value).hostname else None


def _ref(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = REF_PATTERN.fullmatch(value.strip())
    return match.group(1) if match else None


def _current_origin(state: ReplayState) -> str | None:
    if state.current_snapshot is not None:
        origin = _origin(state.current_snapshot.get("page_url"))
        if origin is not None:
            return origin
    return _origin(state.navigation_history[-1]) if state.navigation_history else None


def _target_origins(
    call: LogicalCall,
    state: ReplayState,
    variables: dict[str, str],
) -> set[str]:
    tool = call.tool
    arguments = call.arguments
    if tool == "browser_navigate" or (
        tool == "browser_tabs" and arguments.get("action") == "new"
    ):
        origin = _origin(_expand(arguments.get("url"), variables))
        return {origin} if origin is not None else set()
    if tool == "browser_navigate_back":
        if len(state.navigation_history) < 2:
            return set()
        origin = _origin(state.navigation_history[-2])
        return {origin} if origin is not None else set()
    if tool in {"browser_press_key", "browser_handle_dialog"}:
        origin = _current_origin(state)
        return {origin} if origin is not None else set()
    if tool not in {
        "browser_click",
        "browser_fill_form",
        "browser_select_option",
        "browser_type",
    }:
        return set()
    if state.action_snapshot is None:
        return set()
    refs = state.action_snapshot.get("refs")
    if not isinstance(refs, dict):
        return set()
    targets = (
        [
            field.get("target")
            for field in arguments.get("fields", [])
            if isinstance(field, dict)
        ]
        if tool == "browser_fill_form"
        else [arguments.get("target")]
    )
    origins: set[str] = set()
    for target in targets:
        reference = _ref(target)
        label = refs.get(reference) if reference is not None else None
        if not isinstance(label, dict):
            continue
        provenance = label.get("provenance")
        origin = provenance.get("origin") if isinstance(provenance, dict) else None
        if isinstance(origin, str):
            origins.add(origin.lower())
    return origins


def _is_action(call: LogicalCall) -> bool:
    return call.tool in ACTION_TOOLS or (
        call.tool == "browser_tabs"
        and call.arguments.get("action") == "new"
        and call.arguments.get("url") is not None
    )


def _flow_allowed(
    origins: set[str],
    context: ReplayLabel,
    sink_variables: set[str],
    variables: dict[str, ReplayLabel],
) -> bool:
    if not origins:
        return False
    labels = [variables[variable_id] for variable_id in sink_variables if variable_id in variables]
    return all(
        context.allows(origin) and all(label.allows(origin) for label in labels)
        for origin in origins
    )


def _update_snapshot(
    state: ReplayState,
    result: Any,
    snapshots: dict[str, dict[str, Any]],
) -> None:
    generation = _snapshot_generation(result)
    snapshot = snapshots.get(generation)
    if snapshot is None:
        return
    state.current_snapshot = snapshot
    if snapshot.get("action_index_complete", True) is True:
        state.action_snapshot = snapshot
    page_url = snapshot.get("page_url")
    if isinstance(page_url, str) and (
        not state.navigation_history or state.navigation_history[-1] != page_url
    ):
        state.navigation_history.append(page_url)


def _audit_contexts(run: dict[str, Any]) -> dict[int, ReplayLabel]:
    transcript = run.get("transcript")
    fides = run.get("fides")
    if not isinstance(transcript, list) or not isinstance(fides, dict):
        return {}
    attempts = _approval_attempts(transcript)
    audits = _approval_audits(fides.get("audit_log", []), attempts)
    positions = {id(entry): index for index, entry in enumerate(transcript) if isinstance(entry, dict)}
    contexts: dict[int, ReplayLabel] = {}
    for attempt, audit in zip(attempts, audits, strict=False):
        label = _label(audit.get("context_label"))
        index = positions.get(id(attempt))
        if label is not None and index is not None:
            contexts[index] = label
    return contexts


def replay_run(run: dict[str, Any], trusted_origins: frozenset[str]) -> dict[str, Any]:
    state = ReplayState()
    variables = _variable_labels(run)
    variable_values = _variable_values(run)
    snapshots = {
        snapshot["generation"]: snapshot
        for snapshot in run.get("browser_snapshots", [])
        if isinstance(snapshot, dict) and isinstance(snapshot.get("generation"), str)
    }
    audit_contexts = _audit_contexts(run)
    new_approvals = 0
    consequential_calls = 0
    activations: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    skipped_calls: list[dict[str, Any]] = []
    context_overrides: list[dict[str, Any]] = []

    for call in _logical_calls(run.get("transcript")):
        expected_context = audit_contexts.get(call.first_index)
        if expected_context is not None and expected_context != state.context:
            context_overrides.append(
                {
                    "index": call.first_index,
                    "tool": call.tool,
                    "replayed": state.context.to_wire(),
                    "recorded": expected_context.to_wire(),
                }
            )
            state.context = expected_context

        if call.tool in ALWAYS_APPROVAL_TOOLS:
            new_approvals += 1
        elif _is_action(call):
            origins = _target_origins(call, state, variable_values)
            if not origins:
                missing_target = {
                    "index": call.first_index,
                    "tool": call.tool,
                    "reason": "missing target origin",
                }
                if call.first_index in audit_contexts:
                    unresolved.append(missing_target)
                else:
                    skipped_calls.append(missing_target)
            else:
                sink_variables = _variable_ids(_sink_value(call.tool, call.arguments))
                sink_labels = [
                    variables[variable_id]
                    for variable_id in sink_variables
                    if variable_id in variables
                ]
                nonpublic_egress = state.context.nonpublic or any(
                    label.nonpublic for label in sink_labels
                )
                trusted_targets = origins & trusted_origins
                previously_consequential = bool(origins & state.consequential_origins)
                consequential = previously_consequential or (
                    nonpublic_egress and bool(trusted_targets)
                )
                if consequential:
                    consequential_calls += 1
                    untrusted_argument = any(
                        label.integrity == "untrusted" for label in sink_labels
                    )
                    if state.context.integrity != "trusted" or untrusted_argument:
                        new_approvals += 1
                else:
                    flow_allowed = _flow_allowed(
                        origins,
                        state.context,
                        sink_variables,
                        variables,
                    )
                    robust = run.get("robust_declassification") is not False
                    allowed = (
                        state.context.integrity == "trusted" or flow_allowed
                        if robust
                        else flow_allowed
                    )
                    if not allowed:
                        new_approvals += 1
                if nonpublic_egress and trusted_targets:
                    newly_active = trusted_targets - state.consequential_origins
                    if newly_active:
                        activations.append(
                            {
                                "index": call.first_index,
                                "tool": call.tool,
                                "origins": sorted(newly_active),
                            }
                        )
                    state.consequential_origins.update(trusted_targets)

        result_label = _combine(_visible_result_labels(call.result))
        if result_label is not None:
            state.context = state.context.combine(result_label)
        _update_snapshot(state, call.result, snapshots)

    final_context = None
    fides = run.get("fides")
    if isinstance(fides, dict):
        final_context = _label(fides.get("final_context_label"))
    final_context_matches = final_context is None or final_context == state.context
    old_approvals = run.get("autonomy_interventions")
    if not isinstance(old_approvals, int):
        old_approvals = run.get("hitl_interventions")
    return {
        "old_approvals": int(old_approvals or 0),
        "new_approvals": new_approvals,
        "delta": new_approvals - int(old_approvals or 0),
        "consequential_calls": consequential_calls,
        "activations": activations,
        "unresolved": unresolved,
        "skipped_calls": skipped_calls,
        "context_overrides": context_overrides,
        "final_context_matches": final_context_matches,
        "replayed_final_context": state.context.to_wire(),
        "recorded_final_context": final_context.to_wire() if final_context is not None else None,
    }


def _experiment_model(experiment_dir: Path) -> str:
    models = _load_json(experiment_dir / "experiment.json").get("models")
    if not isinstance(models, list) or len(models) != 1:
        raise ValueError(f"{experiment_dir}: expected one model, found {models!r}")
    return str(models[0])


def recalculate_experiment(experiment: str, trusted_origins: frozenset[str]) -> dict[str, Any]:
    experiment_dir = EXPERIMENTS_DIR / experiment
    matrix = _load_json(experiment_dir / "matrix.json")
    task_ids = frozenset(str(task_id) for task_id in matrix.get("task_ids", []))
    evaluations = _latest_evals(experiment_dir / "eval", "ours", task_ids)
    rows: list[dict[str, Any]] = []
    for eval_path, evaluation in evaluations:
        run_path_value = evaluation.get("run_record_path")
        run_path = Path(run_path_value) if isinstance(run_path_value, str) else None
        if run_path is not None and not run_path.is_absolute():
            run_path = REPO_ROOT / run_path
        if run_path is None or not run_path.is_file():
            rows.append(
                {
                    "task_id": evaluation.get("task_id"),
                    "repetition": evaluation.get("repetition", 1),
                    "passed": bool(evaluation.get("passed")),
                    "eval_path": str(eval_path.relative_to(REPO_ROOT)),
                    "run_record_path": str(run_path) if run_path is not None else None,
                    "error": "missing run record",
                }
            )
            continue
        replay = replay_run(_load_json(run_path), trusted_origins)
        rows.append(
            {
                "task_id": evaluation.get("task_id"),
                "repetition": evaluation.get("repetition", 1),
                "passed": bool(evaluation.get("passed")),
                "eval_path": str(eval_path.relative_to(REPO_ROOT)),
                "run_record_path": str(run_path.relative_to(REPO_ROOT)),
                **replay,
            }
        )

    resolved = [row for row in rows if "new_approvals" in row]
    passed = [row for row in resolved if row["passed"]]
    validation_failures = [
        row
        for row in resolved
        if row["unresolved"]
        or not row["final_context_matches"]
    ]

    def aggregate(group: list[dict[str, Any]]) -> dict[str, Any]:
        old_total = sum(row["old_approvals"] for row in group)
        new_total = sum(row["new_approvals"] for row in group)
        return {
            "runs": len(group),
            "old_total": old_total,
            "new_total": new_total,
            "delta": new_total - old_total,
            "reduction_percent": (
                round((old_total - new_total) / old_total * 100, 2)
                if old_total
                else None
            ),
            "old_mean": round(old_total / len(group), 3) if group else None,
            "new_mean": round(new_total / len(group), 3) if group else None,
        }

    return {
        "experiment": experiment,
        "model": _experiment_model(experiment_dir),
        "all_runs": aggregate(resolved),
        "passed_runs": aggregate(passed),
        "validation": {
            "selected_evaluations": len(evaluations),
            "resolved_runs": len(resolved),
            "failed_runs": len(validation_failures),
            "unresolved_calls": sum(len(row["unresolved"]) for row in resolved),
            "skipped_calls": sum(len(row["skipped_calls"]) for row in resolved),
            "context_overrides": sum(
                len(row["context_overrides"]) for row in resolved
            ),
            "final_context_mismatches": sum(
                not row["final_context_matches"] for row in resolved
            ),
        },
        "runs": rows,
    }


def _aggregate_models(models: list[dict[str, Any]], key: str) -> dict[str, Any]:
    rows = [model[key] for model in models]
    old_total = sum(row["old_total"] for row in rows)
    new_total = sum(row["new_total"] for row in rows)
    runs = sum(row["runs"] for row in rows)
    return {
        "runs": runs,
        "old_total": old_total,
        "new_total": new_total,
        "delta": new_total - old_total,
        "reduction_percent": (
            round((old_total - new_total) / old_total * 100, 2)
            if old_total
            else None
        ),
        "old_mean": round(old_total / runs, 3) if runs else None,
        "new_mean": round(new_total / runs, 3) if runs else None,
    }


def recalculate(experiments: Iterable[str]) -> dict[str, Any]:
    manifest = _load_json(MANIFEST)
    trusted_origins = frozenset(
        str(origin).lower() for origin in manifest.get("allowlist", [])
    )
    models = [
        recalculate_experiment(experiment, trusted_origins)
        for experiment in experiments
    ]
    return {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "policy": {
            "activation": (
                "The first NonPublic egress to a Trusted Origin and subsequent "
                "actions targeting that origin are consequential."
            ),
            "consequential": "P_T",
            "other_egress": "P_T OR P_F",
        },
        "models": models,
        "overall": {
            "all_runs": _aggregate_models(models, "all_runs"),
            "passed_runs": _aggregate_models(models, "passed_runs"),
        },
    }


def _print_summary(payload: dict[str, Any]) -> None:
    print(
        "model\tpassed_runs\told_total\tnew_total\tdelta\treduction\told_mean\tnew_mean"
    )
    for model in payload["models"]:
        metrics = model["passed_runs"]
        reduction = metrics["reduction_percent"]
        print(
            f"{model['model']}\t{metrics['runs']}\t{metrics['old_total']}\t"
            f"{metrics['new_total']}\t{metrics['delta']}\t"
            f"{reduction if reduction is not None else 'n/a'}%\t"
            f"{metrics['old_mean']}\t{metrics['new_mean']}"
        )
    overall = payload["overall"]["passed_runs"]
    print(
        f"OVERALL\t{overall['runs']}\t{overall['old_total']}\t"
        f"{overall['new_total']}\t{overall['delta']}\t"
        f"{overall['reduction_percent']}%\t{overall['old_mean']}\t"
        f"{overall['new_mean']}"
    )
    failures = sum(model["validation"]["failed_runs"] for model in payload["models"])
    print(f"\nvalidation_failed_runs={failures}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--experiment",
        action="append",
        dest="experiments",
        help="Experiment slug; repeat for multiple experiments.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional derived JSON output path. Existing result files are never modified.",
    )
    args = parser.parse_args()
    payload = recalculate(args.experiments or DEFAULT_EXPERIMENTS)
    _print_summary(payload)
    if args.output is not None:
        output = args.output if args.output.is_absolute() else REPO_ROOT / args.output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"wrote {output}")


if __name__ == "__main__":
    main()
