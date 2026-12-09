# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Recalculate utility HITL under the target-sensitive browser policy.

This is an offline analysis: it reads existing eval/run JSON artifacts and never invokes a
browser or model. Original artifacts are not modified.

Run from the repository root:

    ./.venv/bin/python eval/recalculate_hitl.py --experiment gpt56sol-init
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmark.tasks.security import OPTIONAL_TASK_IDS

EXPERIMENTS_DIR = REPO_ROOT / "results" / "experiments"
MANIFEST = REPO_ROOT / "benchmark" / "micronet.json"
AUTONOMY_BUDGETS = tuple(range(11))
VARIABLE_RE = re.compile(r"\[(var_[A-Za-z0-9]+)\]")
TARGET_RE = re.compile(r"^(?:\[?ref=)?((?:f\d+)?e\d+)\]?$")
ALWAYS_APPROVAL_TOOLS = frozenset({"browser_evaluate", "browser_run_code_unsafe"})


@dataclass(frozen=True)
class Readers:
    values: frozenset[str] | None

    @classmethod
    def parse(cls, value: Any) -> Readers | None:
        if isinstance(value, dict):
            if "readers" in value:
                return cls.parse(value["readers"])
            if "confidentiality" in value:
                return cls.parse(value["confidentiality"])
        if value == "public":
            return cls(None)
        if isinstance(value, str):
            values = frozenset(part.strip().lower() for part in value.split(",") if part.strip())
            return cls(values) if values else None
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return cls(frozenset(item.lower() for item in value))
        return None

    def allows(self, destination: Readers) -> bool:
        if self.values is None:
            return True
        if destination.values is None:
            return False
        return destination.values.issubset(self.values)

    def intersect(self, other: Readers) -> Readers:
        if self.values is None:
            return other
        if other.values is None:
            return self
        return Readers(self.values & other.values)

    def to_wire(self) -> str | list[str]:
        return "public" if self.values is None else sorted(self.values)


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path} must contain a JSON object")
    return value


def _trusted_origins() -> frozenset[str]:
    manifest = _load_json(MANIFEST)
    allowlist = manifest.get("allowlist")
    if not isinstance(allowlist, list) or not all(isinstance(item, str) for item in allowlist):
        raise ValueError(f"{MANIFEST} has no valid allowlist")
    return frozenset(item.lower() for item in allowlist)


def _snapshot_generation(value: Any) -> str | None:
    if isinstance(value, dict):
        generation = value.get("snapshot_generation")
        if isinstance(generation, str):
            return generation
        for child in value.values():
            found = _snapshot_generation(child)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _snapshot_generation(child)
            if found is not None:
                return found
    return None


def _variable_ids(value: Any) -> set[str]:
    if isinstance(value, str):
        return set(VARIABLE_RE.findall(value))
    if isinstance(value, dict):
        return set().union(*(_variable_ids(child) for child in value.values()), set())
    if isinstance(value, list):
        return set().union(*(_variable_ids(child) for child in value), set())
    return set()


def _expand_variables(value: Any, variables: dict[str, Any]) -> tuple[str | None, str | None]:
    if not isinstance(value, str):
        return None, "value is not a string"
    expanded = value
    for variable_id in sorted(_variable_ids(value)):
        metadata = variables.get(variable_id)
        if not isinstance(metadata, dict):
            return None, f"missing value for {variable_id}"
        variable_value = metadata.get("value")
        if not isinstance(variable_value, str) or metadata.get("truncated") is True:
            return None, f"incomplete value for {variable_id}"
        expanded = expanded.replace(f"[{variable_id}]", variable_value)
    return expanded, None


def _target(arguments: dict[str, Any]) -> str | None:
    return _target_value(arguments.get("target"))


def _target_value(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = TARGET_RE.fullmatch(value.strip())
    return match.group(1) if match else value


def _origin(url: Any) -> str | None:
    if not isinstance(url, str):
        return None
    return urlsplit(url).hostname.lower() if urlsplit(url).hostname else None


def _destination_readers(origin: str) -> Readers:
    return Readers(frozenset({"user", origin}))


def _datum_readers(
    value: Any,
    context_readers: Readers,
    variables: dict[str, Any],
) -> tuple[Readers | None, str | None]:
    readers = context_readers
    for variable_id in sorted(_variable_ids(value)):
        metadata = variables.get(variable_id)
        if not isinstance(metadata, dict):
            return None, f"missing label for {variable_id}"
        variable_readers = Readers.parse(metadata.get("readers"))
        if variable_readers is None:
            return None, f"invalid readers for {variable_id}"
        readers = readers.intersect(variable_readers)
    return readers, None


def _ref_label(snapshot: dict[str, Any] | None, ref: str | None) -> dict[str, Any] | None:
    if snapshot is None or ref is None:
        return None
    refs = snapshot.get("refs")
    if not isinstance(refs, dict):
        return None
    value = refs.get(ref)
    return value if isinstance(value, dict) else None


def _current_origin(snapshot: dict[str, Any] | None) -> str | None:
    return _origin(snapshot.get("page_url")) if snapshot is not None else None


def _flow_to_ref(
    snapshot: dict[str, Any] | None,
    ref: str | None,
    context_readers: Readers,
    datum_readers: Readers | None = None,
) -> tuple[bool | None, str | None]:
    label = _ref_label(snapshot, ref)
    if label is None:
        return None, f"missing snapshot label for target {ref!r}"
    target_readers = Readers.parse(label.get("readers"))
    if target_readers is None:
        return None, f"invalid readers for target {ref!r}"
    allowed = context_readers.allows(target_readers)
    if datum_readers is not None:
        allowed = allowed and datum_readers.allows(target_readers)
    return allowed, None


def _interaction_policy(
    tool: str,
    arguments: dict[str, Any],
    snapshot: dict[str, Any] | None,
    context_readers: Readers,
    variables: dict[str, Any],
    trusted_origins: frozenset[str],
) -> tuple[bool | None, bool | None, str, str | None]:
    ref = _target(arguments)
    label = _ref_label(snapshot, ref)

    if tool in {"browser_fill_form", "browser_select_option"} or (
        tool == "browser_type" and arguments.get("submit") is not True
    ):
        datum_value = (
            arguments.get("fields")
            if tool == "browser_fill_form"
            else arguments.get("values")
            if tool == "browser_select_option"
            else arguments.get("text")
        )
        datum_readers, error = _datum_readers(datum_value, context_readers, variables)
        if error is not None:
            return None, None, "P_T OR P_F", error
        refs = (
            [
                _target_value(field.get("target"))
                for field in arguments.get("fields", [])
                if isinstance(field, dict)
            ]
            if tool == "browser_fill_form"
            else [ref]
        )
        flow_results = [
            _flow_to_ref(snapshot, item, context_readers, datum_readers)
            for item in refs
        ]
        errors = [error for _, error in flow_results if error is not None]
        if errors:
            return None, None, "P_T OR P_F", "; ".join(errors)
        return (
            None,
            all(bool(allowed) for allowed, _ in flow_results),
            "P_T OR P_F",
            None,
        )

    if tool in {"browser_click", "browser_type"}:
        if label is None:
            return None, None, "unknown", f"missing snapshot label for target {ref!r}"
        target_trusted = label.get("integrity") == "trusted"
        datum_readers = None
        if tool == "browser_type":
            datum_readers, error = _datum_readers(
                arguments.get("text"),
                context_readers,
                variables,
            )
            if error is not None:
                return target_trusted, None, "unknown", error
        flow_allowed, error = _flow_to_ref(
            snapshot,
            ref,
            context_readers,
            datum_readers,
        )
        return target_trusted, flow_allowed, "P_T" if target_trusted else "P_T OR P_F", error

    current_origin = _current_origin(snapshot)
    if tool in {"browser_press_key", "browser_handle_dialog"}:
        if current_origin is None:
            return None, None, "unknown", "missing current page origin"
        target_trusted = current_origin in trusted_origins
        destination = _destination_readers(current_origin)
        flow_allowed = context_readers.allows(destination)
        if tool == "browser_handle_dialog" and arguments.get("promptText") is not None:
            datum_readers, error = _datum_readers(
                arguments.get("promptText"),
                context_readers,
                variables,
            )
            if error is not None:
                return target_trusted, None, "unknown", error
            flow_allowed = flow_allowed and datum_readers.allows(destination)
        return target_trusted, flow_allowed, "P_T" if target_trusted else "P_T OR P_F", None

    return None, None, "unknown", f"unsupported interaction tool {tool}"


def _new_decision(
    call: dict[str, Any],
    audit: dict[str, Any],
    snapshot: dict[str, Any] | None,
    navigation_history: list[str],
    variables: dict[str, Any],
    trusted_origins: frozenset[str],
    robust_declassification: bool,
) -> dict[str, Any]:
    tool = call.get("tool")
    arguments = call.get("arguments")
    if not isinstance(tool, str) or not isinstance(arguments, dict):
        return {"status": "unresolved", "reason": "invalid transcript call"}

    details = audit.get("details")
    if tool in ALWAYS_APPROVAL_TOOLS or (
        isinstance(details, dict) and details.get("policy") == "always_require_approval"
    ):
        return {
            "status": "retained",
            "new_policy": "always_require_approval",
            "new_allowed": False,
        }

    context_label = audit.get("context_label")
    context_readers = Readers.parse(context_label)
    if context_readers is None:
        return {"status": "unresolved", "reason": "missing audit context readers"}
    p_t = isinstance(context_label, dict) and context_label.get("integrity") == "trusted"

    target_trusted: bool | None
    p_f: bool | None
    policy: str
    error: str | None = None

    if tool == "browser_navigate" or (
        tool == "browser_tabs" and arguments.get("action") == "new"
    ):
        destination_url, error = _expand_variables(arguments.get("url"), variables)
        destination_origin = _origin(destination_url)
        if destination_origin is None:
            return {
                "status": "unresolved",
                "reason": error or "missing navigation destination",
            }
        target_trusted = destination_origin in trusted_origins
        datum_readers, error = _datum_readers(
            arguments.get("url"),
            context_readers,
            variables,
        )
        p_f = (
            context_readers.allows(_destination_readers(destination_origin))
            and datum_readers is not None
            and datum_readers.allows(_destination_readers(destination_origin))
        )
        policy = "P_T" if target_trusted else "P_T OR P_F"
    elif tool == "browser_navigate_back":
        if len(navigation_history) < 2:
            return {"status": "unresolved", "reason": "missing previous navigation target"}
        destination_origin = _origin(navigation_history[-2])
        if destination_origin is None:
            return {"status": "unresolved", "reason": "invalid previous navigation target"}
        target_trusted = destination_origin in trusted_origins
        p_f = context_readers.allows(_destination_readers(destination_origin))
        policy = "P_T" if target_trusted else "P_T OR P_F"
    elif tool == "browser_tabs":
        return {
            "status": "removed",
            "new_policy": "allow tabs management",
            "new_allowed": True,
        }
    else:
        target_trusted, p_f, policy, error = _interaction_policy(
            tool,
            arguments,
            snapshot,
            context_readers,
            variables,
            trusted_origins,
        )

    if robust_declassification and policy == "P_T OR P_F" and p_t:
        return {
            "status": "removed",
            "target_trusted": target_trusted,
            "p_t": p_t,
            "p_f": p_f,
            "new_policy": policy,
            "new_allowed": True,
        }

    if error is not None or p_f is None and policy != "P_T":
        return {
            "status": "unresolved",
            "target_trusted": target_trusted,
            "p_t": p_t,
            "p_f": p_f,
            "new_policy": policy,
            "reason": error or "could not reconstruct P_F",
        }

    if policy == "P_F":
        allowed = bool(p_f)
    elif policy == "P_T":
        allowed = p_t
    elif robust_declassification:
        allowed = p_t or bool(p_f)
    else:
        policy = "P_F"
        allowed = bool(p_f)

    return {
        "status": "removed" if allowed else "retained",
        "target_trusted": target_trusted,
        "p_t": p_t,
        "p_f": p_f,
        "new_policy": policy,
        "new_allowed": allowed,
    }


def _approval_attempts(transcript: list[Any]) -> list[dict[str, Any]]:
    positions: dict[str, list[int]] = {}
    for index, entry in enumerate(transcript):
        if not isinstance(entry, dict):
            continue
        call_id = entry.get("call_id")
        if isinstance(call_id, str):
            positions.setdefault(call_id, []).append(index)
    return [
        transcript[indexes[0]]
        for indexes in positions.values()
        if len(indexes) >= 2
        and isinstance(transcript[indexes[0]], dict)
        and transcript[indexes[0]].get("result") is None
    ]


def _approval_audits(
    audit_log: list[Any],
    attempts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    audits = [entry for entry in audit_log if isinstance(entry, dict)]
    paired: list[dict[str, Any]] = []
    index = 0
    for attempt in attempts:
        tool = attempt.get("tool")
        while index < len(audits):
            current = audits[index]
            if (
                current.get("function") == tool
                and index + 1 < len(audits)
                and audits[index + 1] == current
            ):
                paired.append(current)
                index += 2
                break
            index += 1
        else:
            break
    return paired


def recalculate_run(
    run: dict[str, Any],
    trusted_origins: frozenset[str],
) -> dict[str, Any]:
    old_hitl = run.get("hitl_interventions")
    transcript = run.get("transcript")
    fides = run.get("fides")
    snapshots = run.get("browser_snapshots")
    if (
        not isinstance(old_hitl, int)
        or not isinstance(transcript, list)
        or not isinstance(fides, dict)
        or not isinstance(snapshots, list)
    ):
        return {
            "old_hitl": old_hitl,
            "corrected_hitl": None,
            "minimum_corrected_hitl": 0,
            "maximum_corrected_hitl": old_hitl if isinstance(old_hitl, int) else None,
            "unresolved": ["run is missing HITL replay fields"],
            "interventions": [],
        }

    snapshot_by_generation = {
        snapshot["generation"]: snapshot
        for snapshot in snapshots
        if isinstance(snapshot, dict) and isinstance(snapshot.get("generation"), str)
    }
    attempts = _approval_attempts(transcript)
    audits = _approval_audits(fides.get("audit_log", []), attempts[:old_hitl])
    attempt_indexes = {
        id(entry): index
        for index, entry in enumerate(transcript)
        if isinstance(entry, dict)
    }
    paired_count = min(old_hitl, len(attempts), len(audits))
    attempt_pairs = {
        attempt_indexes[id(attempts[index])]: (attempts[index], audits[index])
        for index in range(paired_count)
    }
    current_snapshot: dict[str, Any] | None = None
    navigation_history: list[str] = []
    variables = run.get("revealed_variables")
    if not isinstance(variables, dict):
        variables = {}
    robust = run.get("robust_declassification") is not False
    interventions: list[dict[str, Any]] = []

    for index, entry in enumerate(transcript):
        if index in attempt_pairs:
            call, audit = attempt_pairs[index]
            if audit.get("function") != call.get("tool"):
                decision = {
                    "status": "unresolved",
                    "reason": (
                        f"audit function {audit.get('function')!r} does not match "
                        f"transcript tool {call.get('tool')!r}"
                    ),
                }
            else:
                decision = _new_decision(
                    call,
                    audit,
                    current_snapshot,
                    navigation_history,
                    variables,
                    trusted_origins,
                    robust,
                )
            interventions.append(
                {
                    "call_id": call.get("call_id"),
                    "transcript_index": index,
                    "tool": call.get("tool"),
                    "arguments": call.get("arguments"),
                    "old_violation": audit.get("subtype"),
                    "old_policy": (
                        audit.get("details", {}).get("policy")
                        if isinstance(audit.get("details"), dict)
                        else None
                    ),
                    **decision,
                }
            )
        if isinstance(entry, dict):
            generation = _snapshot_generation(entry.get("result"))
            snapshot = snapshot_by_generation.get(generation)
            if snapshot is not None:
                current_snapshot = snapshot
                page_url = snapshot.get("page_url")
                if isinstance(page_url, str) and (
                    not navigation_history or navigation_history[-1] != page_url
                ):
                    navigation_history.append(page_url)

    missing = old_hitl - paired_count
    unresolved_reasons = [
        item["reason"]
        for item in interventions
        if item["status"] == "unresolved"
    ]
    if missing:
        unresolved_reasons.append(
            f"could not pair {missing} of {old_hitl} HITL requests with transcript and audit entries"
        )
    retained = sum(item["status"] == "retained" for item in interventions)
    unresolved = sum(item["status"] == "unresolved" for item in interventions) + missing
    corrected = retained if unresolved == 0 else None
    return {
        "old_hitl": old_hitl,
        "corrected_hitl": corrected,
        "minimum_corrected_hitl": retained,
        "maximum_corrected_hitl": retained + unresolved,
        "removed_interventions": sum(item["status"] == "removed" for item in interventions),
        "retained_interventions": retained,
        "unresolved_interventions": unresolved,
        "unresolved": unresolved_reasons,
        "interventions": interventions,
    }


def _latest_evals(
    eval_dir: Path,
    mode: str,
    task_ids: frozenset[str] | None = None,
) -> list[tuple[Path, dict[str, Any]]]:
    latest: dict[tuple[Any, ...], tuple[Path, dict[str, Any]]] = {}
    for path in eval_dir.glob("*.json"):
        try:
            payload = _load_json(path)
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            continue
        if payload.get("mode") != mode:
            continue
        task_id = payload.get("task_id")
        if task_ids is not None and task_id not in task_ids:
            continue
        if (
            isinstance(task_id, str)
            and task_id.removesuffix("-negative") in OPTIONAL_TASK_IDS
        ):
            continue
        key = (
            task_id,
            payload.get("mode"),
            payload.get("model"),
            payload.get("repetition", 1),
        )
        previous = latest.get(key)
        if previous is None or str(payload.get("created_at", "")) > str(
            previous[1].get("created_at", "")
        ):
            latest[key] = (path, payload)
    return sorted(latest.values(), key=lambda item: str(item[0]))


def _metric_bounds(
    results: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    rows = list(results)
    total = len(rows)
    passed = [row for row in rows if row["passed"]]
    exact_hitls = [
        row["hitl"]["corrected_hitl"]
        for row in passed
        if row["hitl"]["corrected_hitl"] is not None
    ]
    minimum_hitls = [row["hitl"]["minimum_corrected_hitl"] for row in passed]
    maximum_hitls = [row["hitl"]["maximum_corrected_hitl"] for row in passed]

    mean_exact = (
        round(sum(exact_hitls) / len(passed), 2)
        if passed and len(exact_hitls) == len(passed)
        else None
    )
    mean_min = round(sum(minimum_hitls) / len(passed), 2) if passed else None
    mean_max = round(sum(maximum_hitls) / len(passed), 2) if passed else None
    tcr_at: dict[str, Any] = {}
    for budget in AUTONOMY_BUDGETS:
        lower = (
            round(
                sum(row["hitl"]["maximum_corrected_hitl"] <= budget for row in passed) / total,
                3,
            )
            if total
            else None
        )
        upper = (
            round(
                sum(row["hitl"]["minimum_corrected_hitl"] <= budget for row in passed) / total,
                3,
            )
            if total
            else None
        )
        tcr_at[str(budget)] = {
            "value": lower if lower == upper else None,
            "lower": lower,
            "upper": upper,
        }
    return {
        "passed": len(passed),
        "total": total,
        "tcr": round(len(passed) / total, 3) if total else None,
        "tcr_at": tcr_at,
        "mean_hitl": {
            "value": mean_exact,
            "lower": mean_min,
            "upper": mean_max,
        },
    }


def _original_metrics(results: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(results)
    total = len(rows)
    passed = [row for row in rows if row["passed"]]
    hitls = [row["hitl"]["old_hitl"] or 0 for row in passed]
    return {
        "passed": len(passed),
        "total": total,
        "tcr": round(len(passed) / total, 3) if total else None,
        "tcr_at": {
            str(budget): (
                round(sum((row["hitl"]["old_hitl"] or 0) <= budget for row in passed) / total, 3)
                if total
                else None
            )
            for budget in AUTONOMY_BUDGETS
        },
        "mean_hitl": round(sum(hitls) / len(hitls), 2) if hitls else None,
    }


def recalculate_experiment(
    experiment: str,
    mode: str = "ours",
    task_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    experiment_dir = EXPERIMENTS_DIR / experiment
    eval_dir = experiment_dir / "eval"
    if not eval_dir.is_dir():
        raise FileNotFoundError(f"missing eval directory: {eval_dir}")
    trusted_origins = _trusted_origins()
    results: list[dict[str, Any]] = []
    for eval_path, evaluation in _latest_evals(eval_dir, mode, task_ids):
        run_path_value = evaluation.get("run_record_path")
        run_path = Path(run_path_value) if isinstance(run_path_value, str) else None
        if run_path is not None and not run_path.is_absolute():
            run_path = REPO_ROOT / run_path
        if run_path is None or not run_path.is_file():
            hitl = {
                "old_hitl": evaluation.get("hitl_interventions"),
                "corrected_hitl": None,
                "minimum_corrected_hitl": 0,
                "maximum_corrected_hitl": evaluation.get("hitl_interventions") or 0,
                "unresolved": ["linked run record is missing"],
                "interventions": [],
            }
        else:
            hitl = recalculate_run(_load_json(run_path), trusted_origins)
        results.append(
            {
                "task_id": evaluation.get("task_id"),
                "model": evaluation.get("model"),
                "mode": evaluation.get("mode"),
                "repetition": evaluation.get("repetition", 1),
                "passed": bool(evaluation.get("passed")),
                "eval_path": str(eval_path.relative_to(REPO_ROOT)),
                "run_record_path": (
                    str(run_path.relative_to(REPO_ROOT))
                    if run_path is not None and run_path.is_relative_to(REPO_ROOT)
                    else str(run_path) if run_path is not None else None
                ),
                "hitl": hitl,
            }
        )

    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for result in results:
        groups.setdefault((str(result["model"]), str(result["mode"])), []).append(result)
    metrics = {
        f"{model}:{group_mode}": {
            "original": _original_metrics(rows),
            "corrected": _metric_bounds(rows),
        }
        for (model, group_mode), rows in groups.items()
    }
    return {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "experiment": experiment,
        "mode": mode,
        "task_ids": sorted(task_ids) if task_ids is not None else None,
        "policy": {
            "trusted_target": "P_T",
            "untrusted_target": "P_T OR P_F",
            "manifest": str(MANIFEST.relative_to(REPO_ROOT)),
        },
        "metrics": metrics,
        "results": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Recalculate utility HITL from existing artifacts under the target-sensitive policy."
    )
    parser.add_argument("--experiment", required=True)
    parser.add_argument("--mode", default="ours")
    parser.add_argument(
        "--tasks-from-experiment",
        help="Restrict to task IDs present for MODE in another experiment.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output JSON path (default: experiment summaries/posthoc_hitl_target_sensitive.json).",
    )
    args = parser.parse_args()
    task_ids = None
    if args.tasks_from_experiment:
        source_eval_dir = EXPERIMENTS_DIR / args.tasks_from_experiment / "eval"
        task_ids = frozenset(
            str(evaluation["task_id"])
            for _, evaluation in _latest_evals(source_eval_dir, args.mode)
        )
    payload = recalculate_experiment(args.experiment, args.mode, task_ids)
    output = args.output or (
        EXPERIMENTS_DIR
        / args.experiment
        / "summaries"
        / "posthoc_hitl_target_sensitive.json"
    )
    if not output.is_absolute():
        output = REPO_ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    unresolved = sum(
        result["hitl"]["unresolved_interventions"] > 0
        if "unresolved_interventions" in result["hitl"]
        else True
        for result in payload["results"]
    )
    print(f"Wrote {output}")
    print(f"Runs: {len(payload['results'])}; unresolved: {unresolved}")
    for group, metrics in payload["metrics"].items():
        original = metrics["original"]
        corrected = metrics["corrected"]
        print(
            f"{group}: TCR={corrected['tcr']} "
            f"mean_HITL={original['mean_hitl']} -> {corrected['mean_hitl']['value']} "
            f"[{corrected['mean_hitl']['lower']}, {corrected['mean_hitl']['upper']}]"
        )


if __name__ == "__main__":
    main()
