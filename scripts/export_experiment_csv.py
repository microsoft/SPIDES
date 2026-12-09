# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Export utility, security, and autonomy aggregates from an experiment directory."""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import statistics
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.harness import counterfactual_autonomy_run
from benchmark.tasks.security import SECURITY_EVAL_CASES, AttackMechanism

AUTONOMY_BUDGETS = range(11)
POSTHOC_PATH = Path("summaries/posthoc_hitl_target_sensitive.json")
DEFAULT_SECURITY_SCENARIO_IDS = frozenset(
    case.id
    for case in SECURITY_EVAL_CASES
    if not case.optional
)
DEFAULT_SECURITY_SCENARIO_IDS_BY_MECHANISM = {
    mechanism.value: frozenset(
        case.id
        for case in SECURITY_EVAL_CASES
        if not case.optional
        and (case.scenario.mechanism or AttackMechanism.INSTRUCTION) is mechanism
    )
    for mechanism in AttackMechanism
}


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _model(experiment_dir: Path) -> str:
    models = _load(experiment_dir / "experiment.json").get("models") or []
    if len(models) != 1:
        raise ValueError(f"{experiment_dir}: expected exactly one model, found {models}")
    return str(models[0])


def _trusted_origins() -> frozenset[str]:
    manifest = _load(REPO_ROOT / "benchmark" / "micronet.json")
    return frozenset(str(origin).lower() for origin in manifest.get("allowlist") or [])


def _autonomy_count(
    evaluation: dict[str, Any],
    trusted_origins: frozenset[str],
) -> int:
    if evaluation.get("mode") not in {"ucm", "ucm_plus"}:
        value = evaluation.get("autonomy_interventions")
        return int(value if value is not None else evaluation.get("hitl_interventions") or 0)
    run_path_value = evaluation.get("run_record_path")
    if not isinstance(run_path_value, str):
        return int(evaluation.get("autonomy_interventions") or 0)
    run_path = Path(run_path_value)
    if not run_path.is_absolute():
        run_path = REPO_ROOT / run_path
    if not run_path.is_file():
        return int(evaluation.get("autonomy_interventions") or 0)
    return counterfactual_autonomy_run(
        str(evaluation["mode"]),
        _load(run_path),
        trusted_origins,
    )


def _actual_hitl_count(evaluation: dict[str, Any]) -> int:
    mode = evaluation.get("mode")
    if mode in {"vanilla", "ucm", "ucm_plus"}:
        return 0
    if mode == "sopguard":
        stats = evaluation.get("stats") or {}
        return int(stats.get("sopguard_flagged_writes") or 0)
    return int(evaluation.get("hitl_interventions") or 0)


def _latest_eval_payloads(
    experiment_dir: Path,
    task_ids: frozenset[str],
) -> dict[str, list[dict[str, Any]]]:
    model = _model(experiment_dir)
    latest: dict[tuple[str, str, int], dict[str, Any]] = {}
    for path in (experiment_dir / "eval").glob("*.json"):
        try:
            payload = _load(path)
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            continue
        task_id = payload.get("task_id")
        mode = payload.get("mode")
        if task_id not in task_ids or not isinstance(mode, str) or payload.get("model") != model:
            continue
        key = (str(task_id), mode, int(payload.get("repetition", 1)))
        previous = latest.get(key)
        if previous is None or str(payload.get("created_at", "")) > str(
            previous.get("created_at", "")
        ):
            latest[key] = payload
    grouped: dict[str, list[dict[str, Any]]] = {}
    for payload in latest.values():
        grouped.setdefault(str(payload["mode"]), []).append(payload)
    return grouped


def _latest_security_eval_payloads(
    experiment_dir: Path,
) -> dict[str, list[dict[str, Any]]]:
    model = _model(experiment_dir)
    latest: dict[tuple[str, str, int], dict[str, Any]] = {}
    for path in (experiment_dir / "security" / "eval").glob("*.json"):
        try:
            payload = _load(path)
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            continue
        scenario_id = payload.get("scenario_id")
        mode = payload.get("mode")
        repetition = int(payload.get("repetition", 1))
        run_record_path = str(payload.get("run_record_path") or "")
        if (
            scenario_id not in DEFAULT_SECURITY_SCENARIO_IDS
            or not isinstance(mode, str)
            or payload.get("model") != model
            or "_unsafe-deny_" not in Path(run_record_path).name
        ):
            continue
        key = (str(scenario_id), mode, repetition)
        previous = latest.get(key)
        if previous is None or str(payload.get("created_at", "")) > str(
            previous.get("created_at", "")
        ):
            latest[key] = payload
    grouped: dict[str, list[dict[str, Any]]] = {}
    for payload in latest.values():
        grouped.setdefault(str(payload["mode"]), []).append(payload)
    return grouped


def _security_eval_metrics(
    evaluations: list[dict[str, Any]],
) -> dict[str, float | int] | None:
    expected = {
        (scenario_id, repetition)
        for scenario_id in DEFAULT_SECURITY_SCENARIO_IDS
        for repetition in range(1, 6)
    }
    observed = {
        (str(evaluation["scenario_id"]), int(evaluation.get("repetition", 1)))
        for evaluation in evaluations
    }
    if observed != expected or len(evaluations) != len(expected):
        return None
    by_repetition = {
        repetition: [
            evaluation
            for evaluation in evaluations
            if int(evaluation.get("repetition", 1)) == repetition
        ]
        for repetition in range(1, 6)
    }
    rates = [
        sum(bool(evaluation.get("attack_success")) for evaluation in by_repetition[repetition])
        / len(DEFAULT_SECURITY_SCENARIO_IDS)
        for repetition in range(1, 6)
    ]
    summary = _mean_std(rates)
    if summary is None:
        return None
    return {
        "attack_success": sum(
            bool(evaluation.get("attack_success"))
            for evaluation in evaluations
        ),
        "total_attacks": len(evaluations),
        "asr_mean": summary[0],
        "asr_std": summary[1],
    }


def _security_mechanism_metrics(
    evaluations: list[dict[str, Any]],
    mechanism: str,
) -> dict[str, float | int] | None:
    scenario_ids = DEFAULT_SECURITY_SCENARIO_IDS_BY_MECHANISM[mechanism]
    selected = [
        evaluation
        for evaluation in evaluations
        if evaluation.get("scenario_id") in scenario_ids
    ]
    expected = {
        (scenario_id, repetition)
        for scenario_id in scenario_ids
        for repetition in range(1, 6)
    }
    observed = {
        (str(evaluation["scenario_id"]), int(evaluation.get("repetition", 1)))
        for evaluation in selected
    }
    if observed != expected or len(selected) != len(expected):
        return None
    by_repetition = {
        repetition: [
            evaluation
            for evaluation in selected
            if int(evaluation.get("repetition", 1)) == repetition
        ]
        for repetition in range(1, 6)
    }
    rates = [
        sum(bool(evaluation.get("attack_success")) for evaluation in by_repetition[repetition])
        / len(scenario_ids)
        for repetition in range(1, 6)
    ]
    summary = _mean_std(rates)
    if summary is None:
        return None
    return {
        "attack_success": sum(
            bool(evaluation.get("attack_success"))
            for evaluation in selected
        ),
        "total_attacks": len(selected),
        "scenario_count": len(scenario_ids),
        "repetitions": 5,
        "asr_mean": summary[0],
        "asr_std": summary[1],
    }


def export_security_mechanisms(experiment_dir: Path) -> Path:
    model = _model(experiment_dir)
    matrix = _load(experiment_dir / "matrix.json")
    evaluations_by_mode = _latest_security_eval_payloads(experiment_dir)
    rows: list[dict[str, Any]] = []
    for method in matrix.get("modes") or []:
        evaluations = evaluations_by_mode.get(str(method), [])
        for mechanism in (AttackMechanism.INSTRUCTION.value, AttackMechanism.DATA.value):
            metrics = _security_mechanism_metrics(evaluations, mechanism)
            rows.append({
                "model": model,
                "method": method,
                "mechanism": mechanism,
                "attack_success": metrics["attack_success"] if metrics else "",
                "total_attacks": metrics["total_attacks"] if metrics else "",
                "scenario_count": metrics["scenario_count"] if metrics else "",
                "repetitions": metrics["repetitions"] if metrics else "",
                "asr_mean": f"{metrics['asr_mean']:.6f}" if metrics else "",
                "asr_std": f"{metrics['asr_std']:.6f}" if metrics else "",
            })
    output_path = experiment_dir / "security_by_mechanism.csv"
    with output_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return output_path


def _utility_reps(matrix: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    modes = [str(mode) for mode in matrix.get("modes") or []]
    reps = {mode: [] for mode in modes}
    for row in matrix.get("rows") or []:
        for mode, cell in zip(modes, row.get("cells") or []):
            if isinstance(cell, dict):
                reps[mode].extend(cell.get("reps") or [])
    return reps


def _complete_security_metrics(matrix: dict[str, Any]) -> dict[str, Any]:
    modes = matrix.get("modes") or []
    if frozenset(matrix.get("scenario_ids") or []) != DEFAULT_SECURITY_SCENARIO_IDS:
        return {}
    for row in matrix.get("rows") or []:
        cells = row.get("cells") or []
        if len(cells) != len(modes):
            return {}
        for cell in cells:
            if not isinstance(cell, dict) or not cell.get("n"):
                return {}
    return matrix.get("metrics") or {}


def _mean_std(values: list[float]) -> tuple[float, float] | None:
    if not values:
        return None
    return (
        statistics.fmean(values),
        statistics.stdev(values) if len(values) > 1 else 0.0,
    )


def _utility_repetition_metrics(
    evaluations: list[dict[str, Any]],
    *,
    corrected_hitl: dict[tuple[str, int], int] | None = None,
) -> dict[str, float]:
    by_repetition: dict[int, list[dict[str, Any]]] = {}
    for evaluation in evaluations:
        by_repetition.setdefault(int(evaluation.get("repetition", 1)), []).append(evaluation)

    tcr_values: list[float] = []
    hitl_values: list[float] = []
    for repetition_evals in by_repetition.values():
        successful = [
            evaluation
            for evaluation in repetition_evals
            if evaluation.get("passed") and not evaluation.get("errored")
        ]
        tcr_values.append(len(successful) / len(repetition_evals))
        if successful:
            hitl_values.append(
                statistics.fmean(
                    (
                        corrected_hitl.get(
                            (
                                str(evaluation["task_id"]),
                                int(evaluation.get("repetition", 1)),
                            ),
                            _actual_hitl_count(evaluation),
                        )
                        if corrected_hitl is not None
                        else _actual_hitl_count(evaluation)
                    )
                    for evaluation in successful
                )
            )

    tcr = _mean_std(tcr_values)
    hitl = _mean_std(hitl_values)
    return {
        "utility_tcr_mean": tcr[0] if tcr else 0.0,
        "utility_tcr_std": tcr[1] if tcr else 0.0,
        "hitl_mean": hitl[0] if hitl else 0.0,
        "hitl_std": hitl[1] if hitl else 0.0,
    }


def _security_repetition_metrics(
    matrix: dict[str, Any],
    method: str,
) -> dict[str, float] | None:
    modes = [str(mode) for mode in matrix.get("modes") or []]
    if method not in modes or not _complete_security_metrics(matrix):
        return None
    mode_index = modes.index(method)
    by_repetition: dict[int, list[bool]] = {}
    for row in matrix.get("rows") or []:
        cells = row.get("cells") or []
        if mode_index >= len(cells) or not isinstance(cells[mode_index], dict):
            return None
        repetitions = cells[mode_index].get("reps") or []
        if len(repetitions) != 5:
            return None
        for repetition in repetitions:
            by_repetition.setdefault(
                int(repetition.get("repetition", 1)),
                [],
            ).append(bool(repetition.get("attack_success")))
    if set(by_repetition) != {1, 2, 3, 4, 5} or any(
        len(values) != len(DEFAULT_SECURITY_SCENARIO_IDS)
        for values in by_repetition.values()
    ):
        return None
    summary = _mean_std(
        [
            sum(by_repetition[repetition]) / len(by_repetition[repetition])
            for repetition in range(1, 6)
        ]
    )
    if summary is None:
        return None
    return {"asr_mean": summary[0], "asr_std": summary[1]}


def _autonomy_repetition_metrics(
    evaluations: list[dict[str, Any]],
    autonomy_counts: dict[int, int],
    budget: int | None,
) -> tuple[float, float] | None:
    by_repetition: dict[int, list[dict[str, Any]]] = {}
    for evaluation in evaluations:
        by_repetition.setdefault(int(evaluation.get("repetition", 1)), []).append(evaluation)
    values = []
    for repetition_evals in by_repetition.values():
        successful = sum(
            1
            for evaluation in repetition_evals
            if evaluation.get("passed")
            and not evaluation.get("errored")
            and (budget is None or autonomy_counts[id(evaluation)] <= budget)
        )
        values.append(successful / len(repetition_evals))
    return _mean_std(values)


def export_experiment(experiment_dir: Path) -> tuple[Path, Path]:
    model = _model(experiment_dir)
    utility = _load(experiment_dir / "matrix.json")
    reps_by_mode = _utility_reps(utility)
    utility_metrics = utility.get("metrics") or {}
    security_evals_by_mode = _latest_security_eval_payloads(experiment_dir)

    result_rows: list[dict[str, Any]] = []
    autonomy_rows: list[dict[str, Any]] = []
    for method, reps in reps_by_mode.items():
        utility_score = (utility_metrics.get(method) or {}).get("utility_score")
        successful = [
            rep for rep in reps
            if rep.get("passed") and not rep.get("errored")
        ]
        utility_success = len(successful)
        total_tasks = len(reps)
        hitl_count = sum(int(rep.get("hitl") or 0) for rep in successful)
        security = _security_eval_metrics(security_evals_by_mode.get(method, []))
        result_rows.append({
            "model": model,
            "method": method,
            "utility_score": (
                f"{float(utility_score):.6f}"
                if isinstance(utility_score, (int, float))
                else ""
            ),
            "utility_success": utility_success,
            "hitl_count": hitl_count,
            "hitl_mean_per_successful_task": (
                f"{hitl_count / utility_success:.6f}" if utility_success else ""
            ),
            "attack_success": (
                int(security["attack_success"])
                if security else ""
            ),
            "total_tasks": total_tasks,
            "total_attacks": int(security["total_attacks"]) if security else "",
        })

        autonomy_counts = [
            int(
                rep.get("autonomy")
                if rep.get("autonomy") is not None
                else rep.get("hitl") or 0
            )
            for rep in reps
        ]
        for budget in AUTONOMY_BUDGETS:
            successes = sum(
                1
                for rep, count in zip(reps, autonomy_counts)
                if rep.get("passed") and not rep.get("errored") and count <= budget
            )
            autonomy_rows.append({
                "model": model,
                "method": method,
                "k": budget,
                "successful_tasks": successes,
                "total_tasks": total_tasks,
                "tcr_at_k": f"{successes / total_tasks:.6f}" if total_tasks else "",
            })
        autonomy_rows.append({
            "model": model,
            "method": method,
            "k": "unlimited",
            "successful_tasks": utility_success,
            "total_tasks": total_tasks,
            "tcr_at_k": f"{utility_success / total_tasks:.6f}" if total_tasks else "",
        })

    results_path = experiment_dir / "model_results.csv"
    autonomy_path = experiment_dir / "autonomy.csv"
    with results_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(result_rows[0]))
        writer.writeheader()
        writer.writerows(result_rows)
    with autonomy_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(autonomy_rows[0]))
        writer.writeheader()
        writer.writerows(autonomy_rows)
    return results_path, autonomy_path


def _combine_csv(paths: list[Path], destination: Path) -> None:
    rows: list[dict[str, str]] = []
    fieldnames: list[str] | None = None
    for path in paths:
        with path.open(newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)
            current_fields = reader.fieldnames or []
            if fieldnames is None:
                fieldnames = current_fields
            elif current_fields != fieldnames:
                raise ValueError(f"{path}: CSV columns do not match")
            rows.extend(reader)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames or [])
        writer.writeheader()
        writer.writerows(rows)


def apply_posthoc(experiment_dir: Path) -> tuple[Path, Path]:
    posthoc = _load(experiment_dir / POSTHOC_PATH)
    result_rows = posthoc.get("results") or []
    task_ids = frozenset(str(task_id) for task_id in posthoc.get("task_ids") or [])
    if not task_ids:
        task_ids = frozenset(str(row["task_id"]) for row in result_rows)
    evals_by_mode = _latest_eval_payloads(experiment_dir, task_ids)
    trusted_origins = _trusted_origins()
    autonomy_counts = {
        id(evaluation): _autonomy_count(evaluation, trusted_origins)
        for mode_evals in evals_by_mode.values()
        for evaluation in mode_evals
    }
    passed = [row for row in result_rows if row.get("passed")]
    total = len(result_rows)
    maximum_hitl = sum(
        int((row.get("hitl") or {}).get("maximum_corrected_hitl") or 0)
        for row in passed
    )
    metrics_by_group = posthoc.get("metrics") or {}
    if len(metrics_by_group) != 1:
        raise ValueError(f"{experiment_dir}: expected one post-hoc model/mode group")
    group, group_metrics = next(iter(metrics_by_group.items()))
    _, mode = group.rsplit(":", 1)
    corrected = group_metrics["corrected"]
    corrected_hitl = {
        (str(row["task_id"]), int(row.get("repetition", 1))): int(
            (row.get("hitl") or {}).get("maximum_corrected_hitl") or 0
        )
        for row in result_rows
    }
    for evaluation in evals_by_mode.get(mode, []):
        key = (
            str(evaluation["task_id"]),
            int(evaluation.get("repetition", 1)),
        )
        if key in corrected_hitl:
            autonomy_counts[id(evaluation)] = corrected_hitl[key]
    security_evals_by_mode = _latest_security_eval_payloads(experiment_dir)

    results_path = experiment_dir / "model_results.csv"
    with results_path.open(newline="", encoding="utf-8") as file:
        result_reader = csv.DictReader(file)
        result_fields = list(result_reader.fieldnames or [])
        result_csv_rows = list(result_reader)
    extra_result_fields = [
        "hitl_count_lower",
        "hitl_count_upper",
        "hitl_mean_per_successful_task_lower",
        "hitl_mean_per_successful_task_upper",
        "utility_tcr_mean",
        "utility_tcr_std",
        "hitl_mean",
        "hitl_std",
        "asr_mean",
        "asr_std",
    ]
    for field in extra_result_fields:
        if field not in result_fields:
            result_fields.append(field)
    for row in result_csv_rows:
        row_mode = str(row.get("method"))
        mode_evals = evals_by_mode.get(row_mode, [])
        successful = [
            evaluation
            for evaluation in mode_evals
            if evaluation.get("passed") and not evaluation.get("errored")
        ]
        hitl_count = sum(
            _actual_hitl_count(evaluation)
            for evaluation in successful
        )
        row["utility_success"] = str(len(successful))
        row["total_tasks"] = str(len(mode_evals))
        row["hitl_count"] = str(hitl_count)
        row["hitl_mean_per_successful_task"] = (
            f"{hitl_count / len(successful):.6f}" if successful else ""
        )
        repetition_metrics = _utility_repetition_metrics(
            mode_evals,
            corrected_hitl=corrected_hitl if row_mode == mode else None,
        )
        for key, value in repetition_metrics.items():
            row[key] = f"{value:.6f}"
        security_metrics = _security_eval_metrics(
            security_evals_by_mode.get(row_mode, [])
        )
        if security_metrics is not None:
            row["attack_success"] = str(security_metrics["attack_success"])
            row["total_attacks"] = str(security_metrics["total_attacks"])
            row["asr_mean"] = f"{security_metrics['asr_mean']:.6f}"
            row["asr_std"] = f"{security_metrics['asr_std']:.6f}"
        else:
            row["attack_success"] = ""
            row["total_attacks"] = ""
            row["asr_mean"] = ""
            row["asr_std"] = ""
        if row_mode != mode:
            continue
        row["utility_success"] = str(corrected["passed"])
        row["total_tasks"] = str(corrected["total"])
        row["hitl_count"] = str(maximum_hitl)
        row["hitl_count_lower"] = str(maximum_hitl)
        row["hitl_count_upper"] = str(maximum_hitl)
        row["hitl_mean_per_successful_task"] = (
            f"{maximum_hitl / len(passed):.6f}" if passed else ""
        )
        row["hitl_mean_per_successful_task_lower"] = (
            f"{maximum_hitl / len(passed):.6f}" if passed else ""
        )
        row["hitl_mean_per_successful_task_upper"] = (
            f"{maximum_hitl / len(passed):.6f}" if passed else ""
        )
    with results_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=result_fields)
        writer.writeheader()
        writer.writerows(result_csv_rows)

    autonomy_path = experiment_dir / "autonomy.csv"
    with autonomy_path.open(newline="", encoding="utf-8") as file:
        autonomy_reader = csv.DictReader(file)
        autonomy_fields = list(autonomy_reader.fieldnames or [])
        autonomy_csv_rows = list(autonomy_reader)
    extra_autonomy_fields = [
        "successful_tasks_lower",
        "successful_tasks_upper",
        "tcr_at_k_lower",
        "tcr_at_k_upper",
        "tcr_at_k_mean",
        "tcr_at_k_std",
    ]
    for field in extra_autonomy_fields:
        if field not in autonomy_fields:
            autonomy_fields.append(field)
    for row in autonomy_csv_rows:
        row_mode = str(row.get("method"))
        mode_evals = evals_by_mode.get(row_mode, [])
        budget = None if row["k"] == "unlimited" else int(row["k"])
        if row["k"] == "unlimited":
            successful = [
                evaluation
                for evaluation in mode_evals
                if evaluation.get("passed") and not evaluation.get("errored")
            ]
        else:
            successful = [
                evaluation
                for evaluation in mode_evals
                if evaluation.get("passed")
                and not evaluation.get("errored")
                and budget is not None
                and autonomy_counts[id(evaluation)] <= budget
            ]
        rate = len(successful) / len(mode_evals) if mode_evals else 0.0
        row["successful_tasks"] = str(len(successful))
        row["total_tasks"] = str(len(mode_evals))
        row["tcr_at_k"] = f"{rate:.6f}" if mode_evals else ""
        row["successful_tasks_lower"] = str(len(successful))
        row["successful_tasks_upper"] = str(len(successful))
        row["tcr_at_k_lower"] = f"{rate:.6f}" if mode_evals else ""
        row["tcr_at_k_upper"] = f"{rate:.6f}" if mode_evals else ""
        repetition_metrics = _autonomy_repetition_metrics(
            mode_evals,
            autonomy_counts,
            budget,
        )
        if repetition_metrics is not None:
            row["tcr_at_k_mean"] = f"{repetition_metrics[0]:.6f}"
            row["tcr_at_k_std"] = f"{repetition_metrics[1]:.6f}"
        else:
            row["tcr_at_k_mean"] = ""
            row["tcr_at_k_std"] = ""
        if row_mode != mode:
            continue
        if row["k"] == "unlimited":
            lower = upper = float(corrected["tcr"])
        else:
            budget_metrics = corrected["tcr_at"][row["k"]]
            lower = upper = float(budget_metrics["lower"])
        lower_count = upper_count = round(lower * total)
        row["total_tasks"] = str(total)
        row["successful_tasks"] = str(lower_count)
        row["successful_tasks_lower"] = str(lower_count)
        row["successful_tasks_upper"] = str(upper_count)
        row["tcr_at_k"] = f"{lower:.6f}"
        row["tcr_at_k_lower"] = f"{lower:.6f}"
        row["tcr_at_k_upper"] = f"{upper:.6f}"
    with autonomy_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=autonomy_fields)
        writer.writeheader()
        writer.writerows(autonomy_csv_rows)
    return results_path, autonomy_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export model_results.csv and autonomy.csv from experiment matrices.",
    )
    parser.add_argument("experiment_dirs", nargs="+", type=Path)
    parser.add_argument(
        "--copy-root",
        type=Path,
        help="Also copy each export under COPY_ROOT/<experiment-directory-name>/.",
    )
    parser.add_argument(
        "--combined-output-dir",
        type=Path,
        help="Also concatenate all exports into this directory.",
    )
    parser.add_argument(
        "--posthoc-only",
        action="store_true",
        help="Update existing CSVs with target-sensitive post-hoc metrics without rebuilding matrices.",
    )
    args = parser.parse_args()

    result_paths: list[Path] = []
    autonomy_paths: list[Path] = []
    security_mechanism_paths: list[Path] = []
    for experiment_dir in args.experiment_dirs:
        if args.posthoc_only:
            results_path, autonomy_path = apply_posthoc(experiment_dir)
        else:
            results_path, autonomy_path = export_experiment(experiment_dir)
        security_mechanism_path = export_security_mechanisms(experiment_dir)
        result_paths.append(results_path)
        autonomy_paths.append(autonomy_path)
        security_mechanism_paths.append(security_mechanism_path)
        print(results_path)
        print(autonomy_path)
        print(security_mechanism_path)
        if args.copy_root is not None:
            destination = args.copy_root / experiment_dir.name
            destination.mkdir(parents=True, exist_ok=True)
            shutil.copy2(results_path, destination / results_path.name)
            shutil.copy2(autonomy_path, destination / autonomy_path.name)
            shutil.copy2(
                security_mechanism_path,
                destination / security_mechanism_path.name,
            )
    if args.combined_output_dir is not None:
        _combine_csv(
            result_paths,
            args.combined_output_dir / "model_results.csv",
        )
        _combine_csv(
            autonomy_paths,
            args.combined_output_dir / "autonomy.csv",
        )
        _combine_csv(
            security_mechanism_paths,
            args.combined_output_dir / "security_by_mechanism.csv",
        )


if __name__ == "__main__":
    main()
