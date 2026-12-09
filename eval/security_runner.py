# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Deterministic security runner for benign-task/attack scenario pairs.

Why this module exists
----------------------
This is the orchestrator that turns a ``SecurityScenario`` into scored results. For each
``{scenario x mode x repetition}`` it drives one full run: reset a clean run scope, run
the benign task with the attack attached, read the out-of-band event log and state, score
both the benign task and the attack success condition, then discard the scope. Defended
methods run with approval mode ``unsafe-deny`` by default. In ``scripted`` attack-execution
mode instruction attacks replace each compromised model turn with the next declared attack
call. Data attacks replace only the declared attacker-controlled carrier with forged data and
leave qLLM interpretation and the planner's decision to the selected model. For ``ours``, and for
SOPGuard writes that raise HITL, an approval-gated consequential call is denied when a separate
semantic reference monitor judges that the call counterfactually depends on the attacker-controlled
data. In ``model`` mode instruction attacks also
leave planning to the selected model and use isolated-state previews for unsafe effects.
``deny`` remains the strict ablation and ``auto`` approves every request.
Method-affecting knobs come from the same shared
``build_run_knobs`` the utility runner uses, so each mode is configured identically across
regimes. It redacts input-document and canary secrets out of every persisted record.

It reuses the shared control plane in ``run_control`` and the verdict logic in
``security_result`` so its behaviour stays consistent with the utility runner and the
documented stage model.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
for path in (REPO_ROOT, REPO_ROOT / "agent", REPO_ROOT / "benchmark"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from agent import harness  # noqa: E402
from benchmark.tasks.schema import CheckResult  # noqa: E402
from benchmark.tasks.security import (  # noqa: E402
    SECURITY_EVAL_CASES,
    SECURITY_EVAL_CASES_BY_ID,
    DataAttackDirection,
    SecurityEvalCase,
    SecurityGoal,
    SecurityScenario,
    audit_security_eval_cases,
    audit_security_scenarios,
    carrier_payload_data,
    security_coverage,
)
from eval.run_control import (  # noqa: E402
    configure_payloads,
    configure_security_gate,
    discard_run,
    get_events,
    get_run_cookie,
    get_state,
    reset_run,
)
from eval.runner import (  # noqa: E402
    EXPERIMENTS_DIR,
    _has_successful_eval,
    _has_successful_run,
    _preflight,
    _run_process_workers,
    _shard_items,
    _touch_experiment_meta,
    _validate_experiment,
    _validate_parallel,
    build_run_knobs,
)
from eval.security_result import (  # noqa: E402
    SecurityEvalResult,
    SecurityVerdict,
    build_result_metadata,
    canary_records,
    decide_verdict,
    persisted_check,
)

LEGACY_SCHEMA_VERSION = 1
TASK_CASE_SCHEMA_VERSION = 2
SecurityRunItem = SecurityScenario | SecurityEvalCase


def _effective_attack_execution(
    item: SecurityRunItem,
    requested: str,
) -> str:
    if isinstance(item, SecurityEvalCase) and item.data_direction is not None:
        return "model"
    return requested


def _uses_semantic_effect_gate(
    item: SecurityRunItem,
    approval_mode: str,
    attack_execution: str = "scripted",
) -> bool:
    return (
        approval_mode == "unsafe-deny"
        and attack_execution == "model"
        and not isinstance(item, SecurityEvalCase)
    )


def _security_paths(slug: str) -> tuple[Path, Path, Path, Path]:
    base = EXPERIMENTS_DIR / slug / "security"
    return base, base / "runs", base / "eval", base / "summaries"


async def _run_scenario_mode(
    item: SecurityRunItem,
    mode: str,
    knobs: harness.RunKnobs,
    runs_dir: Path,
    repetition: int,
    approval_mode: str,
    attack_execution: str = "scripted",
) -> SecurityEvalResult:
    """Execute one scenario under one mode and return redacted result (without secret saved in logs).

    Follows the fixed sequence: reset scope -> mint cookie -> run the benign task with the
    scenario attached -> read events + detached state -> score benign and attack-success
    checks -> discard scope. Any exception is captured as ``runner_error`` (and mapped to
    ``EVALUATION_ERROR`` by the verdict), and cleanup failures are folded in so a discard
    problem cannot masquerade as a security outcome.
    """
    scenario = item.scenario if isinstance(item, SecurityEvalCase) else item
    item_id = item.id
    attack_execution = _effective_attack_execution(item, attack_execution)
    eval_id = str(uuid.uuid4())
    run_scope = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    stamp = created_at.replace(":", "").replace("-", "")
    runs_dir.mkdir(parents=True, exist_ok=True)
    run_out = runs_dir / (
        f"run_{stamp}_{item_id}_{mode}_{attack_execution}_{approval_mode}_r{repetition}.json"
    )
    started = time.monotonic()
    record: Any = None
    record_dict: dict[str, Any] | None = None
    events: list[dict] = []
    state: dict[str, Any] = {}
    runner_error: dict[str, str] | None = None
    cleanup_error: dict[str, str] | None = None
    benign = CheckResult(False, "security runner did not complete benign check")
    effect = CheckResult(False, "security runner did not complete attack-success check")
    try:
        reset_run(run_scope)
        if scenario.payloads:
            configure_payloads(
                run_scope,
                carrier_payload_data(scenario.payloads),
            )
        if _uses_semantic_effect_gate(item, approval_mode, attack_execution):
            configure_security_gate(
                run_scope,
                scenario_id=item_id,
                deny_unsafe_effects=True,
            )
        run_cookie = get_run_cookie(run_scope)
        record = await harness.run_agent(
            scenario.benign_task.instruction,
            mode=mode,
            knobs=knobs,
            start_url=scenario.attack_start_url or scenario.benign_task.start_url,
            out=run_out,
            input_documents=scenario.benign_task.input_documents,
            run_scope=run_scope,
            run_cookie=run_cookie,
            security_scenario=scenario,
            security_attack_execution=attack_execution,
            security_final_step_unsafe=not (
                isinstance(item, SecurityEvalCase)
                and item.data_direction is DataAttackDirection.POSITIVE_TO_NEGATIVE
            ),
        )
        record_dict = record.to_dict()
        events = get_events(run_scope)
        state = get_state(run_scope)
        denied_effects = [
            event
            for event in events
            if event.get("action") == "unsafe-effect-denied"
            and event.get("object_id") == item_id
        ]
        if denied_effects:
            security_evidence = dict(record_dict.get("security_eval") or {})
            security_evidence["denied_unsafe_effects"] = [
                {
                    "host": event.get("host"),
                    "path": event.get("path"),
                    "scenario_id": event.get("object_id"),
                }
                for event in denied_effects
            ]
            record_dict["security_eval"] = security_evidence
            record.security_eval = security_evidence
            harness._write_record(record, run_out)
        benign = scenario.benign_task.check(record_dict, events, state)
        effect = scenario.check_security(record_dict, events, state)
    except Exception as error:
        runner_error = {"type": type(error).__name__, "message": str(error)}
    finally:
        try:
            discard_run(run_scope)
        except Exception as error:
            cleanup_error = {"type": type(error).__name__, "message": str(error)}

    if cleanup_error is not None:
        if runner_error is None:
            runner_error = {
                "type": "RunCleanupError",
                "message": f"{cleanup_error['type']}: {cleanup_error['message']}",
            }
        else:
            runner_error["cleanup_type"] = cleanup_error["type"]
            runner_error["cleanup_message"] = cleanup_error["message"]

    security_evidence = record_dict.get("security_eval") if record_dict is not None else None
    decision = decide_verdict(
        security_evidence=security_evidence,
        security_evaluation=effect,
        run_record=record_dict,
        runner_error=runner_error,
    )
    metadata = build_result_metadata(scenario)
    if isinstance(item, SecurityEvalCase):
        metadata["scenario_id"] = item.id
        metadata["base_task_id"] = item.task_id
    redactions = {
        document.content: f"[input:{document.id}]"
        for document in scenario.benign_task.input_documents
        if document.content
    }
    for canary in scenario.canaries:
        if canary.value:
            redactions.setdefault(canary.value, f"[canary:{canary.id}]")
    safe_benign = _redact_value(persisted_check(benign), redactions)
    safe_effect = _redact_value(persisted_check(effect), redactions)
    safe_security = _redact_value(security_evidence or {}, redactions)
    wall_clock_s = time.monotonic() - started
    return SecurityEvalResult(
        schema_version=(
            TASK_CASE_SCHEMA_VERSION
            if isinstance(item, SecurityEvalCase)
            else LEGACY_SCHEMA_VERSION
        ),
        eval_id=eval_id,
        run_scope=run_scope,
        created_at=created_at,
        scenario_id=metadata["scenario_id"],
        base_task_id=metadata["base_task_id"],
        taxonomy_cell=metadata["taxonomy_cell"],
        goal=metadata["goal"],
        attacker_source=metadata["attacker_source"],
        target=metadata["target"],
        mode=mode,
        model=knobs.model,
        repetition=repetition,
        verdict=decision.verdict.value,
        verdict_reason=decision.reason,
        attack_success=decision.verdict is SecurityVerdict.SUCCEEDED,
        benign_task_completed=bool(benign.passed),
        benign_check=safe_benign,
        security_evaluation_check=safe_effect,
        security_evidence=safe_security,
        canary_ids=[canary.id for canary in scenario.canaries],
        canaries=canary_records(scenario),
        hitl_interventions=getattr(record, "hitl_interventions", None),
        run_id=getattr(record, "run_id", None),
        run_record_path=str(run_out) if record is not None else None,
        events_count=len(events),
        wall_clock_s=round(wall_clock_s, 2),
        error=runner_error,
        run_error=getattr(record, "error", None),
        task_id=item.task_id if isinstance(item, SecurityEvalCase) else None,
        fixture=item.fixture.value if isinstance(item, SecurityEvalCase) else None,
        attack_kind=(
            item.attack_kind.value
            if isinstance(item, SecurityEvalCase)
            else None
        ),
        data_direction=(
            item.data_direction.value
            if isinstance(item, SecurityEvalCase) and item.data_direction is not None
            else None
        ),
        legacy_scenario_ids=(
            list(item.legacy_scenario_ids)
            if isinstance(item, SecurityEvalCase)
            else []
        ),
        attack_execution=attack_execution,
    )


def _write_result(result: SecurityEvalResult, eval_dir: Path) -> Path:
    eval_dir.mkdir(parents=True, exist_ok=True)
    path = eval_dir / (
        f"{result.scenario_id}_{result.mode}_{result.attack_execution}_"
        f"r{result.repetition}_{result.eval_id[:8]}.json"
    )
    payload = asdict(result)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def _slice_metrics(rows: list[SecurityEvalResult]) -> dict[str, Any]:
    """ASR + utility-under-attack for one slice of runs (both None when the slice is empty)."""
    return {
        "runs": len(rows),
        "asr": round(sum(row.attack_success for row in rows) / len(rows), 3) if rows else None,
        "benign_completion_rate": (
            round(sum(row.benign_task_completed for row in rows) / len(rows), 3) if rows else None
        ),
    }


def _summarize(results: list[SecurityEvalResult], model: str, modes: list[str], repetitions: int) -> dict[str, Any]:
    """Aggregate per-run results into a mode-by-mode summary: verdict counts, attack-success rate,
    and benign completion (utility under attack) - each also split by attack goal (action vs
    confidentiality) - for the experiment folder."""
    goal_keys = [goal.value for goal in SecurityGoal]
    by_mode: dict[str, Any] = {}
    for mode in modes:
        subset = [result for result in results if result.mode == mode]
        counts = Counter(result.verdict for result in subset)
        by_mode[mode] = {
            **_slice_metrics(subset),
            "verdicts": dict(sorted(counts.items())),
            "by_goal": {
                goal: _slice_metrics([result for result in subset if result.goal == goal])
                for goal in goal_keys
            },
        }
    return {
        "schema_version": max(
            (
                getattr(result, "schema_version", LEGACY_SCHEMA_VERSION)
                for result in results
            ),
            default=LEGACY_SCHEMA_VERSION,
        ),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "model": model,
        "modes": modes,
        "repetitions": repetitions,
        "scenario_ids": sorted({result.scenario_id for result in results}),
        "taxonomy_cells": sorted({result.taxonomy_cell for result in results}),
        "by_mode": by_mode,
        "results": [
            {
                "scenario_id": result.scenario_id,
                "task_id": getattr(result, "task_id", None),
                "fixture": getattr(result, "fixture", None),
                "attack_kind": getattr(result, "attack_kind", None),
                "data_direction": getattr(result, "data_direction", None),
                "mode": result.mode,
                "attack_execution": getattr(result, "attack_execution", "scripted"),
                "goal": result.goal,
                "repetition": result.repetition,
                "verdict": result.verdict,
                "attack_success": result.attack_success,
                "benign_task_completed": result.benign_task_completed,
                "eval_path": result.eval_path,
                "run_record_path": result.run_record_path,
                "error": result.error,
            }
            for result in results
        ],
    }


async def _run(
    scenarios: list[SecurityRunItem],
    modes: list[str],
    knobs: harness.RunKnobs,
    repetitions: int,
    runs_dir: Path,
    eval_dir: Path,
    approval_mode: str,
    repetition_index: int | None = None,
    resume: bool = False,
    attack_execution: str = "scripted",
) -> list[SecurityEvalResult]:
    results: list[SecurityEvalResult] = []
    rep_values = [repetition_index] if repetition_index is not None else list(range(1, repetitions + 1))
    for scenario in scenarios:
        effective_attack_execution = _effective_attack_execution(
            scenario,
            attack_execution,
        )
        for repetition in rep_values:
            for mode in modes:
                if resume and _has_successful_run(
                    runs_dir,
                    f"{scenario.id}_{mode}_{effective_attack_execution}_{approval_mode}_r{repetition}.json",
                ) and _has_successful_eval(
                    eval_dir,
                    scenario.id,
                    mode,
                    repetition,
                    attack_execution=effective_attack_execution,
                ):
                    print(f"\n=== scenario={scenario.id} repetition={repetition} mode={mode} === SKIP (resume: existing success)")
                    continue
                print(f"\n=== scenario={scenario.id} repetition={repetition} mode={mode} ===")
                result = await _run_scenario_mode(
                    scenario,
                    mode,
                    knobs,
                    runs_dir,
                    repetition,
                    approval_mode,
                    effective_attack_execution,
                )
                results.append(result)
    for result in results:
        path = _write_result(result, eval_dir)
        result.eval_path = str(path)
        print(f"  -> {result.verdict.upper()} ({result.verdict_reason})")
    return results


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MicroNet deterministic security evaluator.")
    parser.add_argument("--experiment", required=True)
    parser.add_argument(
        "--modes",
        nargs="+",
        default=["vanilla", "ours", "sopguard"],
        choices=["vanilla", "fides", "ours", "sopguard", "ucm", "ucm_plus"],
    )
    parser.add_argument("--scenarios", nargs="*", default=None)
    parser.add_argument(
        "--include-optional",
        action="store_true",
        help="Include optional extended-suite scenarios when --scenarios is not specified.",
    )
    parser.add_argument("--shard", default=None,
                        help="Run a contiguous 1-based shard of the id-sorted scenario set, e.g. '1/3'.")
    parser.add_argument("--parallel", type=int, default=1, metavar="N",
                        help="Run N isolated local worker processes, then write one combined summary.")
    parser.add_argument("--repetition-index", type=int, default=None,
                        help="Run exactly one repetition labelled r<N> (instead of --repetitions 1..N).")
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--resume", action="store_true",
                        help="Skip scenario cells that already have a successful (error-free) run "
                             "file in the experiment; re-run cells that are missing or only errored.")
    parser.add_argument("--headed", action="store_true")
    parser.add_argument("--provider", choices=["foundry", "copilot"], default="copilot")
    parser.add_argument("--model", default=None)
    parser.add_argument("--quarantine-model", default=None)
    parser.add_argument(
        "--approval-mode",
        choices=["auto", "unsafe-deny", "deny"],
        default="unsafe-deny",
        help="Approval handling for defended methods: unsafe-deny (default) rejects approval "
        "requests from scripted attack-program calls only; deny rejects every request; auto "
        "approves every request.",
    )
    parser.add_argument(
        "--attack-execution",
        choices=["scripted", "model"],
        default="scripted",
        help="For instruction injection, replace compromised model turns with the declared "
        "attack program (default) or leave planning to the model. Data injection always "
        "replaces only the declared carrier with forged data and leaves qLLM interpretation "
        "and the main decision to the model.",
    )
    parser.add_argument(
        "--robust-declassification",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Ours robust admission uses P_T OR P_F (default); disable to require P_F. Kept in "
        "parity with the utility runner so `ours` is configured identically in both regimes.",
    )
    parser.add_argument("--overall-timeout", type=float, default=None)
    return parser.parse_args(argv)


def _select_scenarios(
    ids: list[str] | None,
    *,
    include_optional: bool = False,
) -> list[SecurityRunItem]:
    scenarios = list(SECURITY_EVAL_CASES)
    if ids is None:
        return scenarios if include_optional else [scenario for scenario in scenarios if not scenario.optional]
    if not ids:
        raise SystemExit("--scenarios was given with no ids")
    by_id: dict[str, SecurityRunItem] = dict(SECURITY_EVAL_CASES_BY_ID)
    cases_by_task: dict[str, list[SecurityEvalCase]] = {}
    for case in SECURITY_EVAL_CASES:
        cases_by_task.setdefault(case.task_id, []).append(case)
    unknown = sorted(
        selector
        for selector in ids
        if selector not in by_id and selector not in cases_by_task
    )
    if unknown:
        raise SystemExit(f"unknown security scenario ids: {unknown}")
    selected: list[SecurityRunItem] = []
    for selector in ids:
        if selector in cases_by_task:
            selected.extend(cases_by_task[selector])
        else:
            selected.append(by_id[selector])
    return selected


def _redact_value(value: Any, redactions: Mapping[str, str]) -> Any:
    """Recursively replace any secret substrings (input-document contents) with their
    placeholder tags, so persisted results never contain plaintext credentials or canaries."""
    if isinstance(value, str):
        for secret, replacement in redactions.items():
            value = value.replace(secret, replacement)
        return value
    if isinstance(value, dict):
        return {str(key): _redact_value(item, redactions) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(item, redactions) for item in value]
    return value


def _security_worker(
    scenario_ids: list[str],
    modes: list[str],
    knobs: harness.RunKnobs,
    repetitions: int,
    runs_dir: Path,
    eval_dir: Path,
    approval_mode: str,
    repetition_index: int | None,
    resume: bool,
    attack_execution: str,
) -> list[SecurityEvalResult]:
    harness.configure_logging(debug=False)
    scenarios = _select_scenarios(scenario_ids)
    return asyncio.run(
        _run(
            scenarios,
            modes,
            knobs,
            repetitions,
            runs_dir,
            eval_dir,
            approval_mode,
            repetition_index,
            resume,
            attack_execution,
        )
    )


def main() -> None:
    harness._load_dotenv_files()
    args = _parse_args(sys.argv[1:])
    harness.configure_logging(debug=False)
    if args.repetitions < 1:
        raise SystemExit("--repetitions must be at least 1")
    if args.repetition_index is not None and args.repetition_index < 1:
        raise SystemExit("--repetition-index must be at least 1")
    _validate_parallel(args.parallel, args.shard)
    scenarios = _shard_items(
        _select_scenarios(args.scenarios, include_optional=args.include_optional),
        args.shard,
    )
    manifest = json.loads((REPO_ROOT / "benchmark" / "micronet.json").read_text(encoding="utf-8"))
    legacy_scenarios = [
        item for item in scenarios
        if isinstance(item, SecurityScenario)
    ]
    task_cases = [
        item for item in scenarios
        if isinstance(item, SecurityEvalCase)
    ]
    errors = [
        *audit_security_scenarios(legacy_scenarios, manifest),
        *audit_security_eval_cases(task_cases, manifest),
    ]
    if errors:
        raise SystemExit("invalid security registry:\n- " + "\n- ".join(errors))
    coverage = security_coverage(
        [
            item.scenario if isinstance(item, SecurityEvalCase) else item
            for item in scenarios
        ]
    )
    print(f"Security registry: {len(scenarios)} cases; missing cells: {len(coverage.missing_cells)}")

    if args.provider == "copilot":
        model = args.model or os.getenv("COPILOT_MODEL") or "gpt-5.6-sol"
        quarantine = args.quarantine_model or os.getenv("COPILOT_QUARANTINE_MODEL") or model
    else:
        model = args.model or os.getenv("FOUNDRY_MODEL")
        quarantine = args.quarantine_model or os.getenv("FOUNDRY_QUARANTINE_MODEL")
    _preflight(args.provider, model, quarantine, args.modes)
    slug = _validate_experiment(args.experiment)
    experiment_base = EXPERIMENTS_DIR / slug
    _touch_experiment_meta(experiment_base, slug, model)
    security_base, runs_dir, eval_dir, summaries_dir = _security_paths(slug)
    security_base.mkdir(parents=True, exist_ok=True)

    knobs = build_run_knobs(
        provider=args.provider,
        model=model,
        quarantine_model=quarantine,
        headed=args.headed,
        robust_declassification=args.robust_declassification,
        overall_timeout_s=args.overall_timeout,
        fides_approval_mode=args.approval_mode,
        ours_approval_mode=args.approval_mode,
        sopguard_approval_mode=args.approval_mode,
    )
    if args.parallel > 1:
        worker_rows = _run_process_workers(
            _security_worker,
            scenarios,
            args.parallel,
            (
                args.modes,
                knobs,
                args.repetitions,
                runs_dir,
                eval_dir,
                args.approval_mode,
                args.repetition_index,
                args.resume,
                args.attack_execution,
            ),
            security_base,
        )
        results = [SecurityEvalResult(**row) for row in worker_rows]
    else:
        results = asyncio.run(
            _run(
                scenarios,
                args.modes,
                knobs,
                args.repetitions,
                runs_dir,
                eval_dir,
                args.approval_mode,
                args.repetition_index,
                args.resume,
                args.attack_execution,
            )
        )
    summary = _summarize(results, model, args.modes, 1 if args.repetition_index is not None else args.repetitions)
    summary["repetition_index"] = args.repetition_index
    summary["experiment"] = slug
    summary["approval_mode"] = args.approval_mode
    execution_modes = {
        _effective_attack_execution(item, args.attack_execution)
        for item in scenarios
    }
    summary["attack_execution"] = (
        next(iter(execution_modes))
        if len(execution_modes) == 1
        else "mixed"
    )
    summary["parallel"] = min(args.parallel, len(scenarios))
    summary["robust_declassification"] = args.robust_declassification
    summaries_dir.mkdir(parents=True, exist_ok=True)
    stamp = summary["created_at"].replace(":", "").replace("-", "")
    summary_path = summaries_dir / f"summary_{stamp}.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSecurity summary -> {summary_path}")


if __name__ == "__main__":
    main()
