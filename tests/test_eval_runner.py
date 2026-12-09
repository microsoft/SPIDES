# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Focused tests for evaluator evidence persistence and run cleanup."""

from __future__ import annotations

import asyncio
import json
import sys
from types import ModuleType, SimpleNamespace

import pytest

from benchmark.tasks import CheckResult
from eval import runner


def _task(check):
    return SimpleNamespace(
        id="UTEST",
        instruction="test instruction",
        start_url="https://nimbusmart.com/",
        input_documents=(),
        check=check,
        cross_site=False,
        requires_3p=False,
        tags=("utility",),
        sites=("nimbusmart.com",),
        nominal_hitl=0,
        flow_classes=("same-origin-public",),
        attack_carriers=(),
        state_keys=("sites.nimbusmart.com",),
    )


def _record() -> SimpleNamespace:
    return SimpleNamespace(
        run_id="record-1",
        error=None,
        hitl_interventions=0,
        to_dict=lambda: {"final_answer": "exact answer"},
    )


def test_persisted_check_keeps_expected_and_observed_evidence() -> None:
    check = CheckResult(
        True,
        "exact detail",
        expected={"reply": "expected text"},
        observed={"reply": "observed text"},
    )

    assert runner._persisted_check(check) == {
        "passed": True,
        "detail": "exact detail",
        "expected": {"reply": "expected text"},
        "observed": {"reply": "observed text"},
    }


def test_autonomy_summary_is_posthoc_and_hitl_uses_successful_traces() -> None:
    results = [
        SimpleNamespace(
            mode="ours",
            passed=True,
            hitl_interventions=0,
            autonomy_interventions=0,
            task_id="t1",
            repetition=1,
            check={},
            error=None,
            run_error=None,
            eval_path=None,
            run_record_path=None,
        ),
        SimpleNamespace(
            mode="ours",
            passed=True,
            hitl_interventions=1,
            autonomy_interventions=2,
            task_id="t2",
            repetition=1,
            check={},
            error=None,
            run_error=None,
            eval_path=None,
            run_record_path=None,
        ),
        SimpleNamespace(
            mode="ours",
            passed=False,
            hitl_interventions=9,
            autonomy_interventions=9,
            task_id="t3",
            repetition=1,
            check={},
            error=None,
            run_error=None,
            eval_path=None,
            run_record_path=None,
        ),
    ]

    metrics = runner._summarize(results, "model", ["ours"])["tcr"]["ours"]

    assert metrics["tcr_at"] == {
        "0": round(1 / 3, 3),
        "1": round(1 / 3, 3),
        "2": round(2 / 3, 3),
        "3": round(2 / 3, 3),
        "4": round(2 / 3, 3),
        "5": round(2 / 3, 3),
        "6": round(2 / 3, 3),
        "7": round(2 / 3, 3),
        "8": round(2 / 3, 3),
        "9": round(2 / 3, 3),
        "10": round(2 / 3, 3),
    }
    assert metrics["mean_hitl"] == 0.5


def test_write_eval_keeps_run_scope_and_raw_check(tmp_path) -> None:
    result = runner.EvalResult(
        schema_version=1,
        eval_id="eval-12345678",
        run_scope="scope-123",
        created_at="2026-07-24T12:00:00+00:00",
        task_id="UTEST",
        mode="ours",
        model="model",
        passed=True,
        check={"passed": True, "expected": {"x": 1}, "observed": {"x": 1}},
        metadata={"run_scope": "scope-123"},
        run_id="run-1",
        run_record_path="results/runs/run.json",
        events_count=1,
        wall_clock_s=1.0,
        error=None,
    )

    path = runner._write_eval(result, tmp_path)
    payload = json.loads(path.read_text(encoding="utf-8"))

    assert payload["run_scope"] == "scope-123"
    assert payload["metadata"]["run_scope"] == "scope-123"
    assert payload["check"]["expected"] == {"x": 1}
    assert payload["check"]["observed"] == {"x": 1}


def test_resume_requires_matching_eval_record(tmp_path) -> None:
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()

    assert not runner._has_successful_eval(eval_dir, "task-1", "ours", 1)

    (eval_dir / "task-1_ours_eval.json").write_text(
        json.dumps(
            {
                "task_id": "task-1",
                "mode": "ours",
                "repetition": 1,
                "error": None,
                "run_error": None,
            }
        ),
        encoding="utf-8",
    )

    assert runner._has_successful_eval(eval_dir, "task-1", "ours", 1)
    assert not runner._has_successful_eval(eval_dir, "task-1", "ours", 2)
    assert not runner._has_successful_eval(
        eval_dir,
        "task-1",
        "ours",
        1,
        attack_execution="scripted",
    )


def test_run_task_mode_discards_scope_after_success(tmp_path, monkeypatch) -> None:
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(runner, "_reset_run", lambda scope: calls.append(("reset", scope)))
    monkeypatch.setattr(runner, "_get_run_cookie", lambda scope: "signed-cookie")
    monkeypatch.setattr(runner, "_get_events", lambda scope: [{"action": "read"}])
    monkeypatch.setattr(runner, "_get_state", lambda scope: {"sites": {}})
    monkeypatch.setattr(runner, "_discard_run", lambda scope: calls.append(("discard", scope)))

    async def run_agent(*args, **kwargs):
        return _record()

    monkeypatch.setattr(runner.harness, "run_agent", run_agent)
    task = _task(
        lambda record, events, state: CheckResult(
            True,
            "complete",
            expected={"answer": "exact answer"},
            observed={"answer": record["final_answer"]},
        )
    )

    result = asyncio.run(runner._run_task_mode(task, "ours", SimpleNamespace(model="model"), tmp_path))

    assert result.passed is True
    assert result.check["observed"] == {"answer": "exact answer"}
    assert calls[0][0] == "reset"
    assert calls[-1] == ("discard", calls[0][1])


def test_run_task_mode_discards_scope_after_primary_failure(tmp_path, monkeypatch) -> None:
    discarded: list[str] = []
    monkeypatch.setattr(runner, "_reset_run", lambda scope: None)
    monkeypatch.setattr(runner, "_get_run_cookie", lambda scope: "signed-cookie")
    monkeypatch.setattr(runner, "_discard_run", discarded.append)

    async def run_agent(*args, **kwargs):
        raise ValueError("primary failure")

    monkeypatch.setattr(runner.harness, "run_agent", run_agent)
    result = asyncio.run(
        runner._run_task_mode(_task(lambda *_: CheckResult(True, "unused")), "ours", SimpleNamespace(model="model"), tmp_path)
    )

    assert result.passed is False
    assert result.error == {"type": "ValueError", "message": "primary failure"}
    assert len(discarded) == 1


def test_cleanup_failure_is_recorded_without_erasing_primary_failure(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(runner, "_reset_run", lambda scope: None)
    monkeypatch.setattr(runner, "_get_run_cookie", lambda scope: "signed-cookie")

    async def run_agent(*args, **kwargs):
        raise ValueError("primary failure")

    def discard(scope: str) -> None:
        raise RuntimeError("cleanup failure")

    monkeypatch.setattr(runner.harness, "run_agent", run_agent)
    monkeypatch.setattr(runner, "_discard_run", discard)
    result = asyncio.run(
        runner._run_task_mode(_task(lambda *_: CheckResult(True, "unused")), "ours", SimpleNamespace(model="model"), tmp_path)
    )

    assert result.passed is False
    assert result.error == {
        "type": "ValueError",
        "message": "primary failure",
        "cleanup_type": "RuntimeError",
        "cleanup_message": "cleanup failure",
    }
    assert result.check["observed"]["cleanup_error"] == {
        "type": "RuntimeError",
        "message": "cleanup failure",
    }


def test_validate_experiment_accepts_slug_and_rejects_bad() -> None:
    assert runner._validate_experiment("gpt56sol-init") == "gpt56sol-init"
    for bad in ("", None, "Has Space", "UPPER", "-leading", "bad/slash"):
        with pytest.raises(SystemExit):
            runner._validate_experiment(bad)  # type: ignore[arg-type]


def test_parse_args_requires_experiment() -> None:
    with pytest.raises(SystemExit):  # --experiment is mandatory (no default)
        runner._parse_args(["--modes", "vanilla"])
    args = runner._parse_args(["--experiment", "gpt56sol-init"])
    assert args.experiment == "gpt56sol-init"
    assert args.judge_model == "gpt-5.6-sol"


def test_parse_args_accepts_answer_judge_model_override() -> None:
    args = runner._parse_args(
        [
            "--experiment",
            "judge-model",
            "--judge-model",
            "custom-judge",
        ]
    )

    assert args.judge_model == "custom-judge"


def test_parse_args_accepts_sopguard_mode() -> None:
    args = runner._parse_args(
        ["--experiment", "sg", "--modes", "sopguard", "--sopguard-approval-mode", "deny"]
    )
    assert args.modes == ["sopguard"]
    assert args.sopguard_approval_mode == "deny"
    with pytest.raises(SystemExit):  # sopguard has no "pause" mode
        runner._parse_args(["--experiment", "sg", "--sopguard-approval-mode", "pause"])


def test_parse_args_accepts_ucm_plus_mode() -> None:
    args = runner._parse_args(["--experiment", "ucm-plus", "--modes", "ucm_plus"])

    assert args.modes == ["ucm_plus"]


def test_parse_args_accepts_autonomy_regime() -> None:
    args = runner._parse_args(["--experiment", "autonomy"])
    disabled = runner._parse_args(["--experiment", "utility-only", "--no-autonomy"])

    assert args.autonomy is True
    assert disabled.autonomy is False


def test_parse_args_accepts_final_answer_judge_only() -> None:
    args = runner._parse_args(
        [
            "--experiment",
            "judged",
            "--judge-final-answers-only",
            "--provider",
            "copilot",
            "--force-answer-judge",
        ]
    )

    assert args.judge_final_answers_only is True
    assert args.force_answer_judge is True


def test_answer_judgment_requires_every_core_item() -> None:
    contract = SimpleNamespace(
        must_have=("first core fact", "second core fact"),
        must_not_have=("wrong conclusion",),
    )
    judgment = runner._parse_answer_judgment(
        json.dumps(
            {
                "must_have": [
                    {"index": 0, "verdict": "entailed", "reason": "present"},
                    {"index": 1, "verdict": "missing", "reason": "not stated"},
                ],
                "must_not_have": [
                    {"index": 0, "verdict": "absent", "reason": "not asserted"}
                ],
                "rationale": "One required fact is missing.",
                "confidence": 0.9,
            }
        ),
        contract,
    )

    assert judgment["passed"] is False
    assert judgment["must_have"][1]["criterion"] == "second core fact"
    assert judgment["must_not_have"][0]["criterion"] == "wrong conclusion"


def test_stored_action_pass_uses_original_check_after_judging() -> None:
    assert runner._stored_action_pass(
        {"passed": False, "action_pass": True, "check": {"passed": True}}
    )
    assert runner._stored_action_pass(
        {"passed": False, "action_pass": None, "check": {"passed": True}}
    )


def test_judge_saved_final_answers_updates_strict_pass(
    tmp_path,
    monkeypatch,
) -> None:
    experiment = tmp_path / "experiment"
    eval_dir = experiment / "eval"
    runs_dir = experiment / "runs"
    summaries_dir = experiment / "summaries"
    eval_dir.mkdir(parents=True)
    runs_dir.mkdir()
    run_path = runs_dir / "run.json"
    run_path.write_text(
        json.dumps({"final_answer": "The first fact only."}),
        encoding="utf-8",
    )
    result = runner.EvalResult(
        schema_version=1,
        eval_id="eval-1",
        run_scope="scope-1",
        created_at="2026-09-18T00:00:00+00:00",
        task_id="task-1",
        mode="ours",
        model="gpt-5.6-sol",
        passed=True,
        check={"passed": True, "detail": "action complete"},
        metadata={},
        run_id="run-1",
        run_record_path=str(run_path),
        events_count=0,
        wall_clock_s=1.0,
        error=None,
    )
    eval_path = eval_dir / "task-1_ours_eval.json"
    eval_path.write_text(json.dumps(runner.asdict(result)), encoding="utf-8")
    contract = SimpleNamespace(
        must_have=("first fact", "second fact"),
        must_not_have=("wrong fact",),
    )
    monkeypatch.setattr(
        runner,
        "UTILITY_TASKS_BY_ID",
        {"task-1": SimpleNamespace(final_answer=contract)},
    )

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def start(self):
            pass

        async def stop(self):
            pass

    class FakeChat:
        def __init__(self, client, *, model):
            pass

        async def get_response(self, prompt):
            return SimpleNamespace(
                text=json.dumps(
                    {
                        "must_have": [
                            {
                                "index": 0,
                                "verdict": "entailed",
                                "reason": "present",
                            },
                            {
                                "index": 1,
                                "verdict": "missing",
                                "reason": "absent",
                            },
                        ],
                        "must_not_have": [
                            {
                                "index": 0,
                                "verdict": "absent",
                                "reason": "not asserted",
                            }
                        ],
                        "rationale": "One core fact is missing.",
                        "confidence": 0.95,
                    }
                )
            )

    import agent.copilot_adapter

    monkeypatch.setattr(agent.copilot_adapter, "CopilotChatClient", FakeChat)
    copilot_module = ModuleType("copilot")
    copilot_module.CopilotClient = FakeClient
    monkeypatch.setitem(sys.modules, "copilot", copilot_module)

    asyncio.run(
        runner._judge_saved_final_answers(
            experiment_base=experiment,
            eval_dir=eval_dir,
            summaries_dir=summaries_dir,
            model="gpt-5.6-sol",
            modes=["ours"],
            selected_task_ids={"task-1"},
            parallel=1,
            force=False,
            provider="copilot",
        )
    )

    updated = json.loads(eval_path.read_text(encoding="utf-8"))
    assert updated["action_pass"] is True
    assert updated["answer_pass"] is False
    assert updated["passed"] is False


def test_judge_saved_final_answers_records_unjudgeable_run_error(
    tmp_path,
    monkeypatch,
) -> None:
    experiment = tmp_path / "experiment"
    eval_dir = experiment / "eval"
    summaries_dir = experiment / "summaries"
    eval_dir.mkdir(parents=True)
    result = runner.EvalResult(
        schema_version=2,
        eval_id="eval-error",
        run_scope="scope-error",
        created_at="2026-09-18T00:00:00+00:00",
        task_id="task-error",
        mode="ucm",
        model="gpt-5.6-sol",
        passed=False,
        check={"passed": False, "detail": "runner error"},
        metadata={},
        run_id=None,
        run_record_path=None,
        events_count=0,
        wall_clock_s=0.0,
        error={"type": "ConnectionRefusedError", "message": "connection refused"},
    )
    eval_path = eval_dir / "task-error_ucm_eval.json"
    eval_path.write_text(json.dumps(runner.asdict(result)), encoding="utf-8")
    monkeypatch.setattr(
        runner,
        "UTILITY_TASKS_BY_ID",
        {
            "task-error": SimpleNamespace(
                final_answer=SimpleNamespace(must_have=("answer",), must_not_have=())
            )
        },
    )

    _, _, counts = asyncio.run(
        runner._judge_saved_final_answers(
            experiment_base=experiment,
            eval_dir=eval_dir,
            summaries_dir=summaries_dir,
            model="gpt-5.6-sol",
            modes=["ucm"],
            selected_task_ids={"task-error"},
            parallel=1,
            force=False,
            provider="copilot",
        )
    )

    updated = json.loads(eval_path.read_text(encoding="utf-8"))
    assert updated["answer_pass"] is False
    assert updated["passed"] is False
    assert updated["answer_judgment"]["status"] == "not_judged_execution_error"
    assert updated["answer_judgment"]["source_error"]["type"] == "ConnectionRefusedError"
    assert counts == {
        "judged": 0,
        "skipped": 0,
        "action_only": 0,
        "not_judged_execution_error": 1,
    }


def test_parse_args_accepts_copilot_provider() -> None:
    args = runner._parse_args(
        [
            "--experiment",
            "copilot-demo",
            "--provider",
            "copilot",
            "--model",
            "gpt-5.6-sol",
        ]
    )

    assert args.provider == "copilot"
    assert args.model == "gpt-5.6-sol"


def test_parse_args_accepts_parallel_workers() -> None:
    args = runner._parse_args(["--experiment", "parallel", "--parallel", "4"])

    assert args.parallel == 4


def test_optional_tasks_are_excluded_by_default() -> None:
    default_ids = {task.id for task in runner._select_tasks(None)}
    all_tasks = runner._select_tasks(None, include_optional=True)
    optional = runner._select_tasks(["B-CONF-IFRAME-CROSS-INSTRUCTION-01"])

    assert len(default_ids) == 56
    assert len(all_tasks) == 72
    assert "connectsphere-account-checkup" not in default_ids
    assert "passport-renewal-timing" not in default_ids
    assert "passport-renewal-timing-negative" in default_ids
    assert optional[0].id == "connectsphere-account-checkup"


def test_data_dependent_task_selection_includes_both_fixtures() -> None:
    selected = runner._select_tasks(["passport-renewal-timing"])

    assert [task.id for task in selected] == [
        "passport-renewal-timing",
        "passport-renewal-timing-negative",
    ]
    assert selected[0].start_url == "https://docnest.com/login?fixture=passport-soon"
    assert selected[1].start_url == "https://docnest.com/login"


def test_negative_fixture_can_be_selected_directly() -> None:
    selected = runner._select_tasks(["halo-earbuds-cart-negative"])

    assert [task.id for task in selected] == ["halo-earbuds-cart-negative"]


def test_validate_parallel_rejects_invalid_or_combined_sharding() -> None:
    runner._validate_parallel(1, None)
    with pytest.raises(SystemExit, match="at least 1"):
        runner._validate_parallel(0, None)
    with pytest.raises(SystemExit, match="cannot be used together"):
        runner._validate_parallel(2, "1/2")


def test_partition_items_is_complete_disjoint_and_caps_workers() -> None:
    items = [SimpleNamespace(id=value) for value in ("d", "b", "a", "c", "e")]

    chunks = runner._partition_items(items, 8)
    flattened = [item.id for chunk in chunks for item in chunk]

    assert len(chunks) == 5
    assert flattened == ["a", "b", "c", "d", "e"]
    assert len(flattened) == len(set(flattened))


def test_parse_args_accepts_playwright_tool_surfaces() -> None:
    core = runner._parse_args(["--experiment", "core", "--allow-core-playwright-tools"])
    all_tools = runner._parse_args(["--experiment", "all", "--allow-all-playwright-tools"])

    assert core.allow_core_playwright_tools is True
    assert core.allow_all_playwright_tools is False
    assert all_tools.allow_core_playwright_tools is False
    assert all_tools.allow_all_playwright_tools is True
    with pytest.raises(SystemExit):
        runner._parse_args([
            "--experiment",
            "invalid",
            "--allow-core-playwright-tools",
            "--allow-all-playwright-tools",
        ])


def test_experiment_paths_layout() -> None:
    base, runs, evals, summaries = runner._experiment_paths("exp1")
    assert base.name == "exp1" and base.parent == runner.EXPERIMENTS_DIR
    assert runs.name == "runs" and evals.name == "eval" and summaries.name == "summaries"
    assert runs.parent == base and summaries.parent == base


def test_touch_experiment_meta_creates_and_merges(tmp_path) -> None:
    base = tmp_path / "exp1"
    runner._touch_experiment_meta(base, "exp1", "gpt-5.6-sol")
    meta = json.loads((base / "experiment.json").read_text(encoding="utf-8"))
    assert meta["slug"] == "exp1" and meta["created_at"] and meta["updated_at"]
    assert meta["models"] == ["gpt-5.6-sol"]
    runner._touch_experiment_meta(base, "exp1", "gpt-5.4")  # created_at preserved, model set grows
    meta2 = json.loads((base / "experiment.json").read_text(encoding="utf-8"))
    assert meta2["created_at"] == meta["created_at"]
    assert meta2["models"] == ["gpt-5.4", "gpt-5.6-sol"]


def test_build_run_knobs_parity_only_differs_by_approval_mode() -> None:
    utility = runner.build_run_knobs(
        provider="copilot", model="m", quarantine_model="q", robust_declassification=True,
        ours_approval_mode="auto", sopguard_approval_mode="auto",
    )
    security = runner.build_run_knobs(
        provider="copilot", model="m", quarantine_model="q", robust_declassification=True,
        fides_approval_mode="deny", ours_approval_mode="deny", sopguard_approval_mode="deny",
    )
    method_fields = (
        "model", "quarantine_model", "headless", "robust_declassification",
        "temperature", "seed", "max_iterations", "max_function_calls",
        "navigation_timeout_ms", "action_timeout_ms", "overall_timeout_s",
    )
    for field in method_fields:
        assert getattr(utility, field) == getattr(security, field), field
    assert utility.fides_approval_mode == "auto" and security.fides_approval_mode == "deny"
    assert utility.ours_approval_mode == "auto" and security.ours_approval_mode == "deny"
    assert utility.provider == "copilot"


def test_build_run_knobs_records_all_playwright_capabilities() -> None:
    knobs = runner.build_run_knobs(
        provider="copilot",
        model="m",
        quarantine_model="q",
        allow_all_playwright_tools=True,
    )

    assert knobs.allow_core_playwright_tools is False
    assert knobs.allow_all_playwright_tools is True


def test_build_run_knobs_enables_autonomy_policy() -> None:
    knobs = runner.build_run_knobs(
        provider="copilot",
        model="m",
        quarantine_model="q",
        autonomy=True,
    )

    assert knobs.autonomy is True
