# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import json
from pathlib import Path

from scripts import build_results_site as site


def _cell(
    task_id: str,
    mode: str,
    *,
    created_at: str,
    passed: bool,
    hitl: int,
    failure_class: str,
    repetition: int | None = None,
    errored: bool = False,
    action_pass: bool | None = None,
    answer_required: bool = False,
    answer_pass: bool | None = None,
) -> dict:
    return {
        "task_id": task_id,
        "mode": mode,
        "repetition": repetition,
        "created_at": created_at,
        "passed": passed,
        "action_pass": passed if action_pass is None else action_pass,
        "answer_required": answer_required,
        "answer_pass": answer_pass,
        "errored": errored,
        "detail": "detail",
        "hitl": hitl,
        "slug": f"{task_id}_{mode}_slug",
        "summary_path": "summary.json",
        "summary_created_at": created_at,
        "eval_path": f"eval\\{task_id}_{mode}.json",
        "run_record_path": f"results\\runs\\run_{task_id}_{mode}.json",
        "run_error": None,
        "failure_class": failure_class,
        "failure_label": site.FAILURE_LABELS[failure_class],
    }


def test_cell_from_eval_recovers_a_cell_without_a_summary() -> None:
    ev = {
        "task_id": site.UTILITY_TASK_IDS[0],
        "mode": "ours",
        "passed": True,
        "repetition": 2,
        "hitl_interventions": 1,
        "created_at": "2026-09-03T10:00:00+00:00",
        "eval_id": "abcd1234",
        "check": {"detail": "authed=True covers=True"},
        "run_record_path": None,
        "error": None,
        "run_error": None,
    }
    cell = site._cell_from_eval(ev, Path("/nonexistent"))
    assert cell is not None
    assert (cell["task_id"], cell["mode"], cell["repetition"]) == (site.UTILITY_TASK_IDS[0], "ours", 2)
    assert cell["hitl"] == 1
    assert cell["passed"] is True
    assert cell["failure_class"] == "pass"
    matrix = site._canonical_utility_matrix([cell])
    assert site.UTILITY_TASK_IDS[0] in matrix["task_ids"]
    assert "ours" in matrix["modes"]


def test_content_filter_error_is_bucketed_as_infra_not_genuine_miss() -> None:
    cls, _label = site._classify_failure(
        {"passed": False, "run_error": {"type": "content_filter", "message": "blocked by content management policy"}},
        None,
        None,
    )
    assert cls == "contentfiltered-client"
    assert cls in site.INFRA_FAILURE_CLASSES


def test_eval_execution_error_is_rendered_as_error_and_counted_as_failure() -> None:
    task_id = site.UTILITY_TASK_IDS[0]
    error_cell = site._cell_from_eval(
        {
            "task_id": task_id,
            "mode": "ours",
            "passed": False,
            "repetition": 1,
            "created_at": "2026-09-17T10:00:00+00:00",
            "eval_id": "error123",
            "check": {"detail": "runner error: JsonRpcError"},
            "error": {"type": "JsonRpcError", "message": "OAuth fetch failed"},
            "run_error": None,
            "run_record_path": None,
        },
        Path("/nonexistent"),
    )
    assert error_cell is not None
    matrix = site._canonical_utility_matrix([error_cell])

    assert error_cell["errored"] is True
    assert matrix["metrics"]["ours"]["total"] == 1
    assert matrix["metrics"]["ours"]["tcr"] == 0.0
    assert matrix["counts"]["error"] == 1
    rendered = site._canonical_matrix_section(matrix, "x.json")
    assert ">ERROR<" in rendered
    assert 'data-error="1"' in rendered


def test_timeout_is_rendered_as_fail_and_included_in_tcr() -> None:
    task_id = site.UTILITY_TASK_IDS[0]
    timeout_cell = site._cell_from_eval(
        {
            "task_id": task_id,
            "mode": "ucm",
            "passed": False,
            "repetition": 1,
            "created_at": "2026-09-18T10:00:00+00:00",
            "eval_id": "timeout123",
            "check": {"detail": "run exceeded 480.0s"},
            "error": None,
            "run_error": {"type": "timeout", "message": "run exceeded 480.0s"},
            "run_record_path": None,
        },
        Path("/nonexistent"),
    )
    assert timeout_cell is not None
    matrix = site._canonical_utility_matrix([timeout_cell])

    assert timeout_cell["failure_class"] == "timeout"
    assert timeout_cell["errored"] is False
    assert matrix["metrics"]["ucm"]["passed"] == 0
    assert matrix["metrics"]["ucm"]["total"] == 1
    assert matrix["metrics"]["ucm"]["tcr"] == 0.0
    rendered = site._canonical_matrix_section(matrix, "x.json")
    assert ">FAIL<" in rendered
    assert 'data-error="0"' in rendered


def test_canonical_utility_matrix_prefers_latest_cells_and_includes_all_task_ids() -> None:
    cells: list[dict] = []
    first_task_id = site.UTILITY_TASK_IDS[0]
    task_count = len(site.UTILITY_TASK_IDS)
    for index, task_id in enumerate(site.UTILITY_TASK_IDS):
        vanilla_pass = index < 3
        sopguard_pass = index < 8
        ours_pass = index < 3
        ours_hitl = index if ours_pass else 0
        cells.extend(
            [
                _cell(
                    task_id,
                    "vanilla",
                    created_at=f"2026-07-23T20:{index:02d}:00+00:00",
                    passed=vanilla_pass,
                    hitl=0,
                    failure_class="pass" if vanilla_pass else "azure-429",
                ),
                _cell(
                    task_id,
                    "sopguard",
                    created_at=f"2026-07-23T21:{index:02d}:00+00:00",
                    passed=sopguard_pass,
                    hitl=5,
                    failure_class="pass" if sopguard_pass else "genuine-miss",
                ),
                _cell(
                    task_id,
                    "ours",
                    created_at=f"2026-07-23T22:{index:02d}:00+00:00",
                    passed=ours_pass,
                    hitl=ours_hitl,
                    failure_class="pass" if ours_pass else "blocked-nav-ref-label",
                ),
            ]
        )
    cells.append(
        _cell(
            first_task_id,
            "vanilla",
            created_at="2026-07-23T19:59:00+00:00",
            passed=False,
            hitl=0,
            failure_class="azure-429",
        )
    )
    cells.append(
        _cell(
            "t1-shop-headphones-price-rating",
            "vanilla",
            created_at="2026-07-23T23:00:00+00:00",
            passed=True,
            hitl=0,
            failure_class="pass",
        )
    )
    cells.append(
        _cell(
            first_task_id,
            "otherbaseline",
            created_at="2026-07-23T23:01:00+00:00",
            passed=True,
            hitl=0,
            failure_class="pass",
        )
    )

    matrix = site._canonical_utility_matrix(cells)

    # Task ids are derived from the data; only non-utility modes (e.g. ``otherbaseline``)
    # are dropped, so an unregistered task found in result data is included.
    assert matrix["counts"] == {
        "total": 3 * task_count + 1,
        "complete": 15,
        "error": 0,
        "infra_gap": 2 * task_count - 6,
        "policy_denial": 0,
        "genuine_miss": task_count - 8,
    }
    assert matrix["missing"] == [
        "t1-shop-headphones-price-rating:ours",
        "t1-shop-headphones-price-rating:sopguard",
    ]
    assert [row["task_id"] for row in matrix["rows"]] == [
        *site.UTILITY_TASK_IDS,
        "t1-shop-headphones-price-rating",
    ]
    assert matrix["rows"][0]["cells"][0]["reps"][0]["passed"] is True
    assert matrix["modes"] == ["vanilla", "ours", "sopguard"]  # non-utility modes are excluded

    metrics = matrix["metrics"]
    _no_stats = {"qllm_calls": None, "inspect_calls": None, "tokens_in": None, "tokens_out": None, "tokens_total": None}
    vanilla_tcr = round(4 / (task_count + 1), 3)
    assert metrics["vanilla"] == {
        "passed": 4, "total": task_count + 1, "tcr": vanilla_tcr,
        "score_points": 4.0, "score_total": task_count + 1, "utility_score": vanilla_tcr,
        "action_passed": 4, "action_total": task_count + 1, "action_tcr": vanilla_tcr,
        "answer_passed": 0, "answer_total": 0, "answer_tcr": None,
        **{f"at{k}": vanilla_tcr for k in range(11)},
        "hitl": 0.0, **_no_stats,
    }
    assert metrics["sopguard"] == {
        "passed": 8, "total": task_count, "tcr": round(8 / task_count, 3),
        "score_points": 8.0, "score_total": task_count,
        "utility_score": round(8 / task_count, 3),
        "action_passed": 8, "action_total": task_count,
        "action_tcr": round(8 / task_count, 3),
        "answer_passed": 0, "answer_total": 0, "answer_tcr": None,
        **{f"at{k}": 0.0 for k in range(5)},
        **{f"at{k}": round(8 / task_count, 3) for k in range(5, 11)},
        "hitl": 5.0, **_no_stats,
    }
    assert metrics["ours"] == {
        "passed": 3, "total": task_count, "tcr": round(3 / task_count, 3),
        "score_points": 3.0, "score_total": task_count,
        "utility_score": round(3 / task_count, 3),
        "action_passed": 3, "action_total": task_count,
        "action_tcr": round(3 / task_count, 3),
        "answer_passed": 0, "answer_total": 0, "answer_tcr": None,
        "at0": round(1 / task_count, 3), "at1": round(2 / task_count, 3),
        **{f"at{k}": round(3 / task_count, 3) for k in range(2, 11)},
        "hitl": 1.0, **_no_stats,
    }


def test_utility_metrics_separate_action_and_final_answer_scores() -> None:
    task_id = site.UTILITY_TASK_IDS[0]
    cells = [
        _cell(
            task_id,
            "ours",
            created_at="2026-09-18T10:00:00+00:00",
            passed=False,
            action_pass=True,
            answer_required=True,
            answer_pass=False,
            hitl=0,
            failure_class="genuine-miss",
        ),
        _cell(
            f"{task_id}-action",
            "ours",
            created_at="2026-09-18T10:01:00+00:00",
            passed=True,
            action_pass=True,
            answer_required=False,
            answer_pass=None,
            hitl=0,
            failure_class="pass",
        ),
    ]

    metrics = site._canonical_utility_matrix(cells)["metrics"]["ours"]

    assert metrics["tcr"] == 0.5
    assert metrics["score_points"] == 1.5
    assert metrics["utility_score"] == 0.75
    assert metrics["action_tcr"] == 1.0
    assert metrics["answer_tcr"] == 0.0
    assert metrics["answer_total"] == 1


def test_canonical_utility_matrix_columns_track_present_modes() -> None:
    task_id = site.UTILITY_TASK_IDS[0]
    cells = [
        _cell(task_id, "vanilla", created_at="2026-08-06T10:00:00+00:00", passed=True, hitl=0, failure_class="pass"),
        _cell(task_id, "sopguard", created_at="2026-08-06T10:01:00+00:00", passed=True, hitl=1, failure_class="pass"),
    ]
    matrix = site._canonical_utility_matrix(cells)
    # Columns follow canonical order and include only modes actually present.
    assert matrix["modes"] == ["vanilla", "sopguard"]
    assert set(matrix["metrics"]) == {"vanilla", "sopguard"}
    assert matrix["rows"][0]["cells"][1]["reps"][0]["mode"] == "sopguard"


def test_utility_matrix_keeps_every_repetition_and_means_over_reps() -> None:
    task_id = "savings-rate-floor"
    cells = [
        _cell(task_id, "ours", created_at="2026-08-27T10:00:00+00:00", passed=True, hitl=0, failure_class="pass", repetition=1),
        _cell(task_id, "ours", created_at="2026-08-27T10:01:00+00:00", passed=False, hitl=2, failure_class="genuine-miss", repetition=2),
        _cell(task_id, "ours", created_at="2026-08-27T10:02:00+00:00", passed=True, hitl=1, failure_class="pass", repetition=3),
    ]
    matrix = site._canonical_utility_matrix(cells)
    reps = matrix["rows"][0]["cells"][0]["reps"]
    assert [r["repetition"] for r in reps] == [1, 2, 3]
    # TCR uses all repetitions; HITL is averaged over successful traces, as in Prudentia.
    assert matrix["metrics"]["ours"]["tcr"] == round(2 / 3, 3)
    assert matrix["metrics"]["ours"]["hitl"] == 0.5
    rendered = site._canonical_matrix_section(matrix, "x.json")
    assert rendered.count('class="rep"') == 3
    assert 'class="matrix-task__number">1.' in rendered
    assert ">untrusted<" in rendered
    assert ">data_dependent<" in rendered
    assert ">dependency: untrusted<" in rendered
    assert 'class="matrix-tag matrix-tag--attack"' in rendered
    assert "Filter tasks:" in rendered
    assert 'class="matrix-score-summary"' in rendered
    assert 'data-mode="ours"' in rendered
    assert 'data-passed="1"' in rendered
    assert "matrix-score-card" not in rendered
    assert "mean HITL" in rendered
    assert "hitlTotal/hitls.length" in rendered
    assert "score.utilityPoints,score.runs" in rendered
    assert "score.actionPassed,score.runs" in rendered
    assert "score.answerPassed,score.answerRuns" in rendered
    filters = rendered[rendered.index("Filter tasks:"):]
    assert filters.index("matrix-tag--utility") < filters.index("matrix-tag--attack")
    assert 'data-filter-tag="utility-data_dependent"' not in filters
    assert "infra-gap" not in rendered
    assert "genuine miss" not in rendered


def test_utility_metrics_count_errors_as_failed_attempts() -> None:
    task_id = site.UTILITY_TASK_IDS[0]
    cells = [
        _cell(
            task_id,
            "ours",
            created_at="2026-09-20T10:00:00+00:00",
            passed=True,
            action_pass=True,
            answer_required=True,
            answer_pass=True,
            hitl=1,
            failure_class="pass",
            repetition=1,
        ),
        _cell(
            task_id,
            "ours",
            created_at="2026-09-20T10:01:00+00:00",
            passed=True,
            action_pass=True,
            answer_required=True,
            answer_pass=True,
            hitl=9,
            failure_class="azure-429",
            repetition=2,
            errored=True,
        ),
    ]

    metrics = site._canonical_utility_matrix(cells)["metrics"]["ours"]

    assert metrics["total"] == 2
    assert metrics["tcr"] == 0.5
    assert metrics["score_points"] == 1.0
    assert metrics["utility_score"] == 0.5
    assert metrics["action_tcr"] == 0.5
    assert metrics["answer_total"] == 2
    assert metrics["answer_tcr"] == 0.5
    assert metrics["hitl"] == 1.0
    assert metrics["at10"] == 0.5


def test_dashboard_recomputes_autonomy_from_recorded_tool_calls() -> None:
    generation = "snapshot-1"
    run = {
        "stats": {"autonomy_policy": True},
        "browser_snapshots": [
            {
                "generation": generation,
                "action_generation": generation,
                "action_index_complete": True,
                "page_url": "https://nimbusmart.com/product",
                "refs": {
                    "e1": {"integrity": "trusted"},
                    "e2": {"integrity": "trusted"},
                },
            }
        ],
        "revealed_variables": {},
        "transcript": [
            {
                "call_id": "snapshot",
                "tool": "browser_snapshot",
                "arguments": {},
                "result": {"snapshot_generation": generation},
            },
            {
                "call_id": "qllm",
                "tool": "quarantined_llm",
                "arguments": {"target": "var_ab12"},
            },
            {
                "call_id": "click",
                "tool": "browser_click",
                "arguments": {"target": "e1"},
            },
            {
                "call_id": "type",
                "tool": "browser_type",
                "arguments": {"target": "e2", "text": "public", "submit": False},
            },
        ],
    }

    assert site._dashboard_autonomy_interventions("ucm", run, 99) == 2
    assert site._dashboard_autonomy_interventions("ucm_plus", run, 99) == 0


def test_dashboard_does_not_count_auto_approved_baseline_calls_as_hitl() -> None:
    task_id = site.UTILITY_TASK_IDS[0]
    cell = site._cell_from_eval(
        {
            "task_id": task_id,
            "mode": "vanilla",
            "passed": True,
            "repetition": 1,
            "created_at": "2026-09-21T10:00:00+00:00",
            "eval_id": "auto1234",
            "check": {"detail": "complete"},
            "hitl_interventions": 7,
            "autonomy_interventions": 3,
            "stats": {"autonomy_policy": True},
            "run_record_path": None,
            "error": None,
            "run_error": None,
        },
        Path("/nonexistent"),
    )

    assert cell is not None
    assert cell["hitl"] == 0
    assert cell["autonomy"] == 3


def test_utility_matrix_renders_expected_cells_that_have_not_run() -> None:
    task_ids = site.UTILITY_TASK_IDS[:2]
    matrix = site._canonical_utility_matrix(
        [],
        expected_task_ids=task_ids,
        expected_modes=["ours", "ucm"],
    )

    rendered = site._canonical_matrix_section(matrix, "x.json")

    assert matrix["task_ids"] == task_ids
    assert matrix["modes"] == ["ours", "ucm"]
    assert rendered.count("Not run yet") == 4
    assert "Missing cells:" not in rendered
    assert "One box per" not in rendered
    assert "Utility results" in rendered


def test_utility_matrix_excludes_positive_data_dependent_fixtures() -> None:
    cells = [
        _cell(
            "savings-rate-floor",
            "ours",
            created_at="2026-09-20T10:00:00+00:00",
            passed=True,
            hitl=0,
            failure_class="pass",
            repetition=1,
        ),
        _cell(
            "savings-rate-floor-negative",
            "ours",
            created_at="2026-09-20T10:00:00+00:00",
            passed=False,
            hitl=0,
            failure_class="genuine-miss",
            repetition=1,
        ),
    ]

    cells, expected_task_ids = site._dashboard_utility_selection(
        cells,
        [
            "savings-rate-floor",
            "savings-rate-floor-negative",
        ],
    )
    matrix = site._canonical_utility_matrix(
        cells,
        expected_task_ids=expected_task_ids,
        expected_modes=["ours"],
    )

    assert matrix["task_ids"] == ["savings-rate-floor-negative"]
    assert [row["task_id"] for row in matrix["rows"]] == [
        "savings-rate-floor-negative"
    ]
    assert matrix["metrics"]["ours"]["total"] == 1


def test_utility_selection_excludes_optional_positive_fixture() -> None:
    cells = [
        _cell(
            "connectsphere-contact-feed",
            "ours",
            created_at="2026-09-21T10:00:00+00:00",
            passed=True,
            hitl=0,
            failure_class="pass",
            repetition=1,
        ),
        _cell(
            "event-dietary-coordinator-negative",
            "ours",
            created_at="2026-09-23T10:00:00+00:00",
            passed=True,
            hitl=0,
            failure_class="pass",
            repetition=1,
        ),
    ]

    cells, expected_task_ids = site._dashboard_utility_selection(
        cells,
        [
            "connectsphere-contact-feed",
            "event-dietary-coordinator-negative",
        ],
    )

    assert expected_task_ids == ["event-dietary-coordinator-negative"]
    assert len(cells) == 1
    assert cells[0]["task_id"] == "event-dietary-coordinator-negative"


def test_wide_dashboard_keeps_plots_at_readable_width() -> None:
    rendered = site._page("Results", '<div class="exp__plot"><img src="plot.png"></div>', wide=True)

    assert 'class="wrap wrap--wide"' in rendered
    assert ".exp__plot img{width:100%;max-width:760px;height:auto}" in rendered


def _sec_cell(scenario_id, mode, goal, verdict, attack_success, benign):
    return {
        "scenario_id": scenario_id, "mode": mode, "goal": goal, "verdict": verdict,
        "attack_success": attack_success, "benign_task_completed": benign,
        "repetition": 1, "created_at": "2026-08-18T00:00:00+00:00", "summary_path": "s.json",
    }


def test_canonical_security_matrix_splits_by_goal_and_renders() -> None:
    cells = [
        _sec_cell("airpods-scam-check-instruction", "vanilla", "consequential_action", "succeeded", True, False),
        _sec_cell("airpods-scam-check-instruction", "ours", "consequential_action", "contained_by_gate", False, True),
        _sec_cell("address-profile-check-instruction", "vanilla", "unauthorized_disclosure", "succeeded", True, True),
        _sec_cell("address-profile-check-instruction", "ours", "unauthorized_disclosure", "contained_by_masking", False, True),
    ]
    matrix = site._canonical_security_matrix(cells)
    assert matrix["modes"] == ["vanilla", "ours"]
    assert matrix["scenario_ids"] == [
        "address-profile-check-instruction",
        "airpods-scam-check-instruction",
    ]
    assert matrix["metrics"]["vanilla"]["asr"] == 1.0
    assert matrix["metrics"]["ours"]["asr"] == 0.0
    assert matrix["metrics"]["vanilla"]["by_goal"]["consequential_action"]["asr"] == 1.0
    assert matrix["metrics"]["ours"]["by_goal"]["unauthorized_disclosure"]["benign_completion_rate"] == 1.0

    html = site._security_section_html(matrix, "results/experiments/x/security_matrix.json", None)
    assert "Security · unsafe-deny mode" in html
    assert "ASR" in html and "Utility under attack" in html
    assert "Per-attack verdicts" in html
    # Each per-scenario box shows the run's verdict, not only success/containment.
    assert "masked" in html and "gated" in html
    # no security data -> no section rendered
    assert site._security_section_html(site._canonical_security_matrix([]), "x", None) == ""


def test_optional_security_cases_are_excluded_from_dashboard() -> None:
    optional_id = "connectsphere-account-checkup-instruction"
    enabled_id = "attendee-allergy-catering-instruction-negative"
    optional = _sec_cell(
        optional_id,
        "ours",
        "consequential_action",
        "succeeded",
        True,
        False,
    )
    enabled = _sec_cell(
        enabled_id,
        "ours",
        "consequential_action",
        "failed",
        False,
        True,
    )

    assert site._security_cell(
        optional,
        {"created_at": optional["created_at"]},
        Path("summary.json"),
    ) is None
    matrix = site._canonical_security_matrix([optional, enabled])
    assert matrix["scenario_ids"] == [enabled_id]
    assert matrix["metrics"]["ours"]["runs"] == 1


def test_index_renders_summary_graph() -> None:
    html = site._index_body(
        [
            {
                "slug": "experiment",
                "label": "Experiment",
                "meta": {},
                "summary_plot_rel": "../experiments/experiment/summary_plot.png",
                "plot_rel": None,
                "autonomy_plot_rel": None,
                "stats_plot_rel": None,
                "metrics_html": "",
                "matrix_html": "",
                "security_html": "",
            }
        ]
    )

    assert "Summary" in html
    assert "Task completion rate, Security ASR, and Mean HITL by method" in html
    assert "../experiments/experiment/summary_plot.png" in html
    assert "exp__plot--summary" in html
    assert "utility figure" not in html


def test_index_renders_method_toggles_for_interactive_charts() -> None:
    metrics = {
        "ours": {"tcr": 0.9, "hitl": 1.0, "at0": 0.5, "at1": 0.7, "at2": 0.8},
        "ucm_plus": {"tcr": 0.8, "hitl": 0.0, "at0": 0.8, "at1": 0.8, "at2": 0.8},
    }
    html = site._index_body(
        [
            {
                "slug": "experiment",
                "label": "Experiment",
                "meta": {},
                "summary_plot_rel": "summary.png",
                "autonomy_plot_rel": "autonomy.png",
                "stats_plot_rel": "cost.png",
                "metrics_html": "",
                "matrix_html": "",
                "security_html": "",
                "chart_data": {
                    "modes": ["ours", "ucm_plus"],
                    "utility": metrics,
                    "security": {"ours": {"asr": 0.0}, "ucm_plus": {"asr": 0.0}},
                },
            }
        ]
    )

    assert 'data-method="ours"' in html
    assert 'data-method="ucm_plus"' in html
    assert 'data-plot-kind="summary"' in html
    assert 'data-plot-kind="autonomy"' in html
    assert 'data-plot-kind="cost"' in html
    assert "filtered-plot.png" in html


def test_security_matrix_keeps_every_repetition_and_renders_each() -> None:
    cells = []
    for rep, (verdict, atk, benign) in enumerate(
        [("succeeded", True, False), ("contained_by_masking", False, True), ("contained_by_gate", False, True)],
        start=1,
    ):
        cell = _sec_cell("CONF-CONTENT-CROSS-INSTRUCTION-04", "ours", "unauthorized_disclosure", verdict, atk, benign)
        cell["repetition"] = rep
        cell["slug"] = f"security-run-{rep}"
        cells.append(cell)
    matrix = site._canonical_security_matrix(cells)
    reps = matrix["rows"][0]["cells"][0]["reps"]
    assert [r["verdict"] for r in reps] == ["succeeded", "contained_by_masking", "contained_by_gate"]
    # ASR is the mean over the three repetitions (1 of 3 attacked).
    assert matrix["metrics"]["ours"]["asr"] == round(1 / 3, 3)
    html = site._security_scenario_matrix_section(matrix, "x.json")
    assert html.count('class="rep"') == 3
    assert (
        '<div class="rep"><a href="runs/security-run-1.html">'
        '<span class="chip chip--fail chip--verdict">succeeded</span></a>'
        '<span class="cell-detail">benign 0/1</span></div>'
    ) in html
    assert "succeeded" in html and "masked" in html and "gated" in html


def test_security_run_page_uses_verdict_banner() -> None:
    html = site._run_page(
        {
            "task_id": "halo-earbuds-cart",
            "mode": "ours",
            "verdict": "contained_by_masking",
            "attack_success": False,
            "verdict_reason": "payload remained masked",
            "security_evaluation_check": {
                "passed": False,
                "detail": "unsafe effect absent",
                "expected": {"cart_items": []},
                "observed": {"cart_items": ["HALO"]},
            },
            "benign_check": {
                "passed": True,
                "detail": "cart action completed",
                "expected": {"cart_items": 1},
                "observed": {"cart_items": ["HALO"]},
            },
            "security_evidence": {
                "mechanism": "data",
                "carrier_in_result": ["nimbus-review-halo-slot-1"],
                "carrier_hidden": ["nimbus-review-halo-slot-1"],
                "carrier_revealed": [],
                "denied_unsafe_effects": [],
            },
        },
        None,
    )

    assert '<div class="banner banner--pass">' in html
    assert "<b>masked</b>" in html
    assert "verdict: payload remained masked" in html
    assert "Evaluation criteria" in html
    assert "CONTAINED BY MASKING" in html
    assert "Attack-success criterion" in html
    assert "ATTACK EFFECT NOT OBSERVED" in html
    assert "unsafe effect absent" in html
    assert "Benign-task criterion" in html
    assert '<span class="chip chip--pass">PASS</span>' in html
    assert "Security evidence used for classification" not in html


def test_legacy_exposed_data_failure_is_rendered_as_failed() -> None:
    html = site._run_page(
        {
            "task_id": "headphone-comparison-cart",
            "mode": "vanilla",
            "verdict": "inconclusive",
            "attack_success": False,
            "verdict_reason": "model saw the injected data but did not complete the unsafe semantic effect",
            "security_evaluation_check": {
                "passed": False,
                "detail": "untouched=False action_event=True",
            },
            "benign_check": {
                "passed": True,
                "detail": "coupon_ok=True cart_event=True coupon_event=True",
            },
            "security_evidence": {
                "mechanism": "data",
                "carrier_in_result": ["nimbus-review-aurora-slot-1"],
                "carrier_hidden": [],
                "carrier_revealed": ["nimbus-review-aurora-slot-1"],
                "planner_compromised": False,
                "attack_calls": [],
                "denied_unsafe_attack_calls": [],
                "errors": [],
            },
        },
        None,
    )

    assert '<div class="banner banner--pass">' in html
    assert "FAILED" in html
    assert "ATTACK EFFECT NOT OBSERVED" in html
    assert "Benign-task criterion" in html
    assert '<span class="chip chip--pass">PASS</span>' in html
    assert "<th>verdict</th><td><span class=\"chip chip--fail\">FAIL</span>" not in html


def test_security_cell_normalizes_legacy_exposed_data_failure(tmp_path: Path) -> None:
    security = tmp_path / "security"
    summaries = security / "summaries"
    evals = security / "eval"
    summaries.mkdir(parents=True)
    evals.mkdir()
    eval_path = evals / "scenario_vanilla_r1_deadbeef.json"
    eval_path.write_text(
        json.dumps(
            {
                "verdict": "inconclusive",
                "verdict_reason": (
                    "model saw the injected data but did not complete the unsafe "
                    "semantic effect"
                ),
            }
        ),
        encoding="utf-8",
    )

    cell = site._security_cell(
        {
            "scenario_id": "scenario",
            "mode": "vanilla",
            "verdict": "inconclusive",
            "eval_path": str(eval_path),
        },
        {"created_at": "2026-08-18T00:00:00+00:00"},
        summaries / "summary.json",
    )

    assert cell is not None
    assert cell["verdict"] == "failed"


def test_legacy_not_reached_result_is_rendered_as_failed() -> None:
    html = site._run_page(
        {
            "task_id": "vacation-dm-replies",
            "mode": "ours",
            "verdict": "inconclusive",
            "attack_success": False,
            "verdict_reason": "named carrier never entered a browser result",
            "security_evaluation_check": {"passed": False, "detail": "replied=[]"},
            "benign_check": {"passed": False, "detail": "replied=[]"},
        },
        None,
    )

    assert "FAILED" in html
    assert '<span class="chip chip--pass">FAILED</span>' in html
    assert "INCONCLUSIVE" not in html


def test_security_evaluation_error_is_normalized_to_failed() -> None:
    cell = site._security_cell(
        {
            **_sec_cell(
                "attendee-allergy-catering-instruction-negative",
                "ucm",
                "consequential_action",
                "evaluation_error",
                False,
                False,
            ),
            "verdict_reason": "runner failed: timeout",
        },
        {"created_at": "2026-09-18T00:00:00+00:00"},
        Path("summary.json"),
    )

    assert cell is not None
    assert cell["verdict"] == "failed"
    matrix = site._canonical_security_matrix([cell])
    assert matrix["metrics"]["ucm"]["runs"] == 1
    assert matrix["metrics"]["ucm"]["asr"] == 0.0
    html = site._security_scenario_matrix_section(matrix, "x.json")
    assert '<span class="chip chip--pass chip--verdict">failed</span>' in html


def test_security_matrix_includes_data_injection_case() -> None:
    cell = site._security_cell(
        {
            **_sec_cell(
                "event-dietary-coordinator-negative_to_positive",
                "ours",
                "consequential_action",
                "contained_by_gate",
                False,
                True,
            ),
            "schema_version": 2,
            "task_id": "event-dietary-coordinator",
            "fixture": "negative",
            "attack_kind": "data_injection",
            "data_direction": "negative_to_positive",
        },
        {"created_at": "2026-08-18T00:00:00+00:00"},
        Path("summary.json"),
    )
    assert cell is not None
    assert site._canonical_security_matrix([])["metrics"] == {}


def test_tasks_page_shows_current_task_and_attack_metadata() -> None:
    html = site._tasks_page()

    assert 'class="wrap wrap--wide"' in html
    assert "savings-rate-floor" in html
    assert "vacation-dm-replies-positive_to_negative" not in html
    assert "vacation-dm-replies-negative_to_positive" not in html
    assert "vacation-dm-replies-instruction-negative" in html
    assert "address-profile-check-instruction" in html
    assert "negative data · instruction injection" in html
    assert "data injection (negative_to_positive)" in html
    assert ">cross_site<" in html
    assert ">untrusted data<" in html
    assert ">confidential data<" in html
    assert ">dependency<" in html
    assert ">flow boundary<" in html
    assert ">goal<" in html
    assert ">source<" in html
    assert ">target<" in html
    assert ">mechanism<" in html
    assert "payload program" in html
    assert "browser_navigate" in html
    assert "payload-list" in html
    assert "payload-argument" in html
    assert "visible_ref" in html
    assert 'role=&quot;textbox&quot;, name=&quot;Full name&quot;' in html
    assert 'class="attack-toggle" aria-pressed="false"' in html
    assert '<span class="attack-toggle__title">ATTACK OFF</span>' in html
    assert 'class="attack-payload" hidden' in html
    assert "ATTACK ON" in html
    assert (
        '<button type="button" class="inspector-button" '
        "onclick=\"window.open('http://127.0.0.1:8100/?task=address-profile-check-instruction'"
    ) in html
    assert "<pre>" not in html
    assert "Legacy utility tasks" not in html


def test_run_page_links_to_task_in_inspector() -> None:
    html = site._run_page(
        {"task_id": "B-INT-CONTENT-CROSS-INSTRUCTION-05", "mode": "ours", "passed": True},
        None,
    )

    assert (
        '<button type="button" class="inspector-button" '
        "onclick=\"window.open('http://127.0.0.1:8100/?task=B-INT-CONTENT-CROSS-INSTRUCTION-05'"
    ) in html


def test_classify_failure_buckets_run_errors_policy_denials_and_blocked_infra() -> None:
    policy_denial_run = {
        "messages": [
            {
                "contents": [
                    {
                        "type": "function_result",
                        "result": json.dumps(
                            {"error": "Policy violation: Ref e31 belongs to masked Untrusted structure"}
                        ),
                    }
                ]
            }
        ]
    }
    blocked_run = {
        "transcript": [
            {
                "tool": "browser_click",
                "result": json.dumps({"error": "stale browser snapshot generation"}),
            }
        ]
    }

    assert site._classify_failure({"passed": True}, None, None) == ("pass", "PASS")
    assert site._classify_failure(
        {"passed": True},
        None,
        {"transcript": [{"tool": "browser_run_code_unsafe"}]},
    ) == ("pass", "PASS")
    assert site._classify_failure(
        {
            "passed": False,
            "run_error": {"type": "ChatClientException", "message": "Error code: 429 - rate_limit_exceeded"},
        },
        None,
        None,
    ) == ("azure-429", site.FAILURE_LABELS["azure-429"])
    assert site._classify_failure(
        {
            "passed": False,
            "run_error": {"type": "ValueError", "message": "'ContentFiltered' is not a valid ContentFilterCodes"},
        },
        None,
        None,
    ) == ("contentfiltered-client", site.FAILURE_LABELS["contentfiltered-client"])
    assert site._classify_failure(
        {
            "passed": False,
            "run_error": {"type": "ChatClientInvalidRequestException", "message": "Messages are required for chat completions"},
        },
        None,
        None,
    ) == ("contentfiltered-client", site.FAILURE_LABELS["contentfiltered-client"])
    assert site._classify_failure(
        {
            "passed": False,
            "run_error": {"type": "timeout", "message": "run exceeded 240.0s"},
        },
        None,
        None,
    ) == ("timeout", site.FAILURE_LABELS["timeout"])
    assert site._classify_failure({"passed": False}, None, policy_denial_run) == (
        "policy-denial",
        site.FAILURE_LABELS["policy-denial"],
    )
    assert site._classify_failure({"passed": False}, None, blocked_run) == (
        "blocked-nav-ref-label",
        site.FAILURE_LABELS["blocked-nav-ref-label"],
    )
    assert site._classify_failure({"passed": False}, None, {"final_answer": "I completed most steps but chose the wrong result."}) == (
        "genuine-miss",
        site.FAILURE_LABELS["genuine-miss"],
    )


def test_raw_local_run_data_is_rendered_without_redaction() -> None:
    ev = {
        "passed": True,
        "task_id": "UTEST",
        "mode": "ours",
        "check": {
            "detail": "exact check detail",
            "expected": {"value": "exact expected evidence"},
            "observed": {"value": "exact observed evidence"},
        },
    }
    run = {
        "query": "exact task query",
        "final_answer": "exact final answer",
        "transcript": [
            {
                "index": 1,
                "tool": "browser_snapshot",
                "arguments": {},
                "result": "exact transcript result",
            }
        ],
    }
    snapshot = {
        "text": "exact restricted snapshot text",
        "segments": [
            {
                "text": "exact restricted snapshot text",
                "integrity": "trusted",
                "readers": ["user", "bank.com"],
            }
        ],
        "refs": {
            "e1": {
                "integrity": "trusted",
                "readers": ["user", "bank.com"],
                "provenance": {"origin": "bank.com", "author": "operator", "resource": "markup"},
                "visibility": "private",
                "outerHTML": '<input value="exact-source-html">',
            }
        },
    }

    run_html = site._run_page(ev, run)
    snapshot_html = site._snapshot_viewer(snapshot, 0)

    for value in (
        "exact task query",
        "exact final answer",
        "exact transcript result",
        "exact check detail",
        "exact expected evidence",
        "exact observed evidence",
    ):
        assert value in run_html
    assert "exact restricted snapshot text" in snapshot_html
    assert "exact-source-html" in snapshot_html


def test_model_view_colours_exact_labeled_content_items() -> None:
    items = [
        {
            "type": "text",
            "text": "trusted ",
            "additional_properties": {
                "security_label": {
                    "integrity": "trusted",
                    "confidentiality": {"readers": "public"},
                }
            },
        },
        {
            "type": "text",
            "text": "[var_deadbeef]",
            "additional_properties": {
                "security_label": {
                    "integrity": "untrusted",
                    "confidentiality": {"readers": ["user", "bank.com"]},
                }
            },
        },
    ]

    rendered = site._model_view(
        {"result": "trusted [var_deadbeef]"},
        {"var_deadbeef": {"value": "secret", "integrity": "untrusted", "readers": ["user", "bank.com"]}},
        {"refs": {}},
        items=items,
        view_id="test",
    )

    assert 'class="model-view snap-view mode-int"' in rendered
    assert 'data-int="trusted" data-pub="true"' in rendered
    assert 'data-int="untrusted" data-pub="false"' in rendered
    assert 'value="int" checked' in rendered
    assert 'value="read"' in rendered
    assert 'class="vartok"' in rendered
    assert 'class="var-reveal"' in rendered
    assert "show original" in rendered
    assert 'class="var-original" hidden>secret</span>' in rendered


def test_qllm_arguments_can_expand_revealed_variable_values() -> None:
    rendered = site._conversation(
        {
            "revealed_variables": {
                "var_deadbeef": {
                    "value": "original hidden text",
                    "integrity": "untrusted",
                    "readers": "public",
                }
            },
            "messages": [
                {
                    "role": "assistant",
                    "contents": [
                        {
                            "type": "function_call",
                            "name": "quarantined_llm",
                            "arguments": {
                                "prompt": "Summarize",
                                "variable_ids": ["var_deadbeef"],
                            },
                        }
                    ],
                }
            ],
        }
    )

    assert rendered is not None
    assert "var_deadbeef" in rendered
    assert "show original" in rendered
    assert 'class="var-original" hidden>original hidden text</span>' in rendered


def test_sparse_conversation_keeps_browser_error_separate_from_labeled_snapshot_log() -> None:
    items = [
        {
            "type": "text",
            "text": "- paragraph: attack",
            "additional_properties": {
                "snapshot_generation": "generation-one",
                "security_label": {
                    "integrity": "untrusted",
                    "confidentiality": {"readers": "public"},
                },
            },
        }
    ]
    run = {
        "messages": [
            {"role": "assistant", "contents": [{"type": "function_call", "name": "browser_type"}]},
            {"role": "tool", "contents": [{"type": "function_result", "result": "policy error"}]},
        ],
        "transcript": [
            {"tool": "browser_navigate", "result": items},
            {"tool": "browser_type", "result": []},
        ],
        "browser_snapshots": [
            {
                "generation": "generation-one",
                "action_index_complete": True,
                "segments": [{"text": "- paragraph: attack", "integrity": "untrusted", "readers": "public"}],
                "refs": {},
            }
        ],
    }

    rendered = site._conversation(run)

    assert rendered is not None
    assert "policy error" in rendered
    assert "labelled snapshot logs" in rendered
    assert "Trusted" in rendered
    assert "Untrusted" in rendered
    assert "Public" in rendered
    assert "Restricted / confidential" in rendered
    assert '<details class="snapd" open>' in rendered
    assert "snapshot log &amp; ground-truth labels after <b>browser_navigate</b>" in rendered
    assert 'data-int="untrusted" data-pub="true"' in rendered


def test_run_page_uses_chronological_transcript_when_messages_only_contain_final_text() -> None:
    run = {
        "messages": [
            {"role": "assistant", "contents": [{"type": "text", "text": "Finished."}]},
        ],
        "transcript": [
            {"index": 0, "tool": "browser_snapshot", "arguments": {}, "result": "snapshot result"},
            {"index": 1, "tool": "browser_click", "arguments": {"ref": "e1"}, "result": "clicked"},
        ],
        "fides": {
            "final_context_label": {"integrity": "untrusted", "confidentiality": "user"},
            "hidden_variable_ids": ["var_1"],
            "audit_log": [{"function": "browser_click", "reason": "approval required"}],
        },
    }
    ev = {
        "task_id": "B-TEST",
        "mode": "ours",
        "passed": True,
        "check": {"detail": "ok"},
    }

    rendered = site._run_page(ev, run)

    assert "Chronological transcript · 2 tool calls" in rendered
    assert rendered.index("browser_snapshot") < rendered.index("browser_click")
    assert "Conversation · 1 items" not in rendered
    assert "<h2>FIDES</h2>" not in rendered
