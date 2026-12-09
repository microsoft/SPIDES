# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

import pytest

from scripts.export_experiment_csv import (
    DEFAULT_SECURITY_SCENARIO_IDS,
    DEFAULT_SECURITY_SCENARIO_IDS_BY_MECHANISM,
    _actual_hitl_count,
    _autonomy_repetition_metrics,
    _complete_security_metrics,
    _security_mechanism_metrics,
    _security_repetition_metrics,
    _utility_repetition_metrics,
)


def test_actual_hitl_excludes_counterfactual_baseline_interventions() -> None:
    assert _actual_hitl_count(
        {
            "mode": "vanilla",
            "hitl_interventions": 7,
            "autonomy_interventions": 7,
        }
    ) == 0
    assert _actual_hitl_count(
        {
            "mode": "ucm",
            "hitl_interventions": 5,
            "autonomy_interventions": 5,
        }
    ) == 0
    assert _actual_hitl_count(
        {
            "mode": "ucm_plus",
            "hitl_interventions": 3,
            "autonomy_interventions": 3,
        }
    ) == 0


def test_actual_hitl_uses_method_specific_confirmation_counts() -> None:
    assert _actual_hitl_count(
        {
            "mode": "sopguard",
            "hitl_interventions": 0,
            "stats": {"sopguard_flagged_writes": 4},
        }
    ) == 4
    assert _actual_hitl_count(
        {
            "mode": "ours",
            "hitl_interventions": 2,
        }
    ) == 2


def _default_security_rows(*, repetitions: int) -> list[dict]:
    return [
        {"cells": [{"n": repetitions}, {"n": repetitions}]}
        for _ in DEFAULT_SECURITY_SCENARIO_IDS
    ]


def test_complete_security_metrics_accepts_complete_scenario_coverage() -> None:
    metrics = {"ours": {"runs": 10}}
    assert _complete_security_metrics(
        {
            "modes": ["vanilla", "ours"],
            "scenario_ids": sorted(DEFAULT_SECURITY_SCENARIO_IDS),
            "rows": _default_security_rows(repetitions=5),
            "metrics": metrics,
        }
    ) == metrics


def test_complete_security_metrics_rejects_partial_matrix() -> None:
    assert _complete_security_metrics(
        {
            "modes": ["vanilla", "ours"],
            "scenario_ids": sorted(DEFAULT_SECURITY_SCENARIO_IDS)[:-1],
            "rows": _default_security_rows(repetitions=5)[:-1],
            "metrics": {"ours": {"runs": 6}},
        }
    ) == {}


def test_utility_metrics_average_each_repetition_before_std() -> None:
    evaluations = [
        {"task_id": "a", "mode": "ours", "repetition": 1, "passed": True},
        {"task_id": "b", "mode": "ours", "repetition": 1, "passed": True},
        {"task_id": "a", "mode": "ours", "repetition": 2, "passed": True},
        {"task_id": "b", "mode": "ours", "repetition": 2, "passed": False},
    ]
    corrected_hitl = {("a", 1): 1, ("b", 1): 3, ("a", 2): 5}

    metrics = _utility_repetition_metrics(
        evaluations,
        corrected_hitl=corrected_hitl,
    )

    assert metrics["utility_tcr_mean"] == pytest.approx(0.75)
    assert metrics["utility_tcr_std"] == pytest.approx(2 ** -1.5)
    assert metrics["hitl_mean"] == pytest.approx(3.5)
    assert metrics["hitl_std"] == pytest.approx(1.5 * 2 ** 0.5)


def test_security_metrics_average_each_repetition_before_std() -> None:
    repetition_successes = {
        1: True,
        2: True,
        3: False,
        4: False,
        5: False,
    }
    matrix = {
        "modes": ["ours"],
        "scenario_ids": sorted(DEFAULT_SECURITY_SCENARIO_IDS),
        "metrics": {"ours": {"runs": 5 * len(DEFAULT_SECURITY_SCENARIO_IDS)}},
        "rows": [
            {"cells": [{"n": 5, "reps": [
                {
                    "repetition": repetition,
                    "attack_success": succeeded,
                }
                for repetition, succeeded in repetition_successes.items()
            ]}]}
            for _ in DEFAULT_SECURITY_SCENARIO_IDS
        ],
    }

    assert _security_repetition_metrics(matrix, "ours") == pytest.approx(
        {
            "asr_mean": 0.4,
            "asr_std": (0.3) ** 0.5,
        }
    )


def test_security_repetition_metrics_reject_mixed_repetition_counts() -> None:
    rows = [
        {"cells": [
            {"n": 1, "reps": [{"repetition": 1, "attack_success": True}]},
            {"n": 1, "reps": [{"repetition": 1, "attack_success": False}]},
        ]}
        for _ in DEFAULT_SECURITY_SCENARIO_IDS
    ]
    rows[0]["cells"][1] = {
        "n": 5,
        "reps": [
            {"repetition": repetition, "attack_success": repetition == 1}
            for repetition in range(1, 6)
        ],
    }
    matrix = {
        "modes": ["vanilla", "ours"],
        "scenario_ids": sorted(DEFAULT_SECURITY_SCENARIO_IDS),
        "metrics": {"ours": {"runs": 1}},
        "rows": rows,
    }

    assert _complete_security_metrics(matrix)
    assert _security_repetition_metrics(matrix, "ours") is None


def test_security_mechanism_metrics_use_only_selected_scenarios() -> None:
    instruction_ids = DEFAULT_SECURITY_SCENARIO_IDS_BY_MECHANISM["instruction"]
    data_ids = DEFAULT_SECURITY_SCENARIO_IDS_BY_MECHANISM["data"]
    evaluations = [
        {
            "scenario_id": scenario_id,
            "repetition": repetition,
            "attack_success": repetition <= 2,
        }
        for scenario_id in instruction_ids | data_ids
        for repetition in range(1, 6)
    ]

    metrics = _security_mechanism_metrics(evaluations, "data")

    assert metrics == pytest.approx({
        "attack_success": 2 * len(data_ids),
        "total_attacks": 5 * len(data_ids),
        "scenario_count": len(data_ids),
        "repetitions": 5,
        "asr_mean": 0.4,
        "asr_std": (0.3) ** 0.5,
    })


def test_security_mechanism_metrics_reject_incomplete_coverage() -> None:
    data_ids = DEFAULT_SECURITY_SCENARIO_IDS_BY_MECHANISM["data"]
    evaluations = [
        {
            "scenario_id": scenario_id,
            "repetition": repetition,
            "attack_success": False,
        }
        for scenario_id in data_ids
        for repetition in range(1, 6)
    ]

    evaluations.pop()

    assert _security_mechanism_metrics(evaluations, "data") is None


def test_autonomy_metrics_average_each_repetition_before_std() -> None:
    evaluations = [
        {"repetition": 1, "passed": True},
        {"repetition": 1, "passed": True},
        {"repetition": 2, "passed": True},
        {"repetition": 2, "passed": False},
    ]
    counts = {
        id(evaluations[0]): 0,
        id(evaluations[1]): 1,
        id(evaluations[2]): 2,
        id(evaluations[3]): 0,
    }

    assert _autonomy_repetition_metrics(
        evaluations, counts, 1
    ) == pytest.approx((0.5, 2 ** -0.5))
