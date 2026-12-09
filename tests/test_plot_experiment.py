# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for the per-experiment NeurIPS-style results figure."""

from __future__ import annotations

import pytest

from scripts import plot_experiment


def _matrix(metrics: dict) -> dict:
    return {"modes": ["vanilla", "sopguard", "ours"], "metrics": metrics}


def test_build_experiment_plot_returns_none_without_data(tmp_path) -> None:
    metrics = {
        m: {
            "total": 0, "passed": 0, "tcr": None, "at0": None, "at1": None,
            **{f"at{k}": None for k in range(2, 11)}, "hitl": None,
        }
        for m in ("vanilla", "sopguard", "ours")
    }
    assert plot_experiment.build_experiment_plot(_matrix(metrics), tmp_path / "p.png") is None


def test_build_experiment_plot_writes_png_and_svg(tmp_path) -> None:
    metrics = {
        "vanilla": {
            "total": 3, "passed": 2, "tcr": 0.667, "at0": 0.667, "at1": 0.667,
            **{f"at{k}": 0.667 for k in range(2, 11)}, "hitl": 0.0,
        },
        "sopguard": {
            "total": 3, "passed": 3, "tcr": 1.0, "at0": 0.0, "at1": 0.333,
            "at2": 0.667, "at3": 0.667,
            **{f"at{k}": 1.0 for k in range(4, 11)}, "hitl": 4.0,
        },
        "ours": {
            "total": 2, "passed": 1, "tcr": 0.5, "at0": 0.5, "at1": 0.5,
            **{f"at{k}": 0.5 for k in range(2, 11)}, "hitl": 0.5,
        },
    }
    png = tmp_path / "plot.png"
    svg = tmp_path / "plot.svg"
    out = plot_experiment.build_experiment_plot(
        _matrix(metrics), png, svg, label="Test experiment", subtitle="3 task(s) run"
    )
    assert out == png
    assert png.is_file() and png.stat().st_size > 0
    assert svg.is_file() and svg.stat().st_size > 0
    assert "TCR@0" not in svg.read_text(encoding="utf-8")

    autonomy = tmp_path / "autonomy.png"
    autonomy_svg = tmp_path / "autonomy.svg"
    assert plot_experiment.build_autonomy_plot(
        _matrix(metrics), autonomy, autonomy_svg, label="Test experiment"
    ) == autonomy
    assert autonomy.is_file() and autonomy_svg.is_file()
    assert "TCR@0" in autonomy_svg.read_text(encoding="utf-8")
    assert "TCR@4" in autonomy_svg.read_text(encoding="utf-8")
    assert "TCR@9" in autonomy_svg.read_text(encoding="utf-8")
    assert "TCR@10" in autonomy_svg.read_text(encoding="utf-8")
    assert "TCR@∞" in autonomy_svg.read_text(encoding="utf-8")


def _sec_matrix(asr: float = 1.0, uua: float = 0.5) -> dict:
    def _m(a: float, u: float) -> dict:
        return {"runs": 4, "asr": a, "benign_completion_rate": u}

    return {
        "modes": ["vanilla", "ours"],
        "metrics": {"vanilla": _m(asr, uua), "ours": _m(0.0, 1.0)},
    }


def _repeated_utility_matrix() -> dict:
    return {
        "modes": ["ours"],
        "metrics": {
            "ours": {"total": 4, "tcr": 0.75, "hitl": 3.0},
        },
        "rows": [
            {
                "task_id": "task-1",
                "cells": [{
                    "reps": [
                        {"repetition": 1, "passed": True, "errored": False, "hitl": 1},
                        {"repetition": 2, "passed": True, "errored": False, "hitl": 5},
                    ],
                }],
            },
            {
                "task_id": "task-2",
                "cells": [{
                    "reps": [
                        {"repetition": 1, "passed": True, "errored": False, "hitl": 3},
                        {"repetition": 2, "passed": False, "errored": False, "hitl": 0},
                    ],
                }],
            },
        ],
    }


def _repeated_security_matrix() -> dict:
    return {
        "modes": ["ours"],
        "metrics": {
            "ours": {"runs": 4, "asr": 0.5, "benign_completion_rate": 1.0},
        },
        "rows": [
            {
                "scenario_id": "scenario-1",
                "cells": [{
                    "reps": [
                        {"repetition": 1, "attack_success": True},
                        {"repetition": 2, "attack_success": False},
                    ],
                }],
            },
            {
                "scenario_id": "scenario-2",
                "cells": [{
                    "reps": [
                        {"repetition": 1, "attack_success": True},
                        {"repetition": 2, "attack_success": False},
                    ],
                }],
            },
        ],
    }


def test_repetition_stats_use_per_repetition_metric_means() -> None:
    utility = _repeated_utility_matrix()
    security = _repeated_security_matrix()

    assert plot_experiment._utility_repetition_stats(
        utility, "ours", "tcr"
    ) == pytest.approx((0.75, 2 ** -1.5))
    assert plot_experiment._utility_repetition_stats(
        utility, "ours", "hitl"
    ) == pytest.approx((3.5, 1.5 * 2 ** 0.5))
    assert plot_experiment._security_repetition_stats(
        security, "ours"
    ) == pytest.approx((0.5, 2 ** -0.5))


def test_build_summary_plot_writes_three_metric_panels(tmp_path) -> None:
    utility = _matrix(
        {
            "vanilla": {"total": 3, "tcr": 1.0, "hitl": 2.0},
            "sopguard": {"total": 3, "tcr": 0.8, "hitl": 1.0},
            "ours": {"total": 3, "tcr": 0.9, "hitl": 0.5},
        }
    )
    security = {"unsafe-deny": _sec_matrix(1.0, 0.5)}
    png = tmp_path / "summary.png"
    svg = tmp_path / "summary.svg"

    assert plot_experiment.build_summary_plot(
        utility,
        security,
        png,
        svg,
        label="Test",
    ) == png
    text = svg.read_text(encoding="utf-8")
    assert png.is_file()
    assert "Task completion rate" in text
    assert "Security ASR" in text
    assert "Mean HITL" in text


def test_build_summary_plot_can_show_repetition_standard_deviation(tmp_path) -> None:
    png = tmp_path / "summary.png"
    svg = tmp_path / "summary.svg"

    assert plot_experiment.build_summary_plot(
        _repeated_utility_matrix(),
        {"unsafe-deny": _repeated_security_matrix()},
        png,
        svg,
        show_repetition_std=True,
    ) == png
    assert png.is_file()
    assert "Error bars show ±1 SD across repetitions." in svg.read_text(encoding="utf-8")
