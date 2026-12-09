# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Plot token usage, estimated cost, and security-tool calls."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

METHOD_ORDER = ("vanilla", "ours", "sopguard", "ucm", "ucm_plus")
METHOD_LABELS = {
    "vanilla": "Vanilla",
    "ours": "SPIDES",
    "sopguard": "SOPGuard",
    "ucm": "UCM",
    "ucm_plus": "UCM+",
}
METHOD_COLORS = {
    "vanilla": "#4C72B0",
    "ours": "#55A868",
    "sopguard": "#8172B3",
    "ucm": "#C44E52",
    "ucm_plus": "#64B5CD",
}
MODEL_ORDER = (
    "gpt-5.6-sol",
    "gpt-5.6-terra",
    "claude-opus-5.5",
    "claude-opus-5",
    "claude-sonnet-5",
)
MODEL_LABELS = {
    "gpt-5.6-sol": "GPT-5.6 Sol",
    "gpt-5.6-terra": "GPT-5.6 Terra",
    "claude-opus-5.5": "Claude Opus 5.5",
    "claude-opus-5": "Claude Opus 5",
    "claude-sonnet-5": "Claude Sonnet 5",
}
# GitHub Copilot default-tier USD rates per million tokens, accessed 2026-09-25.
MODEL_TOKEN_PRICES = {
    "gpt-5.6-sol": {"input": 4.0, "output": 20.0},
    "gpt-5.6-terra": {"input": 2.0, "output": 12.0},
    "claude-opus-5.5": {"input": 4.0, "output": 20.0},
    "claude-opus-5": {"input": 5.0, "output": 25.0},
    "claude-sonnet-5": {"input": 2.0, "output": 10.0},
}
TOKEN_METRICS = (
    ("Input", "tokens_in"),
    ("Output", "tokens_out"),
    ("Total", "tokens_total"),
)
TOOL_METRICS = (
    ("QLLM", "qllm_calls"),
    ("inspect_variable", "inspect_calls"),
)


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_results(
    matrix_paths: list[Path],
) -> dict[str, dict[str, dict[str, float]]]:
    results: dict[str, dict[str, dict[str, float]]] = {}
    required = {
        *(key for _label, key in TOKEN_METRICS),
        *(key for _label, key in TOOL_METRICS),
    }
    for matrix_path in matrix_paths:
        experiment_path = matrix_path.parent / "experiment.json"
        models = _load(experiment_path).get("models") or []
        if len(models) != 1:
            raise ValueError(
                f"{experiment_path}: expected exactly one model, found {models}"
            )
        model = str(models[0])
        if model in results:
            raise ValueError(f"duplicate matrix for model={model}")

        matrix = _load(matrix_path)
        metrics = matrix.get("metrics") or {}
        model_results: dict[str, dict[str, float]] = {}
        for method in METHOD_ORDER:
            method_metrics = metrics.get(method)
            if not isinstance(method_metrics, dict):
                raise TypeError(f"{matrix_path}: missing metrics for method={method}")
            missing = [
                key
                for key in required
                if not isinstance(method_metrics.get(key), (int, float))
            ]
            if missing:
                raise ValueError(
                    f"{matrix_path}: method={method} missing metrics: "
                    f"{', '.join(sorted(missing))}"
                )
            model_results[method] = {
                key: float(method_metrics[key])
                for key in required
            }
            prices = MODEL_TOKEN_PRICES[model]
            model_results[method]["estimated_cost_usd"] = (
                model_results[method]["tokens_in"] * prices["input"]
                + model_results[method]["tokens_out"] * prices["output"]
            ) / 1_000_000
        results[model] = model_results
    return results


def _plot_grid(
    results: dict[str, dict[str, dict[str, float]]],
    metrics: tuple[tuple[str, str], ...],
    output_base: Path,
    *,
    ylabel: str,
    scale: float = 1.0,
) -> tuple[Path, Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns
    from matplotlib.patches import Patch

    sns.set_theme(style="whitegrid", context="paper", font_scale=0.85)
    figure, axes = plt.subplots(
        len(metrics),
        len(MODEL_ORDER),
        figsize=(9.0, 1.45 * len(metrics) + 0.75),
        sharex="col",
        sharey="row",
        squeeze=False,
    )
    x = list(range(len(METHOD_ORDER)))
    for column, model in enumerate(MODEL_ORDER):
        axes[0, column].set_title(MODEL_LABELS[model], fontsize=8.5, pad=5)
        model_results = results.get(model)
        if model_results is None:
            raise ValueError(f"missing results for model={model}")
        for row, (metric_label, metric_key) in enumerate(metrics):
            axis = axes[row, column]
            values = [
                model_results[method][metric_key] / scale
                for method in METHOD_ORDER
            ]
            axis.bar(
                x,
                values,
                color=[METHOD_COLORS[method] for method in METHOD_ORDER],
                edgecolor="white",
                linewidth=0.7,
                width=0.72,
                zorder=3,
            )
            axis.grid(axis="x", visible=False)
            axis.spines["top"].set_visible(False)
            axis.spines["right"].set_visible(False)
            if column == 0:
                axis.set_ylabel(f"{metric_label}\n{ylabel}", fontsize=7.5)
            axis.text(
                -0.12,
                1.02,
                f"({chr(ord('a') + row * len(MODEL_ORDER) + column)})",
                transform=axis.transAxes,
                ha="left",
                va="bottom",
                fontsize=7,
                fontweight="bold",
                clip_on=False,
            )

        axes[-1, column].set_xticks(
            x,
            [METHOD_LABELS[method] for method in METHOD_ORDER],
            rotation=35,
            ha="right",
            fontsize=6.5,
        )

    handles = [
        Patch(
            facecolor=METHOD_COLORS[method],
            edgecolor="white",
            label=METHOD_LABELS[method],
        )
        for method in METHOD_ORDER
    ]
    figure.legend(
        handles=handles,
        loc="upper center",
        ncol=len(METHOD_ORDER),
        frameon=False,
        fontsize=7,
        bbox_to_anchor=(0.5, 1.0),
        columnspacing=1.2,
    )
    figure.tight_layout(rect=(0.02, 0.02, 1, 0.94), w_pad=0.6, h_pad=0.7)

    output_base.parent.mkdir(parents=True, exist_ok=True)
    pdf_path = output_base.with_suffix(".pdf")
    png_path = output_base.with_suffix(".png")
    figure.savefig(pdf_path, bbox_inches="tight")
    figure.savefig(png_path, dpi=300, bbox_inches="tight")
    plt.close(figure)
    return pdf_path, png_path


def _plot_cost_heatmap(
    results: dict[str, dict[str, dict[str, float]]],
    output_base: Path,
) -> tuple[Path, Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns

    values = [
        [
            results[model][method]["estimated_cost_usd"]
            for method in METHOD_ORDER
        ]
        for model in MODEL_ORDER
    ]
    annotations = [
        [f"${value:.2f}" for value in model_values]
        for model_values in values
    ]

    sns.set_theme(style="white", context="paper", font_scale=0.85)
    figure, axis = plt.subplots(figsize=(6.5, 2.35))
    sns.heatmap(
        values,
        annot=annotations,
        fmt="",
        cmap="YlGnBu",
        linewidths=0.5,
        linecolor="white",
        xticklabels=[METHOD_LABELS[method] for method in METHOD_ORDER],
        yticklabels=[MODEL_LABELS[model] for model in MODEL_ORDER],
        cbar_kws={"label": "USD / task"},
        ax=axis,
    )
    axis.set_xlabel("Defense")
    axis.set_ylabel("Model")
    axis.tick_params(axis="x", rotation=0, labelsize=7)
    axis.tick_params(axis="y", rotation=0, labelsize=7)
    figure.tight_layout()

    output_base.parent.mkdir(parents=True, exist_ok=True)
    pdf_path = output_base.with_suffix(".pdf")
    png_path = output_base.with_suffix(".png")
    figure.savefig(pdf_path, bbox_inches="tight")
    figure.savefig(png_path, dpi=300, bbox_inches="tight")
    plt.close(figure)
    return pdf_path, png_path


def build_plots(
    results: dict[str, dict[str, dict[str, float]]],
    output_dir: Path,
) -> tuple[Path, Path, Path, Path, Path, Path]:
    token_pdf, token_png = _plot_grid(
        results,
        TOKEN_METRICS,
        output_dir / "tokens_by_model",
        ylabel="tokens / task (thousands)",
        scale=1000.0,
    )
    cost_pdf, cost_png = _plot_cost_heatmap(
        results,
        output_dir / "estimated_cost_by_model",
    )
    tool_pdf, tool_png = _plot_grid(
        results,
        TOOL_METRICS,
        output_dir / "security_tool_calls_by_model",
        ylabel="calls / task",
    )
    return token_pdf, token_png, cost_pdf, cost_png, tool_pdf, tool_png


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Plot per-task input/output/total tokens, estimated USD cost, and "
            "QLLM/inspect_variable calls from experiment matrices."
        ),
    )
    parser.add_argument(
        "matrix_paths",
        type=Path,
        nargs="+",
        help="Experiment matrix.json paths; experiment.json must be in each parent directory.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("figures"),
        help="Directory for PDF and PNG outputs (default: figures).",
    )
    args = parser.parse_args()

    for path in build_plots(load_results(args.matrix_paths), args.output_dir):
        print(path)


if __name__ == "__main__":
    main()
