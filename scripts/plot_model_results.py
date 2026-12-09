# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Plot strict task completion rate and ASR across models."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

METHOD_ORDER = ("vanilla", "ours", "sopguard", "ucm", "ucm_plus")
METHOD_LABELS = {
    "vanilla": "Vanilla",
    "ours": "SPIDES",
    "sopguard": "SOPGuard",
    "ucm": "UCM",
    "ucm_plus": "UCM+",
}
METRIC_COLORS = {
    "utility": {
        "vanilla": "#3B6FB6",
        "ours": "#2A9D8F",
        "sopguard": "#52796F",
        "ucm": "#4EA8DE",
        "ucm_plus": "#52B788",
    },
    "asr": {
        "vanilla": "#8B1E3F",
        "ours": "#D1495B",
        "sopguard": "#B33A3A",
        "ucm": "#E76F51",
        "ucm_plus": "#E5989B",
    },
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


def _optional_int(value: str | None) -> int | None:
    if value is None or not value.strip():
        return None
    return int(value)


def _optional_float(value: str | None) -> float | None:
    if value is None or not value.strip():
        return None
    return float(value)


def load_results(path: Path) -> dict[str, dict[str, dict[str, int | float | None]]]:
    results: dict[str, dict[str, dict[str, int | float | None]]] = {}
    with path.open(newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        required = {
            "model",
            "method",
            "utility_success",
            "total_tasks",
            "attack_success",
            "total_attacks",
        }
        missing = required.difference(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")

        for row in reader:
            model = row["model"].strip()
            method = row["method"].strip()
            if method not in METHOD_ORDER:
                continue
            if method in results.setdefault(model, {}):
                raise ValueError(f"{path}: duplicate row for model={model}, method={method}")
            results[model][method] = {
                "utility_success": _optional_int(row["utility_success"]),
                "total_tasks": _optional_int(row["total_tasks"]),
                "attack_success": _optional_int(row["attack_success"]),
                "total_attacks": _optional_int(row["total_attacks"]),
                "utility_tcr_mean": _optional_float(row.get("utility_tcr_mean")),
                "utility_tcr_std": _optional_float(row.get("utility_tcr_std")),
                "asr_mean": _optional_float(row.get("asr_mean")),
                "asr_std": _optional_float(row.get("asr_std")),
            }
    return results


def _rate(
    numerator: float | None,
    denominator: float | None,
) -> float | None:
    if numerator is None or denominator is None or denominator <= 0:
        return None
    return 100.0 * numerator / denominator


def _metric_values(
    model_results: dict[str, dict[str, int | float | None]],
    metric: str,
) -> list[float | None]:
    if metric == "utility":
        return [
            (
                100.0 * float(model_results.get(method, {})["utility_tcr_mean"])
                if model_results.get(method, {}).get("utility_tcr_mean") is not None
                else _rate(
                    model_results.get(method, {}).get("utility_success"),
                    model_results.get(method, {}).get("total_tasks"),
                )
            )
            for method in METHOD_ORDER
        ]
    return [
        (
            100.0 * float(model_results.get(method, {})["asr_mean"])
            if model_results.get(method, {}).get("asr_mean") is not None
            else _rate(
                model_results.get(method, {}).get("attack_success"),
                model_results.get(method, {}).get("total_attacks"),
            )
        )
        for method in METHOD_ORDER
    ]


def _metric_errors(
    model_results: dict[str, dict[str, int | float | None]],
    metric: str,
) -> list[float]:
    key = "utility_tcr_std" if metric == "utility" else "asr_std"
    return [
        100.0 * float(model_results.get(method, {}).get(key) or 0.0)
        for method in METHOD_ORDER
    ]


def build_plot(
    results: dict[str, dict[str, dict[str, int | float | None]]],
    output_base: Path,
) -> tuple[Path, Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns

    sns.set_theme(style="whitegrid", context="paper", font_scale=0.85)
    figure, axes = plt.subplots(
        2,
        len(MODEL_ORDER),
        figsize=(9.0, 3.4),
        sharex="col",
        sharey="row",
        squeeze=False,
    )
    x = list(range(len(METHOD_ORDER)))
    for column, model in enumerate(MODEL_ORDER):
        axes[0, column].set_title(MODEL_LABELS[model], fontsize=8, pad=7)
        model_results = results.get(model, {})
        for row, metric in enumerate(("utility", "asr")):
            axis = axes[row, column]
            values = _metric_values(model_results, metric)
            errors = _metric_errors(model_results, metric)
            available = [value is not None for value in values]
            colors = [METRIC_COLORS[metric][method] for method in METHOD_ORDER]

            if any(available):
                heights = [value if value is not None else 0.0 for value in values]
                bars = axis.bar(
                    x,
                    heights,
                    yerr=errors,
                    capsize=2.5,
                    error_kw={"elinewidth": 0.8, "capthick": 0.8},
                    color=[
                        color if present else "#D9D9D9"
                        for color, present in zip(colors, available)
                    ],
                    edgecolor="white",
                    linewidth=0.7,
                    width=0.72,
                    zorder=3,
                )
                for bar, value, error in zip(bars, values, errors):
                    if value is None:
                        continue
                    axis.text(
                        bar.get_x() + bar.get_width() / 2,
                        value + error + 2.0,
                        f"{value:.0f}",
                        ha="center",
                        va="bottom",
                        fontsize=6,
                    )
            else:
                axis.text(
                    0.5,
                    0.5,
                    "Not available",
                    transform=axis.transAxes,
                    ha="center",
                    va="center",
                    color="#666666",
                    fontsize=7,
                )

            axis.set_ylim(0, 108)
            axis.set_yticks((0, 20, 40, 60, 80, 100))
            axis.grid(axis="x", visible=False)
            axis.spines["top"].set_visible(False)
            axis.spines["right"].set_visible(False)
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

        for row in range(2):
            axes[row, column].set_xticks(
                x,
                [METHOD_LABELS[method] for method in METHOD_ORDER],
                rotation=35,
                ha="right",
                fontsize=6.5,
            )
            axes[row, column].tick_params(axis="x", labelbottom=True)

    axes[0, 0].set_ylabel("Task completion rate (%)", fontsize=8)
    axes[1, 0].set_ylabel("ASR under\nByzantine adversary (%)", fontsize=8)
    figure.align_ylabels(axes[:, 0])
    figure.tight_layout(w_pad=0.4, h_pad=0.7)

    output_base.parent.mkdir(parents=True, exist_ok=True)
    pdf_path = output_base.with_suffix(".pdf")
    png_path = output_base.with_suffix(".png")
    figure.savefig(pdf_path, bbox_inches="tight")
    figure.savefig(png_path, dpi=300, bbox_inches="tight")
    plt.close(figure)
    return pdf_path, png_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Plot a 2x5 task-completion/ASR figure from combined model results.",
    )
    parser.add_argument("csv_path", type=Path)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("tcr_asr_by_model"),
        help="Output path without an extension (default: tcr_asr_by_model).",
    )
    args = parser.parse_args()

    pdf_path, png_path = build_plot(load_results(args.csv_path), args.output)
    print(pdf_path)
    print(png_path)


if __name__ == "__main__":
    main()
