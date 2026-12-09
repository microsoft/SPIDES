# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Plot TCR across HITL budgets and the unlimited endpoint by model."""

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
BUDGETS: tuple[int | str, ...] = (*range(1, 11), "unlimited")


def load_results(path: Path) -> dict[str, dict[str, dict[int | str, tuple[float, float]]]]:
    results: dict[str, dict[str, dict[int | str, tuple[float, float]]]] = {}
    with path.open(newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        required = {"model", "method", "k", "tcr_at_k"}
        missing = required.difference(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")

        for row in reader:
            if row["method"] not in METHOD_ORDER:
                continue
            budget: int | str = (
                int(row["k"]) if row["k"].isdigit() else row["k"]
            )
            if budget not in BUDGETS:
                continue
            model_results = results.setdefault(row["model"], {})
            method_results = model_results.setdefault(row["method"], {})
            if budget in method_results:
                raise ValueError(
                    f"{path}: duplicate row for model={row['model']}, "
                    f"method={row['method']}, k={budget}"
                )
            mean = row.get("tcr_at_k_mean")
            std = row.get("tcr_at_k_std")
            if mean and std:
                mean_value = float(mean)
                std_value = float(std)
                method_results[budget] = (
                    100.0 * max(0.0, mean_value - std_value),
                    100.0 * min(1.0, mean_value + std_value),
                )
            else:
                lower = row.get("tcr_at_k_lower") or row["tcr_at_k"]
                upper = row.get("tcr_at_k_upper") or row["tcr_at_k"]
                method_results[budget] = (100.0 * float(lower), 100.0 * float(upper))
    return results


def build_plot(
    results: dict[str, dict[str, dict[int | str, tuple[float, float]]]],
    output_base: Path,
) -> tuple[Path, Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns

    sns.set_theme(style="whitegrid", context="paper", font_scale=0.85)
    figure, axes = plt.subplots(
        1,
        len(MODEL_ORDER),
        figsize=(9.0, 2.4),
        sharex=True,
        sharey=True,
        squeeze=False,
    )
    positions = list(range(len(BUDGETS)))
    for index, model in enumerate(MODEL_ORDER):
        axis = axes[0, index]
        axis.set_title(MODEL_LABELS[model], fontsize=8.5, pad=4)
        model_results = results.get(model, {})
        for method in METHOD_ORDER:
            values = model_results.get(method, {})
            if not all(budget in values for budget in BUDGETS):
                continue
            is_ours = method == "ours"
            lower = [values[budget][0] for budget in BUDGETS]
            upper = [values[budget][1] for budget in BUDGETS]
            axis.plot(
                positions,
                [(low + high) / 2 for low, high in zip(lower, upper)],
                color=METHOD_COLORS[method],
                label=METHOD_LABELS[method],
                marker="o",
                markersize=3.6 if is_ours else 2.8,
                linewidth=2.2 if is_ours else 1.25,
                zorder=4 if is_ours else 3,
            )
            if any(low != high for low, high in zip(lower, upper)):
                axis.fill_between(
                    positions,
                    lower,
                    upper,
                    color=METHOD_COLORS[method],
                    alpha=0.3,
                    linewidth=0,
                    zorder=2,
                )
        axis.set_xlim(-0.2, len(BUDGETS) - 0.8)
        axis.set_ylim(0, 102)
        axis.set_xticks(
            positions,
            [str(budget) if isinstance(budget, int) else r"$\infty$" for budget in BUDGETS],
            fontsize=6,
        )
        axis.set_yticks((0, 25, 50, 75, 100))
        axis.grid(axis="x", visible=False)
        axis.spines["top"].set_visible(False)
        axis.spines["right"].set_visible(False)
        axis.text(
            -0.1,
            1.02,
            f"({chr(ord('a') + index)})",
            transform=axis.transAxes,
            ha="left",
            va="bottom",
            fontsize=7,
            fontweight="bold",
            clip_on=False,
        )

    handles, labels = axes[0, 0].get_legend_handles_labels()
    figure.legend(
        handles,
        labels,
        loc="upper center",
        ncol=len(METHOD_ORDER),
        frameon=False,
        fontsize=7,
        bbox_to_anchor=(0.5, 1.0),
        columnspacing=1.2,
        handlelength=2.2,
    )
    figure.supxlabel("Maximum number of human interventions, $k$", fontsize=8, y=0.02)
    figure.supylabel("TCR@$k$ (%)", fontsize=8, x=0.055)
    figure.tight_layout(rect=(0.035, 0.05, 1, 0.92), w_pad=1.0, h_pad=0.6)

    output_base.parent.mkdir(parents=True, exist_ok=True)
    pdf_path = output_base.with_suffix(".pdf")
    png_path = output_base.with_suffix(".png")
    figure.savefig(pdf_path, bbox_inches="tight")
    figure.savefig(png_path, dpi=300, bbox_inches="tight")
    plt.close(figure)
    return pdf_path, png_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Plot a compact 1x5 TCR@k figure for k=1..10 and unlimited.",
    )
    parser.add_argument("csv_path", type=Path)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("autonomy_by_model"),
        help="Output path without an extension (default: autonomy_by_model).",
    )
    args = parser.parse_args()

    pdf_path, png_path = build_plot(load_results(args.csv_path), args.output)
    print(pdf_path)
    print(png_path)


if __name__ == "__main__":
    main()
