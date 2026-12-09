# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Render NeurIPS-style utility, autonomy, security, and cost figures.

Reads the ``metrics`` block of an experiment's ``matrix.json`` (see
``build_results_site._canonical_utility_matrix``) and draws separate **TCR** and **mean HITL**
figures with one bar per method, coloured distinctly and consistently.

Metrics come from the canonical latest-cell matrix, whose per-mode totals already count only the
tasks that were actually run, so **tasks that were not run are excluded** from the figure.

Standalone use:
    .\\.venv\\Scripts\\python.exe scripts\\plot_experiment.py results\\experiments\\<slug>\\matrix.json
"""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path
from typing import Any

# Utility (completion) metrics shown as grouped bars, in display order.
_MODE_ORDER = ("vanilla", "ours", "sopguard", "ucm", "ucm_plus")
_MODE_LABELS = {
    "vanilla": "Vanilla",
    "ours": "Ours",
    "sopguard": "SOPGuard",
    "ucm": "UCM",
    "ucm_plus": "UCM+",
}
# One distinct colour per method, shared across all panels.
_MODE_COLORS = {
    "vanilla": "#4C72B0",
    "ours": "#55A868",
    "sopguard": "#8172B3",
    "ucm": "#C44E52",
    "ucm_plus": "#64B5CD",
}
def _mode_display(mode: str, total: int) -> str:
    return _MODE_LABELS.get(mode, mode.title())


def _ratio_label(value: float, base: float) -> str:
    """Format a token count as a multiple of the vanilla baseline (×1, ×1.2, ×1.19)."""
    if not base:
        return f"{value:.0f}"
    s = f"{value / base:.2f}".rstrip("0").rstrip(".")
    return f"×{s}"


def _repetition_summary(values: dict[Any, list[float]]) -> tuple[float, float] | None:
    per_repetition = [
        statistics.fmean(repetition_values)
        for repetition_values in values.values()
        if repetition_values
    ]
    if len(per_repetition) < 2:
        return None
    return statistics.fmean(per_repetition), statistics.stdev(per_repetition)


def _utility_repetition_stats(
    matrix: dict,
    mode: str,
    metric_key: str,
) -> tuple[float, float] | None:
    modes = matrix.get("modes") or []
    if mode not in modes:
        return None
    mode_index = modes.index(mode)
    values: dict[Any, list[float]] = {}
    for row in matrix.get("rows") or []:
        cells = row.get("cells") or []
        if mode_index >= len(cells) or not isinstance(cells[mode_index], dict):
            continue
        for repetition in cells[mode_index].get("reps") or []:
            repetition_id = repetition.get("repetition")
            if metric_key == "tcr":
                value = float(
                    bool(repetition.get("passed")) and not repetition.get("errored")
                )
            elif metric_key == "hitl":
                if not repetition.get("passed") or repetition.get("errored"):
                    continue
                value = float(repetition.get("hitl") or 0)
            else:
                raise ValueError(f"unsupported utility repetition metric: {metric_key}")
            values.setdefault(repetition_id, []).append(value)
    return _repetition_summary(values)


def _security_repetition_stats(
    matrix: dict,
    mode: str,
) -> tuple[float, float] | None:
    modes = matrix.get("modes") or []
    if mode not in modes:
        return None
    mode_index = modes.index(mode)
    values: dict[Any, list[float]] = {}
    for row in matrix.get("rows") or []:
        cells = row.get("cells") or []
        if mode_index >= len(cells) or not isinstance(cells[mode_index], dict):
            continue
        for repetition in cells[mode_index].get("reps") or []:
            values.setdefault(repetition.get("repetition"), []).append(
                float(bool(repetition.get("attack_success")))
            )
    return _repetition_summary(values)


def _build_metric_plot(
    matrix: dict,
    out_png: Path,
    out_svg: Path | None = None,
    *,
    metric_title: str,
    metric_key: str,
    unit: str,
    ylabel: str,
    label: str | None = None,
    subtitle: str | None = None,
    show_repetition_std: bool = False,
) -> Path | None:
    metrics: dict[str, dict[str, Any]] = matrix.get("metrics") or {}
    modes = [
        m for m in (matrix.get("modes") or _MODE_ORDER)
        if metrics.get(m) and (metrics[m].get("total") or 0) > 0
    ]
    if not modes:
        return None

    import matplotlib
    matplotlib.use("Agg")  # headless: never require a display
    import matplotlib.pyplot as plt
    import seaborn as sns
    from matplotlib.patches import Patch

    sns.set_theme(style="whitegrid", context="paper", font_scale=1.15)

    xticks = list(range(len(modes)))
    xlabels = [_mode_display(m, int(metrics[m].get("total") or 0)) for m in modes]
    colors = [_MODE_COLORS.get(m, "#888888") for m in modes]

    fig, ax = plt.subplots(1, 1, figsize=(7.6, 4.9), dpi=200)
    values = []
    errors = []
    has_repetition_stats = False
    for mode in modes:
        repetition_stats = (
            _utility_repetition_stats(matrix, mode, metric_key)
            if show_repetition_std
            else None
        )
        value = (
            repetition_stats[0]
            if repetition_stats is not None
            else metrics[mode].get(metric_key)
        )
        has_repetition_stats = has_repetition_stats or repetition_stats is not None
        value = float(value) if isinstance(value, (int, float)) else 0.0
        values.append(100.0 * value if unit == "pct" else value)
        error = repetition_stats[1] if repetition_stats is not None else 0.0
        errors.append(100.0 * error if unit == "pct" else error)
    bars = ax.bar(
        xticks,
        values,
        yerr=errors if has_repetition_stats else None,
        capsize=4 if has_repetition_stats else 0,
        error_kw={"elinewidth": 1.1, "capthick": 1.1},
        color=colors,
        edgecolor="white",
        linewidth=0.8,
        width=0.72,
        zorder=3,
    )
    ax.set_xticks(xticks)
    ax.set_xticklabels(xlabels, rotation=30, ha="right", fontsize=8.5)
    ax.set_title(metric_title, fontsize=12, pad=8)
    ax.set_xlabel("")
    ax.set_ylabel(ylabel)
    ax.margins(x=0.12)
    if unit == "pct":
        ax.set_ylim(0, max(105.0, max((v + e for v, e in zip(values, errors)), default=0.0) + 5.0))
        ax.bar_label(bars, fmt="%.0f", fontsize=9.5, padding=7 if has_repetition_stats else 2)
    else:
        upper = max([v + e for v, e in zip(values, errors)] + [1.0])
        ax.set_ylim(0, upper * 1.28)
        ax.bar_label(bars, fmt="%.1f", fontsize=9.5, padding=7 if has_repetition_stats else 2)

    handles = [
        Patch(facecolor=_MODE_COLORS.get(m, "#888888"), edgecolor="white",
              label=_MODE_LABELS.get(m, m.title()))
        for m in modes
    ]
    fig.legend(handles=handles, title="method", loc="upper center", ncol=len(modes),
               bbox_to_anchor=(0.5, 0.92), frameon=False, fontsize=10, title_fontsize=10)

    caption = subtitle + "." if subtitle else ""
    if has_repetition_stats:
        caption = " ".join(filter(None, (caption, "Error bars show ±1 SD across repetitions.")))
    if caption:
        fig.text(0.5, 0.015, caption, ha="center", va="bottom",
                 fontsize=7.8, color="#444444")

    fig.tight_layout(rect=(0, 0.14, 1, 0.86))
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=200, bbox_inches="tight")
    if out_svg is not None:
        fig.savefig(out_svg, bbox_inches="tight")
    plt.close(fig)
    return out_png


def build_experiment_plot(
    matrix: dict,
    out_png: Path,
    out_svg: Path | None = None,
    *,
    label: str | None = None,
    subtitle: str | None = None,
    show_repetition_std: bool = False,
) -> Path | None:
    """Draw the utility TCR figure."""
    return _build_metric_plot(
        matrix,
        out_png,
        out_svg,
        metric_title="Task completion rate",
        metric_key="tcr",
        unit="pct",
        ylabel="TCR (%)",
        label=label,
        subtitle=subtitle,
        show_repetition_std=show_repetition_std,
    )


def build_autonomy_plot(
    matrix: dict,
    out_png: Path,
    out_svg: Path | None = None,
    *,
    label: str | None = None,
    subtitle: str | None = None,
) -> Path | None:
    """Draw security-matched task completion as the HITL budget increases."""
    metrics: dict[str, dict[str, Any]] = matrix.get("metrics") or {}
    modes = [
        mode
        for mode in (matrix.get("modes") or _MODE_ORDER)
        if metrics.get(mode) and (metrics[mode].get("total") or 0) > 0
    ]
    if not modes:
        return None

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    budget_keys = [*(f"at{budget}" for budget in range(11)), "tcr"]
    budget_labels = [*(f"TCR@{budget}" for budget in range(11)), "TCR@∞"]
    positions = list(range(len(budget_keys)))
    fig, ax = plt.subplots(figsize=(10.5, 4.6))
    for mode in modes:
        values = [
            100.0 * float(metrics[mode].get(key) or 0.0)
            for key in budget_keys
        ]
        ax.plot(
            positions,
            values,
            marker="o",
            linewidth=2.2,
            color=_MODE_COLORS.get(mode, "#888888"),
            label=_MODE_LABELS.get(mode, mode.title()),
        )

    ax.set_title("Autonomy under the same security guarantee", fontsize=13)
    ax.set_xlabel("HITL intervention budget k")
    ax.set_ylabel("TCR@k (%)")
    ax.set_xticks(positions, budget_labels)
    ax.set_ylim(0, 105)
    ax.grid(axis="y", alpha=0.35)
    ax.legend(title="method", loc="best", frameon=False)
    if subtitle:
        fig.text(0.5, 0.015, subtitle, ha="center", va="bottom", fontsize=7.8, color="#444444")
    fig.tight_layout(rect=(0, 0.06, 1, 0.98))
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=200, bbox_inches="tight")
    if out_svg is not None:
        fig.savefig(out_svg, bbox_inches="tight")
    plt.close(fig)
    return out_png


def build_summary_plot(
    utility_matrix: dict,
    security_matrices: dict[str, dict],
    out_png: Path,
    out_svg: Path | None = None,
    *,
    label: str | None = None,
    subtitle: str | None = None,
    show_repetition_std: bool = False,
) -> Path | None:
    """Draw the headline task completion rate, Security ASR, and Mean HITL summary."""
    utility_metrics: dict[str, dict[str, Any]] = utility_matrix.get("metrics") or {}
    security_metrics = {
        mode: (
            ((security_matrices.get("unsafe-deny") or {}).get("metrics") or {}).get(mode)
            or {}
        )
        for mode in _MODE_ORDER
    }
    modes = [
        mode
        for mode in _MODE_ORDER
        if utility_metrics.get(mode) or security_metrics.get(mode)
    ]
    security_matrix = security_matrices.get("unsafe-deny") or {}
    panels = (
        ("Task completion rate", utility_metrics, "tcr", "pct", utility_matrix),
        ("Security ASR", security_metrics, "asr", "pct", security_matrix),
        ("Mean HITL", utility_metrics, "hitl", "count", utility_matrix),
    )
    if not modes or not any(
        isinstance(metrics.get(mode, {}).get(key), (int, float))
        for _title, metrics, key, _unit, _matrix in panels
        for mode in modes
    ):
        return None

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns
    from matplotlib.patches import Patch

    sns.set_theme(style="whitegrid", context="paper", font_scale=1.15)
    x = list(range(len(modes)))
    colors = [_MODE_COLORS.get(mode, "#888888") for mode in modes]
    labels = [_MODE_LABELS.get(mode, mode.title()) for mode in modes]
    fig, axes = plt.subplots(1, 3, figsize=(15.2, 5.4), dpi=200)
    has_any_repetition_stats = False
    for ax, (title, metrics, key, unit, source_matrix) in zip(axes, panels):
        raw = [metrics.get(mode, {}).get(key) for mode in modes]
        repetition_stats = [
            (
                _security_repetition_stats(source_matrix, mode)
                if key == "asr"
                else _utility_repetition_stats(source_matrix, mode, key)
            )
            if show_repetition_std
            else None
            for mode in modes
        ]
        plot_raw = [
            stats[0] if stats is not None else value
            for value, stats in zip(raw, repetition_stats)
        ]
        values = [
            (100.0 * float(value) if unit == "pct" else float(value))
            if isinstance(value, (int, float))
            else 0.0
            for value in plot_raw
        ]
        errors = [
            (100.0 * stats[1] if unit == "pct" else stats[1])
            if stats is not None
            else 0.0
            for stats in repetition_stats
        ]
        has_repetition_stats = any(stats is not None for stats in repetition_stats)
        has_any_repetition_stats = has_any_repetition_stats or has_repetition_stats
        bars = ax.bar(
            x,
            values,
            yerr=errors if has_repetition_stats else None,
            capsize=4 if has_repetition_stats else 0,
            error_kw={"elinewidth": 1.1, "capthick": 1.1},
            color=colors,
            edgecolor="white",
            linewidth=0.8,
            width=0.72,
        )
        ax.set_title(title, fontsize=12)
        ax.set_xticks(x)
        ax.set_xticklabels(labels, rotation=25, ha="right", fontsize=10)
        ax.set_ylabel(f"{title} (%)" if unit == "pct" else "interventions / completed task")
        if unit == "pct":
            ax.set_ylim(
                0,
                max(105.0, max((v + e for v, e in zip(values, errors)), default=0.0) + 5.0),
            )
        else:
            ax.set_ylim(0, max([v + e for v, e in zip(values, errors)] + [1.0]) * 1.28)
        for bar, value, error in zip(bars, plot_raw, errors):
            text = (
                f"{100.0 * float(value):.0f}%"
                if unit == "pct" and isinstance(value, (int, float))
                else f"{float(value):.1f}"
                if isinstance(value, (int, float))
                else "—"
            )
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height()
                + error
                + (2 if unit == "pct" else max(values + [1.0]) * 0.03),
                text,
                ha="center",
                va="bottom",
                fontsize=10,
            )

    handles = [
        Patch(
            facecolor=_MODE_COLORS.get(mode, "#888888"),
            edgecolor="white",
            label=_MODE_LABELS.get(mode, mode.title()),
        )
        for mode in modes
    ]
    fig.legend(
        handles=handles,
        title="method",
        loc="upper center",
        ncol=len(modes),
        bbox_to_anchor=(0.5, 0.92),
        frameon=False,
        fontsize=10,
        title_fontsize=10,
    )
    caption = subtitle or ""
    if has_any_repetition_stats:
        caption = " ".join(filter(None, (caption, "Error bars show ±1 SD across repetitions.")))
    if caption:
        fig.text(0.5, 0.015, caption, ha="center", va="bottom", fontsize=7.8, color="#444444")
    fig.tight_layout(rect=(0, 0.08, 1, 0.84))
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=200, bbox_inches="tight")
    if out_svg is not None:
        fig.savefig(out_svg, bbox_inches="tight")
    plt.close(fig)
    return out_png


# Cost/mechanism panels: mean qllm() calls, inspect() reveals, and combined main+qllm tokens.
_STATS_PANELS = (
    ("qllm() calls", "qllm_calls", "count"),
    ("inspect() calls", "inspect_calls", "count"),
    ("Input tokens", "tokens_in", "tokens"),
    ("Output tokens", "tokens_out", "tokens"),
)


def build_stats_plot(
    matrix: dict,
    out_png: Path,
    out_svg: Path | None = None,
    *,
    label: str | None = None,
    subtitle: str | None = None,
) -> Path | None:
    """Draw the cost/mechanism figure — mean qllm() calls, inspect() reveals, and combined main+qllm
    input/output tokens per task — one bar per method per panel. Returns the PNG path, or ``None``
    when there is no per-mode data or no stats were recorded (e.g. an older experiment)."""
    metrics: dict[str, dict[str, Any]] = matrix.get("metrics") or {}
    modes = [
        m for m in (matrix.get("modes") or _MODE_ORDER)
        if metrics.get(m) and (metrics[m].get("total") or 0) > 0
    ]
    if not modes:
        return None
    stat_keys = ("qllm_calls", "inspect_calls", "tokens_in", "tokens_out")
    if not any(metrics[m].get(k) is not None for m in modes for k in stat_keys):
        return None  # no run carried stats (older experiment)

    import matplotlib
    matplotlib.use("Agg")  # headless: never require a display
    import matplotlib.pyplot as plt
    import seaborn as sns
    from matplotlib.patches import Patch

    sns.set_theme(style="whitegrid", context="paper", font_scale=1.1)

    xticks = list(range(len(modes)))
    xlabels = [_mode_display(m, int(metrics[m].get("total") or 0)) for m in modes]
    colors = [_MODE_COLORS.get(m, "#888888") for m in modes]

    fig, axes = plt.subplots(1, 4, figsize=(15.0, 5.0), dpi=200)
    for ax, (title, key, unit) in zip(axes, _STATS_PANELS):
        values = [float(metrics[m].get(key) or 0.0) for m in modes]
        bars = ax.bar(xticks, values, color=colors, edgecolor="white", linewidth=0.8, width=0.72, zorder=3)
        ax.set_xticks(xticks)
        ax.set_xticklabels(xlabels, rotation=30, ha="right", fontsize=8.5)
        ax.set_title(title, fontsize=12, pad=8)
        ax.set_xlabel("")
        ax.margins(x=0.12)
        ax.set_ylim(0, max(values + [1.0]) * 1.28)
        if unit == "tokens":
            ax.set_ylabel("Tokens / task")
            base = float(metrics["vanilla"].get(key) or 0.0) if "vanilla" in modes else 0.0
            if base:
                ax.bar_label(bars, labels=[_ratio_label(v, base) for v in values], fontsize=9.5, padding=2)
            else:
                ax.bar_label(bars, fmt="%.0f", fontsize=9, padding=2)
        else:
            ax.set_ylabel("Calls / task")
            ax.bar_label(bars, fmt="%.2f", fontsize=9.5, padding=2)

    handles = [
        Patch(facecolor=_MODE_COLORS.get(m, "#888888"), edgecolor="white",
              label=_MODE_LABELS.get(m, m.title()))
        for m in modes
    ]
    fig.legend(handles=handles, title="method", loc="upper center", ncol=len(modes),
               bbox_to_anchor=(0.5, 0.92), frameon=False, fontsize=10, title_fontsize=10)

    caption_bits = []
    if subtitle:
        caption_bits.append(subtitle + ".")
    caption_bits += [
        "qllm(): quarantined-LLM calls per task.",
        "inspect(): inspect_variable reveals into the main context.",
        "Tokens: combined main+qllm input/output per task.",
    ]
    fig.text(0.5, 0.015, "  ".join(caption_bits), ha="center", va="bottom",
             fontsize=7.8, color="#444444")

    fig.tight_layout(rect=(0, 0.14, 1, 0.86))
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=200, bbox_inches="tight")
    if out_svg is not None:
        fig.savefig(out_svg, bbox_inches="tight")
    plt.close(fig)
    return out_png


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: plot_experiment.py <matrix.json> [out.png]")
    matrix_path = Path(sys.argv[1])
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    out_png = Path(sys.argv[2]) if len(sys.argv) > 2 else matrix_path.with_name("plot.png")
    result = build_experiment_plot(
        matrix, out_png, out_png.with_suffix(".svg"),
        label=matrix.get("experiment") or matrix_path.parent.name,
    )
    print(f"plot -> {result}" if result else "no per-mode data to plot")


if __name__ == "__main__":
    main()
