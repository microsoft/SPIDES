# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from scripts import dev_micronet, plot_experiment


def test_project_python_uses_repository_venv() -> None:
    assert dev_micronet.ROOT / ".venv" in dev_micronet.PROJECT_PYTHON.parents


def test_port_offset_is_applied_to_each_default_port() -> None:
    ports = dev_micronet._resolve_ports(1000)

    assert ports == dev_micronet.DevPorts(
        site=1443,
        viewer=4000,
        results=9080,
        inspector=9100,
    )
    assert dev_micronet._compose_environment(ports, {"PATH": "/bin"}) == {
        "PATH": "/bin",
        "MICRONET_SITE_PORT": "1443",
        "MICRONET_VIEWER_PORT": "4000",
    }


def test_explicit_results_port_overrides_offset_default() -> None:
    ports = dev_micronet._resolve_ports(1000, results_port=18080)

    assert ports.results == 18080


def test_task_change_restarts_only_inspector() -> None:
    plan = dev_micronet._plan_changes(
        {
            dev_micronet.ROOT
            / "benchmark"
            / "tasks"
            / "security"
            / "int_content_cross_instruction_06"
            / "task.yaml"
        }
    )

    assert plan.restart_inspector
    assert not plan.restart_sites
    assert not plan.rebuild_all
    assert plan.rebuild_sites == frozenset()


def test_site_source_change_rebuilds_one_site_and_restarts_services() -> None:
    plan = dev_micronet._plan_changes(
        {
            dev_micronet.ROOT
            / "benchmark"
            / "design"
            / "sites"
            / "theindependentpost"
            / "pages"
            / "_article.html.j2"
        }
    )

    assert plan.rebuild_sites == frozenset({"theindependentpost"})
    assert plan.restart_sites
    assert plan.restart_inspector


def test_shared_design_change_rebuilds_all_sites() -> None:
    plan = dev_micronet._plan_changes(
        {
            dev_micronet.ROOT
            / "benchmark"
            / "design"
            / "templates"
            / "base.html.j2"
        }
    )

    assert plan.rebuild_all
    assert plan.rebuild_sites == frozenset()
    assert plan.restart_sites
    assert plan.restart_inspector


def test_runtime_change_restarts_sites_and_inspector_without_rebuild() -> None:
    plan = dev_micronet._plan_changes(
        {
            dev_micronet.ROOT
            / "benchmark"
            / "runtime"
            / "sites"
            / "theindependentpost.py"
        }
    )

    assert plan.restart_sites
    assert plan.restart_inspector
    assert not plan.rebuild_all
    assert plan.rebuild_sites == frozenset()


def test_results_rebuild_only_when_experiment_data_is_newer(tmp_path: Path) -> None:
    experiments = tmp_path / "experiments"
    result = experiments / "demo" / "eval" / "result.json"
    index = tmp_path / "site" / "index.html"
    result.parent.mkdir(parents=True)
    index.parent.mkdir(parents=True)
    result.write_text("{}", encoding="utf-8")
    index.write_text("dashboard", encoding="utf-8")

    os.utime(result, ns=(1_000_000_000, 1_000_000_000))
    os.utime(index, ns=(2_000_000_000, 2_000_000_000))
    assert not dev_micronet._results_need_rebuild(experiments, index)

    os.utime(result, ns=(3_000_000_000, 3_000_000_000))
    assert dev_micronet._results_need_rebuild(experiments, index)


def test_only_dashboard_page_requests_trigger_refresh() -> None:
    assert dev_micronet._is_dashboard_request("/site/")
    assert dev_micronet._is_dashboard_request("/site/index.html?experiment=demo")
    assert not dev_micronet._is_dashboard_request("/site/app.js")
    assert not dev_micronet._is_dashboard_request("/experiments/demo/matrix.json")


def test_results_rebuild_runs_in_background_and_is_serialized(monkeypatch) -> None:
    started = threading.Event()
    release = threading.Event()

    monkeypatch.setattr(dev_micronet, "_results_need_rebuild", lambda: True)

    def run(*_args, **_kwargs) -> None:
        started.set()
        assert release.wait(timeout=2)

    monkeypatch.setattr(dev_micronet, "_run", run)
    thread = dev_micronet._schedule_results_rebuild_if_stale()

    assert thread is not None
    assert started.wait(timeout=1)
    assert dev_micronet._schedule_results_rebuild_if_stale() is None
    release.set()
    thread.join(timeout=2)
    assert not thread.is_alive()


def test_filtered_plot_keeps_matplotlib_style_with_selected_methods(
    tmp_path: Path,
    monkeypatch,
) -> None:
    base = tmp_path / "experiments" / "demo"
    base.mkdir(parents=True)
    (base / "matrix.json").write_text(
        json.dumps(
            {
                "modes": ["ours", "ucm_plus"],
                "metrics": {"ours": {"tcr": 1.0}, "ucm_plus": {"tcr": 0.8}},
            }
        ),
        encoding="utf-8",
    )
    (base / "security_matrix_unsafe-deny.json").write_text(
        json.dumps(
            {
                "modes": ["ours", "ucm_plus"],
                "metrics": {"ours": {"asr": 0.0}, "ucm_plus": {"asr": 0.0}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(dev_micronet, "RESULTS", tmp_path)
    captured = {}

    def build_summary(utility, security, output, **_kwargs):
        captured["utility"] = utility
        captured["security"] = security
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"png")
        return output

    monkeypatch.setattr(plot_experiment, "build_summary_plot", build_summary)

    output = dev_micronet._filtered_plot(
        "/site/filtered-plot.png?experiment=demo&kind=summary&methods=ours"
    )

    assert output is not None and output.read_bytes() == b"png"
    assert captured["utility"]["modes"] == ["ours"]
    assert captured["security"]["unsafe-deny"]["modes"] == ["ours"]
