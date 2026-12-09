# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run MicroNet, Inspector, and the results dashboard with automatic updates."""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK = ROOT / "benchmark"
DESIGN = BENCHMARK / "design"
INSPECTOR = BENCHMARK / "inspector"
MANIFEST = BENCHMARK / "micronet.json"
RESULTS = ROOT / "results"
RESULTS_BUILD = ROOT / "scripts" / "build_results_site.py"
_RESULTS_BUILD_LOCK = threading.Lock()
_FILTERED_PLOT_LOCK = threading.Lock()
DEFAULT_SITE_PORT = 443
DEFAULT_VIEWER_PORT = 3000
DEFAULT_RESULTS_PORT = 8080
DEFAULT_INSPECTOR_PORT = 8100


def _project_python() -> Path:
    for path in (
        ROOT / ".venv" / "bin" / "python",
        ROOT / ".venv" / "Scripts" / "python.exe",
    ):
        if path.is_file():
            return path
    raise RuntimeError("repository .venv Python was not found")


PROJECT_PYTHON = _project_python()
WATCHED_SUFFIXES = {
    ".css",
    ".html",
    ".j2",
    ".js",
    ".json",
    ".py",
    ".svg",
    ".yaml",
    ".yml",
}
IGNORED_PARTS = {"__pycache__", ".pytest_cache", ".ruff_cache"}
WATCH_ROOTS = (
    BENCHMARK / "build.py",
    BENCHMARK / "server.py",
    BENCHMARK / "runtime",
    DESIGN,
    INSPECTOR,
    BENCHMARK / "tasks",
    MANIFEST,
    ROOT / "src",
)


@dataclass(frozen=True)
class ChangePlan:
    rebuild_all: bool = False
    rebuild_sites: frozenset[str] = frozenset()
    restart_sites: bool = False
    restart_inspector: bool = False


@dataclass(frozen=True)
class DevPorts:
    site: int
    viewer: int
    results: int
    inspector: int


def _resolve_ports(port_offset: int, results_port: int | None = None) -> DevPorts:
    if port_offset < 0:
        raise ValueError("--port-offset must be non-negative")
    ports = DevPorts(
        site=DEFAULT_SITE_PORT + port_offset,
        viewer=DEFAULT_VIEWER_PORT + port_offset,
        results=DEFAULT_RESULTS_PORT + port_offset if results_port is None else results_port,
        inspector=DEFAULT_INSPECTOR_PORT + port_offset,
    )
    for name, port in (
        ("site", ports.site),
        ("viewer", ports.viewer),
        ("results", ports.results),
        ("inspector", ports.inspector),
    ):
        if not 1 <= port <= 65535:
            raise ValueError(f"{name} port must be between 1 and 65535")
    if len({ports.site, ports.viewer, ports.results, ports.inspector}) != 4:
        raise ValueError("development ports must be distinct")
    return ports


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _watch_files(roots: tuple[Path, ...] = WATCH_ROOTS) -> set[Path]:
    files: set[Path] = set()
    for root in roots:
        if root.is_file():
            files.add(root.resolve())
            continue
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if (
                path.is_file()
                and path.suffix in WATCHED_SUFFIXES
                and not IGNORED_PARTS.intersection(path.parts)
            ):
                files.add(path.resolve())
    return files


def _snapshot(roots: tuple[Path, ...] = WATCH_ROOTS) -> dict[Path, tuple[int, int]]:
    snapshot: dict[Path, tuple[int, int]] = {}
    for path in _watch_files(roots):
        try:
            stat = path.stat()
        except FileNotFoundError:
            continue
        snapshot[path] = (stat.st_mtime_ns, stat.st_size)
    return snapshot


def _changed(
    previous: dict[Path, tuple[int, int]],
    current: dict[Path, tuple[int, int]],
) -> set[Path]:
    return {
        path
        for path in previous.keys() | current.keys()
        if previous.get(path) != current.get(path)
    }


def _plan_changes(changed: set[Path]) -> ChangePlan:
    rebuild_all = False
    rebuild_sites: set[str] = set()
    restart_sites = False
    restart_inspector = False
    runtime = BENCHMARK / "runtime"
    tasks = BENCHMARK / "tasks"
    src = ROOT / "src"

    for path in changed:
        if path == MANIFEST or path == BENCHMARK / "build.py":
            rebuild_all = True
            restart_sites = True
            restart_inspector = True
        elif _is_under(path, DESIGN):
            relative = path.relative_to(DESIGN)
            if len(relative.parts) >= 3 and relative.parts[0] == "sites":
                rebuild_sites.add(relative.parts[1])
            else:
                rebuild_all = True
            restart_sites = True
            restart_inspector = True
        elif path == BENCHMARK / "server.py" or _is_under(path, runtime):
            restart_sites = True
            restart_inspector = True
        elif _is_under(path, INSPECTOR) or _is_under(path, tasks) or _is_under(path, src):
            restart_inspector = True

    return ChangePlan(
        rebuild_all=rebuild_all,
        rebuild_sites=frozenset() if rebuild_all else frozenset(rebuild_sites),
        restart_sites=restart_sites,
        restart_inspector=restart_inspector,
    )


def _compose_command() -> list[str]:
    if shutil.which("docker"):
        return ["docker", "compose"]
    wrapper = ROOT / "scripts" / "lima-compose"
    if shutil.which("limactl") and wrapper.is_file():
        return [str(wrapper)]
    raise RuntimeError("Docker Compose or Lima is required to run MicroNet")


def _compose_environment(
    ports: DevPorts,
    base: dict[str, str] | None = None,
) -> dict[str, str]:
    environment = dict(os.environ if base is None else base)
    environment["MICRONET_SITE_PORT"] = str(ports.site)
    environment["MICRONET_VIEWER_PORT"] = str(ports.viewer)
    return environment


def _run(
    command: list[str],
    message: str,
    *,
    environment: dict[str, str] | None = None,
) -> None:
    print(f"\n[dev] {message}", flush=True)
    subprocess.run(command, cwd=ROOT, check=True, env=environment)


def _build(plan: ChangePlan) -> None:
    command = [str(PROJECT_PYTHON), str(BENCHMARK / "build.py")]
    if plan.rebuild_sites:
        command.extend(["--only", *sorted(plan.rebuild_sites)])
    _run(command, "rebuilding MicroNet site sources")


def _start_inspector(ports: DevPorts) -> subprocess.Popen[bytes]:
    print(
        f"[dev] starting Inspector on http://127.0.0.1:{ports.inspector} "
        f"(MicroNet port {ports.site})",
        flush=True,
    )
    environment = os.environ.copy()
    environment["PYTHONUNBUFFERED"] = "1"
    return subprocess.Popen(
        [
            str(PROJECT_PYTHON),
            str(INSPECTOR / "proxy.py"),
            "--port",
            str(ports.inspector),
            "--target-port",
            str(ports.site),
        ],
        cwd=ROOT,
        env=environment,
    )


def _start_results(port: int) -> subprocess.Popen[bytes]:
    print(f"[dev] starting results dashboard on http://127.0.0.1:{port}/site/", flush=True)
    environment = os.environ.copy()
    environment["PYTHONUNBUFFERED"] = "1"
    return subprocess.Popen(
        [
            str(PROJECT_PYTHON),
            str(Path(__file__).resolve()),
            "--serve-results",
            "--results-port",
            str(port),
        ],
        cwd=ROOT,
        env=environment,
    )


def _results_need_rebuild(
    experiments: Path = RESULTS / "experiments",
    index: Path = RESULTS / "site" / "index.html",
) -> bool:
    if not index.is_file():
        return True
    built_at = index.stat().st_mtime_ns
    if not experiments.is_dir():
        return False
    return any(
        path.is_file() and path.stat().st_mtime_ns > built_at
        for path in experiments.rglob("*")
    )


def _schedule_results_rebuild_if_stale() -> threading.Thread | None:
    if not _results_need_rebuild():
        return None
    if not _RESULTS_BUILD_LOCK.acquire(blocking=False):
        return None

    def rebuild() -> None:
        try:
            if _results_need_rebuild():
                _run(
                    [str(PROJECT_PYTHON), str(RESULTS_BUILD)],
                    "refreshing results dashboard",
                )
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"[dev] results refresh failed: {error}", file=sys.stderr)
        finally:
            _RESULTS_BUILD_LOCK.release()

    thread = threading.Thread(
        target=rebuild,
        name="results-dashboard-rebuild",
        daemon=True,
    )
    thread.start()
    return thread


def _is_dashboard_request(path: str) -> bool:
    return path.split("?", 1)[0].rstrip("/") in {"/site", "/site/index.html"}


def _filtered_plot(path: str) -> Path | None:
    parsed = urlsplit(path)
    if parsed.path != "/site/filtered-plot.png":
        return None
    query = parse_qs(parsed.query)
    experiment = (query.get("experiment") or [""])[0]
    kind = (query.get("kind") or [""])[0]
    requested = (query.get("methods") or [""])[0].split(",")
    allowed_modes = ("vanilla", "ours", "sopguard", "ucm", "ucm_plus")
    methods = [mode for mode in allowed_modes if mode in requested]
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", experiment) or kind not in {
        "summary",
        "autonomy",
        "cost",
    } or not methods:
        raise ValueError("invalid filtered plot request")

    base = RESULTS / "experiments" / experiment
    utility_path = base / "matrix.json"
    security_path = base / "security_matrix_unsafe-deny.json"
    utility = json.loads(utility_path.read_text(encoding="utf-8"))
    filtered_utility = {
        **utility,
        "modes": methods,
        "metrics": {
            mode: utility.get("metrics", {}).get(mode, {})
            for mode in methods
        },
    }
    source_stamp = [str(utility_path.stat().st_mtime_ns)]
    filtered_security: dict = {}
    if security_path.is_file():
        security = json.loads(security_path.read_text(encoding="utf-8"))
        filtered_security = {
            **security,
            "modes": methods,
            "metrics": {
                mode: security.get("metrics", {}).get(mode, {})
                for mode in methods
            },
        }
        source_stamp.append(str(security_path.stat().st_mtime_ns))

    key = hashlib.sha256(
        "|".join([experiment, kind, *methods, *source_stamp]).encode()
    ).hexdigest()[:16]
    output = RESULTS / "site" / "filtered" / f"{experiment}_{kind}_{key}.png"
    if output.is_file():
        return output

    with _FILTERED_PLOT_LOCK:
        if output.is_file():
            return output
        if __package__:
            from scripts import plot_experiment
        else:
            import plot_experiment

        meta_path = base / "experiment.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
        label = str(meta.get("label") or experiment)
        if kind == "summary":
            built = plot_experiment.build_summary_plot(
                filtered_utility,
                {"unsafe-deny": filtered_security},
                output,
                label=label,
            )
        elif kind == "autonomy":
            built = plot_experiment.build_autonomy_plot(
                filtered_utility,
                output,
                label=label,
            )
        else:
            built = plot_experiment.build_stats_plot(
                filtered_utility,
                output,
                label=label,
            )
        if built is None:
            raise ValueError("filtered plot has no data")
    return output


class _ResultsHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, directory=str(RESULTS), **kwargs)

    def do_GET(self) -> None:
        try:
            filtered = _filtered_plot(self.path)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            self.send_error(400, str(error))
            return
        if filtered is not None:
            payload = filtered.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if _is_dashboard_request(self.path):
            try:
                _schedule_results_rebuild_if_stale()
            except OSError as error:
                print(f"[dev] results refresh check failed: {error}", file=sys.stderr)
        super().do_GET()


def _serve_results(port: int) -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), _ResultsHandler)
    print(f"[dev] serving results dashboard on http://127.0.0.1:{port}/site/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _stop_process(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def _describe(changed: set[Path]) -> str:
    relative = sorted(str(path.relative_to(ROOT)) for path in changed)
    return ", ".join(relative[:4]) + (" ..." if len(relative) > 4 else "")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Run MicroNet sites, viewer, Inspector, and results dashboard "
            "with automatic updates."
        )
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=0.5,
        help="filesystem polling interval in seconds (default: 0.5)",
    )
    parser.add_argument(
        "--results-port",
        type=int,
        default=None,
        help="results dashboard port (default: 8080 + --port-offset)",
    )
    parser.add_argument(
        "--port-offset",
        type=int,
        default=0,
        help=(
            "add this value to the site, viewer, Inspector, and default results "
            "ports so another worktree can run concurrently (default: 0)"
        ),
    )
    parser.add_argument("--serve-results", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.interval <= 0:
        parser.error("--interval must be positive")
    if args.serve_results:
        if args.results_port is None:
            parser.error("--serve-results requires --results-port")
        if not 1 <= args.results_port <= 65535:
            parser.error("--results-port must be between 1 and 65535")
        _serve_results(args.results_port)
        return
    try:
        ports = _resolve_ports(args.port_offset, args.results_port)
    except ValueError as error:
        parser.error(str(error))

    compose = _compose_command()
    compose_environment = _compose_environment(ports)
    inspector: subprocess.Popen[bytes] | None = None
    results: subprocess.Popen[bytes] | None = None
    stack_started = False
    try:
        _run(
            [*compose, "up", "-d"],
            "starting MicroNet sites and viewer",
            environment=compose_environment,
        )
        stack_started = True
        inspector = _start_inspector(ports)
        results = _start_results(ports.results)
        time.sleep(0.25)
        if inspector.poll() is not None:
            raise RuntimeError(
                "Inspector failed to start; stop any process already using port "
                f"{ports.inspector}"
            )
        if results.poll() is not None:
            raise RuntimeError(
                "Results dashboard failed to start; stop any process already using "
                f"port {ports.results}"
            )
        previous = _snapshot()
        print("[dev] watching for changes; Ctrl+C stops everything", flush=True)

        while True:
            time.sleep(args.interval)
            current = _snapshot()
            changed = _changed(previous, current)
            if not changed:
                continue

            time.sleep(min(args.interval, 0.25))
            settled = _snapshot()
            changed |= _changed(current, settled)
            plan = _plan_changes(changed)
            print(f"\n[dev] change detected: {_describe(changed)}", flush=True)

            try:
                if plan.rebuild_all or plan.rebuild_sites:
                    _build(plan)
                if plan.restart_sites:
                    _run(
                        [*compose, "restart", "sites"],
                        "restarting MicroNet server",
                        environment=compose_environment,
                    )
            except subprocess.CalledProcessError:
                print("[dev] update failed; fix the source and save again", file=sys.stderr)
                previous = settled
                continue

            if plan.restart_inspector:
                _stop_process(inspector)
                inspector = _start_inspector(ports)
            previous = settled
    except KeyboardInterrupt:
        print("\n[dev] stopping", flush=True)
    except RuntimeError as error:
        print(f"\n[dev] {error}", file=sys.stderr)
    finally:
        _stop_process(results)
        _stop_process(inspector)
        if stack_started:
            result = subprocess.run(
                [*compose, "down"],
                cwd=ROOT,
                check=False,
                env=compose_environment,
            )
            if result.returncode:
                print("[dev] failed to stop the Compose stack", file=sys.stderr)


if __name__ == "__main__":
    main()
