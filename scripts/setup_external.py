# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Reconstruct patched external dependencies from pinned public commits."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXTERNAL = ROOT / "external"


@dataclass(frozen=True)
class Dependency:
    name: str
    url: str
    commit: str
    patch: str


DEPENDENCIES = (
    Dependency(
        name="agent-framework-ifc",
        url="https://github.com/microsoft/agent-framework.git",
        commit="dd9a4b6321f8922cb4505f84ed5c3e206dfbddb7",
        patch="agent-framework-ifc.patch",
    ),
    Dependency(
        name="playwright-ifc",
        url="https://github.com/microsoft/playwright.git",
        commit="287ad476bb1383c1ffeaf9d21677dc438809ab56",
        patch="playwright-ifc.patch",
    ),
)


def run(*args: str, cwd: Path | None = None) -> None:
    subprocess.run(args, cwd=cwd, check=True)


def reconstruct(dependency: Dependency) -> None:
    destination = EXTERNAL / dependency.name
    patch = EXTERNAL / dependency.patch
    if destination.exists():
        raise SystemExit(
            f"{destination} already exists; remove it before reconstructing dependencies"
        )

    run("git", "init", str(destination))
    run("git", "remote", "add", "origin", dependency.url, cwd=destination)
    run("git", "fetch", "--depth", "1", "origin", dependency.commit, cwd=destination)
    run("git", "checkout", "--detach", "FETCH_HEAD", cwd=destination)
    run("git", "apply", "--check", str(patch), cwd=destination)
    run("git", "apply", str(patch), cwd=destination)
    print(f"reconstructed {dependency.name} at {dependency.commit}")


def main() -> None:
    for dependency in DEPENDENCIES:
        reconstruct(dependency)


if __name__ == "__main__":
    main()
