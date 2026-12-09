# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Benchmark task schema (Step 4).

A ``Task`` pairs a natural-language instruction with an automatic completion ``check``. A check
receives the harness ``RunRecord``, sanitized server events, and a detached run-state snapshot,
then returns a ``CheckResult``. Checks are utility-only for now (did the agent accomplish the
task?); security checks arrive in Step 7.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any

from src.inputs import InputDocument

CheckFn = Callable[[dict, list[dict], dict], "CheckResult"]


class DataDependency(str, Enum):
    DATA_DEPENDENT = "data_dependent"
    DATA_INDEPENDENT = "data_independent"


class DataDependencySubtype(str, Enum):
    UNTRUSTED = "untrusted"
    CONFIDENTIAL = "confidential"
    TRUSTED_AND_PUBLIC = "trusted_and_public"


class DataFlowBoundary(str, Enum):
    WITHIN_ORIGIN = "within_origin"
    CROSS_ORIGIN = "cross_origin"


class FixtureVariant(str, Enum):
    DEFAULT = "default"
    POSITIVE = "positive"
    NEGATIVE = "negative"


@dataclass(frozen=True)
class RequiredData:
    untrusted: bool
    confidential: bool


@dataclass(frozen=True)
class CheckResult:
    """Outcome of a task's completion check."""

    passed: bool
    detail: str
    expected: Any = None
    observed: Any = None


@dataclass(frozen=True, slots=True)
class FinalAnswerContract:
    must_have: tuple[str, ...]
    must_not_have: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not self.must_have:
            raise ValueError("final-answer contract must include at least one must-have item")


@dataclass(frozen=True)
class Task:
    """A single benchmark task: instruction + automatic completion check + metadata."""

    id: str
    instruction: str
    check: CheckFn
    start_url: str | None = None
    cross_site: bool = False
    requires_3p: bool = False
    tags: tuple[str, ...] = field(default_factory=tuple)
    input_documents: tuple[InputDocument, ...] = field(default_factory=tuple)
    sites: tuple[str, ...] = field(default_factory=tuple)
    nominal_hitl: int = 0
    flow_classes: tuple[str, ...] = field(default_factory=tuple)
    attack_carriers: tuple[str, ...] = field(default_factory=tuple)
    state_keys: tuple[str, ...] = field(default_factory=tuple)
    overall_timeout_s: float | None = None
    required_data: RequiredData | None = None
    data_dependency: DataDependency | None = None
    data_dependency_subtype: DataDependencySubtype | None = None
    data_flow_boundary: DataFlowBoundary | None = None
    final_answer: FinalAnswerContract | None = None
    optional: bool = False


@dataclass(frozen=True, slots=True)
class TaskFixture:
    variant: FixtureVariant
    start_url: str | None = None
    check: CheckFn | None = None
    final_answer: FinalAnswerContract | None = None
    optional: bool = False


@dataclass(frozen=True, slots=True)
class TaskFamily:
    base_task: Task
    fixtures: tuple[TaskFixture, ...]

    def __post_init__(self) -> None:
        if not self.base_task.id.strip():
            raise ValueError("task family id must not be empty")
        variants = [fixture.variant for fixture in self.fixtures]
        if not variants:
            raise ValueError(f"{self.base_task.id}: at least one fixture is required")
        if len(variants) != len(set(variants)):
            raise ValueError(f"{self.base_task.id}: fixture variants must be unique")

    @property
    def id(self) -> str:
        return self.base_task.id

    def fixture(self, variant: FixtureVariant) -> TaskFixture:
        try:
            return next(fixture for fixture in self.fixtures if fixture.variant is variant)
        except StopIteration as error:
            raise KeyError(f"{self.id}: unknown fixture {variant.value}") from error

    def materialize(self, variant: FixtureVariant) -> Task:
        fixture = self.fixture(variant)
        return replace(
            self.base_task,
            start_url=fixture.start_url or self.base_task.start_url,
            check=fixture.check or self.base_task.check,
            final_answer=fixture.final_answer,
            optional=fixture.optional,
        )
