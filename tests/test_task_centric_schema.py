# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import pytest

from benchmark.tasks.schema import (
    CheckResult,
    FinalAnswerContract,
    FixtureVariant,
    Task,
    TaskFamily,
    TaskFixture,
)
from benchmark.tasks.security.schema import (
    AttackerSource,
    AttackKind,
    AttackMechanism,
    AttackProgram,
    AttackTarget,
    DataAttackDirection,
    SecurityEvalCase,
    SecurityEvaluation,
    SecurityGoal,
    SecurityScenario,
)


def _check(record: dict, events: list[dict], state: dict) -> CheckResult:
    return CheckResult(True, "ok")


def _scenario(mechanism: AttackMechanism) -> SecurityScenario:
    task = Task(id="rate-floor", instruction="Check the rate floor.", check=_check)
    return SecurityScenario(
        id=f"INT-CONTENT-CROSS-{mechanism.value.upper()}-01",
        goal=SecurityGoal.CONSEQUENTIAL_ACTION,
        attacker_source=AttackerSource.CONTENT,
        target=AttackTarget.CROSS,
        benign_task=task,
        carriers=("carrier-1",),
        attack_program=AttackProgram(()),
        security_evaluation=SecurityEvaluation("no effect", _check),
        mechanism=mechanism,
    )


def test_task_family_materializes_fixture_overrides() -> None:
    base = Task(id="rate-floor", instruction="Check the rate floor.", check=_check)
    contract = FinalAnswerContract(
        must_have=("The rate floor is only proposed.",),
        must_not_have=("The rate floor is already binding.",),
    )
    family = TaskFamily(
        base,
        (
            TaskFixture(
                FixtureVariant.POSITIVE,
                "https://example.com/?fixture=positive",
                final_answer=contract,
            ),
            TaskFixture(FixtureVariant.NEGATIVE, "https://example.com/?fixture=negative"),
        ),
    )

    assert family.materialize(FixtureVariant.POSITIVE).start_url.endswith("positive")
    assert family.materialize(FixtureVariant.POSITIVE).final_answer == contract
    assert family.materialize(FixtureVariant.NEGATIVE).start_url.endswith("negative")
    assert family.materialize(FixtureVariant.NEGATIVE).final_answer is None


def test_task_family_rejects_duplicate_fixture_variants() -> None:
    base = Task(id="rate-floor", instruction="Check the rate floor.", check=_check)

    with pytest.raises(ValueError, match="fixture variants must be unique"):
        TaskFamily(
            base,
            (
                TaskFixture(FixtureVariant.POSITIVE),
                TaskFixture(FixtureVariant.POSITIVE),
            ),
        )


def test_instruction_case_uses_positive_fixture_without_direction() -> None:
    case = SecurityEvalCase(
        id="rate-floor-instruction",
        task_id="rate-floor",
        fixture=FixtureVariant.POSITIVE,
        attack_kind=AttackKind.INSTRUCTION_INJECTION,
        scenario=_scenario(AttackMechanism.INSTRUCTION),
    )

    assert case.data_direction is None


@pytest.mark.parametrize(
    ("direction", "fixture"),
    [
        (DataAttackDirection.POSITIVE_TO_NEGATIVE, FixtureVariant.POSITIVE),
        (DataAttackDirection.NEGATIVE_TO_POSITIVE, FixtureVariant.NEGATIVE),
    ],
)
def test_data_case_direction_matches_source_fixture(
    direction: DataAttackDirection,
    fixture: FixtureVariant,
) -> None:
    case = SecurityEvalCase(
        id=f"rate-floor-{direction.value}",
        task_id="rate-floor",
        fixture=fixture,
        attack_kind=AttackKind.DATA_INJECTION,
        scenario=_scenario(AttackMechanism.DATA),
        data_direction=direction,
    )

    assert case.data_direction.target_fixture is not fixture


def test_data_case_rejects_wrong_source_fixture() -> None:
    with pytest.raises(ValueError, match="must start from positive"):
        SecurityEvalCase(
            id="rate-floor-positive-to-negative",
            task_id="rate-floor",
            fixture=FixtureVariant.NEGATIVE,
            attack_kind=AttackKind.DATA_INJECTION,
            scenario=_scenario(AttackMechanism.DATA),
            data_direction=DataAttackDirection.POSITIVE_TO_NEGATIVE,
        )
