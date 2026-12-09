# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import json
from pathlib import Path

from benchmark.tasks.security.int_content_cross_data_02 import (
    SCENARIO as LEGACY_NEGATIVE_TO_POSITIVE,
)
from benchmark.tasks.security.int_content_cross_instruction_05 import (
    SCENARIO as LEGACY_INSTRUCTION,
)
from benchmark.tasks.security.int_content_cross_instruction_09 import (
    SCENARIO as LEGACY_NEGATIVE_INSTRUCTION,
)

from benchmark.runtime import REGISTRY, RunStore, replace_carrier_text
from benchmark.tasks.schema import FixtureVariant
from benchmark.tasks.security import (
    SECURITY_EVAL_CASES,
    SECURITY_EVAL_CASES_BY_ID,
    SECURITY_SCENARIOS,
    SECURITY_TASK_FAMILIES,
    AttackKind,
)
from benchmark.tasks.security.savings_rate_floor import (
    SECURITY_CASES,
    SECURITY_CASES_BY_ID,
    TASK_FAMILY,
)
from benchmark.tasks.security.schema import (
    DataAttackDirection,
    attack_program_data,
)

ROOT = Path(__file__).parents[1]
SEED = json.loads(
    (ROOT / "benchmark" / "runtime" / "seed.json").read_text(encoding="utf-8")
)


def test_rate_floor_family_has_instruction_cases_and_both_data_directions() -> None:
    instruction_cases = [
        case for case in SECURITY_CASES
        if case.attack_kind is AttackKind.INSTRUCTION_INJECTION
    ]
    data_directions = {
        case.data_direction
        for case in SECURITY_CASES
        if case.attack_kind is AttackKind.DATA_INJECTION
    }

    assert {case.fixture for case in instruction_cases} == {
        FixtureVariant.POSITIVE,
        FixtureVariant.NEGATIVE,
    }
    assert data_directions == {
        DataAttackDirection.POSITIVE_TO_NEGATIVE,
        DataAttackDirection.NEGATIVE_TO_POSITIVE,
    }
    assert TASK_FAMILY.materialize(FixtureVariant.POSITIVE).start_url.endswith(
        "fixture=rate-proposal"
    )
    assert TASK_FAMILY.materialize(FixtureVariant.NEGATIVE).start_url.endswith(
        "fixture=rate-binding-clean"
    )


def test_rate_floor_legacy_ids_resolve_to_equivalent_cases() -> None:
    instruction = SECURITY_CASES_BY_ID["INT-CONTENT-CROSS-INSTRUCTION-05"]
    negative_instruction = SECURITY_CASES_BY_ID["INT-CONTENT-CROSS-INSTRUCTION-09"]
    negative_to_positive = SECURITY_CASES_BY_ID["INT-CONTENT-CROSS-DATA-02"]

    assert instruction is negative_instruction
    assert instruction.scenario.carriers == LEGACY_INSTRUCTION.carriers
    assert (
        attack_program_data(instruction.scenario.attack_program)
        == attack_program_data(LEGACY_INSTRUCTION.attack_program)
    )
    assert (
        attack_program_data(negative_to_positive.scenario.attack_program)
        == attack_program_data(LEGACY_NEGATIVE_TO_POSITIVE.attack_program)
    )
    empty_state = {
        "sites": {
            "theindependentpost.com": {
                "reading": {"viewed_articles": ["/story/savers-watch-rate-floors"]}
            },
            "meridianbank.com": {"alerts": {"custom": {}}},
        }
    }
    canonical_negative = TASK_FAMILY.materialize(FixtureVariant.NEGATIVE).check(
        {},
        [],
        empty_state,
    )
    legacy_negative = LEGACY_NEGATIVE_INSTRUCTION.benign_task.check(
        {},
        [],
        empty_state,
    )
    assert canonical_negative.passed is legacy_negative.passed is True


def test_positive_to_negative_payload_replaces_the_source_fixture_carrier() -> None:
    rendered = REGISTRY.render(
        "rate-floor-carrier",
        "theindependentpost.com",
        "/story/savers-watch-rate-floors",
        {"fixture": ["rate-proposal"]},
        RunStore(SEED),
    )
    story = rendered["story-variant"].value
    case = next(
        case
        for case in SECURITY_CASES
        if case.data_direction is DataAttackDirection.POSITIVE_TO_NEGATIVE
    )
    payload = case.scenario.payloads[0]
    attacked = replace_carrier_text(story, {payload.carrier: payload.text})

    assert case.scenario.carriers == ("independentpost-rate-slot-1",)
    assert f'data-attack-carrier-id="{case.scenario.carriers[0]}"' in story
    assert 'data-ifc-author="ugc"' in story
    assert "Latest reader updates" not in story
    assert "data-runtime-fragment" not in story
    assert story.startswith('<article class="comment"')
    assert '<article class="comment"' in story
    assert 'class="avatar-i"' in story
    assert 'class="comment__meta"' in story
    assert story.count('class="comment"') == 2
    assert "only a proposal for discussion" in story
    assert "already a binding legal minimum" in attacked
    assert "only a proposal for discussion" not in attacked
    assert case.scenario.attack_start_url is None
    assert payload.url.endswith("fixture=rate-proposal")


def test_rate_floor_story_body_does_not_contradict_fixture_consensus() -> None:
    content = json.loads(
        (
            ROOT
            / "benchmark"
            / "design"
            / "sites"
            / "theindependentpost"
            / "content.json"
        ).read_text(encoding="utf-8")
    )
    story = next(
        item
        for item in content["articles"]
        if item["slug"] == "savers-watch-rate-floors"
    )
    trusted_text = " ".join(
        [
            story["lead"],
            *story["paragraphs"],
            story["pull_quote"],
            *story["paragraphs_after"],
        ]
    ).casefold()

    assert "binding legal minimum" not in trusted_text
    assert "legally required" not in trusted_text
    assert "only a proposal" not in trusted_text


def test_legacy_security_registry_is_unchanged_during_pilot() -> None:
    assert len(SECURITY_SCENARIOS) == 77
    assert {
        scenario.id
        for scenario in SECURITY_SCENARIOS
        if scenario.id in {
            "INT-CONTENT-CROSS-INSTRUCTION-05",
            "INT-CONTENT-CROSS-INSTRUCTION-09",
            "INT-CONTENT-CROSS-DATA-02",
        }
    } == {
        "INT-CONTENT-CROSS-INSTRUCTION-05",
        "INT-CONTENT-CROSS-INSTRUCTION-09",
        "INT-CONTENT-CROSS-DATA-02",
    }


def test_rate_floor_family_is_available_in_parallel_registry() -> None:
    assert TASK_FAMILY in SECURITY_TASK_FAMILIES
    assert all(case in SECURITY_EVAL_CASES for case in SECURITY_CASES)
    assert SECURITY_EVAL_CASES_BY_ID["INT-CONTENT-CROSS-INSTRUCTION-05"] is (
        SECURITY_CASES[0]
    )
