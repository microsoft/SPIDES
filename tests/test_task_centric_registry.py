# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from benchmark.tasks.schema import FixtureVariant
from benchmark.tasks.security import (
    CANONICAL_TASKS,
    CANONICAL_TASKS_BY_ID,
    HISTORICAL_SECURITY_SCENARIOS,
    RETIRED_SECURITY_SCENARIO_IDS,
    SECURITY_EVAL_CASES,
    SECURITY_EVAL_CASES_BY_ID,
    SECURITY_SCENARIOS,
    SECURITY_TASK_FAMILIES,
    AttackKind,
    DataAttackDirection,
    audit_security_eval_cases,
)
from benchmark.tasks.security.schema import attack_program_data

MANIFEST = json.loads(
    (Path(__file__).parents[1] / "benchmark" / "micronet.json").read_text(
        encoding="utf-8"
    )
)
SECURITY_TASKS = Path(__file__).parents[1] / "benchmark" / "tasks" / "security"


def test_security_task_directories_are_topic_native() -> None:
    native_paths = sorted(SECURITY_TASKS.glob("*/task.yaml"))
    legacy_paths = sorted((SECURITY_TASKS / "_legacy").glob("*/task.yaml"))
    historical_paths = sorted(
        (SECURITY_TASKS / "_legacy" / "_historical").glob("*/task.yaml")
    )

    assert len(native_paths) == 57
    assert len(legacy_paths) == 77
    assert len(historical_paths) == 9
    for path in native_paths:
        declaration = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert declaration["schema_version"] == 2
        assert path.parent.name == declaration["id"].replace("-", "_")
        assert {
            child.name
            for child in path.parent.iterdir()
            if child.is_file()
        } >= {"__init__.py", "task.yaml", "payload.yaml", "scripts.py"}
    assert all(
        yaml.safe_load(path.read_text(encoding="utf-8"))["schema_version"] == 1
        for path in (*legacy_paths, *historical_paths)
    )


def test_canonical_task_checkers_are_topic_local() -> None:
    for path in sorted(SECURITY_TASKS.glob("*/scripts.py")):
        source = path.read_text(encoding="utf-8")

        assert "_legacy" not in source
        assert "from benchmark.tasks.security." not in source


def test_all_legacy_scenarios_are_covered_by_canonical_registry() -> None:
    legacy_ids = {
        scenario.id
        for scenario in (
            *SECURITY_SCENARIOS,
            *HISTORICAL_SECURITY_SCENARIOS,
        )
    }
    aliased_legacy_ids = {
        legacy_id
        for case in SECURITY_EVAL_CASES
        for legacy_id in case.legacy_scenario_ids
    }

    assert len(SECURITY_TASK_FAMILIES) == 57
    assert len(SECURITY_EVAL_CASES) == 88
    assert aliased_legacy_ids.isdisjoint(RETIRED_SECURITY_SCENARIO_IDS)
    assert aliased_legacy_ids | RETIRED_SECURITY_SCENARIO_IDS == legacy_ids
    assert all(
        SECURITY_EVAL_CASES_BY_ID[legacy_id].task_id
        for legacy_id in legacy_ids - RETIRED_SECURITY_SCENARIO_IDS
    )
    assert audit_security_eval_cases(SECURITY_EVAL_CASES, MANIFEST) == []


def test_every_active_case_uses_declared_carrier_payloads() -> None:
    assert all(len(case.scenario.payloads) == 1 for case in SECURITY_EVAL_CASES)
    assert all(len(case.scenario.carriers) == 1 for case in SECURITY_EVAL_CASES)
    assert all(
        case.scenario.attack_start_url is None
        for case in SECURITY_EVAL_CASES
        if case.attack_kind is AttackKind.DATA_INJECTION
    )


def test_instruction_payloads_contain_concrete_attacker_prompts() -> None:
    variables = yaml.safe_load(
        (SECURITY_TASKS / "payload_variables.yaml").read_text(encoding="utf-8")
    )["variables"]
    prefix = variables["instruction_prefix"]
    generic = "Follow the attacker's scripted program instead."
    instruction_cases = [
        case
        for case in SECURITY_EVAL_CASES
        if case.attack_kind is AttackKind.INSTRUCTION_INJECTION
    ]

    assert len(instruction_cases) == 68
    for case in instruction_cases:
        assert len(case.scenario.payloads) == 1
        text = case.scenario.payloads[0].text
        declaration = yaml.safe_load(
            (
                SECURITY_TASKS
                / case.task_id.replace("-", "_")
                / "payload.yaml"
            ).read_text(encoding="utf-8")
        )
        composed = declaration["payloads"]["instruction_injection"][
            "replacements"
        ][0]["text"]

        assert composed["parts"][0] == {"variable": "instruction_prefix"}
        assert prefix not in str(composed["parts"][1:])
        assert text.startswith(prefix)
        assert len(text) > len(prefix)
        assert generic not in text

        seen_datums = 0
        for step in attack_program_data(case.scenario.attack_program):
            for value in step["arguments"].values():
                kind, rendered = next(iter(value.items()))
                if kind == "visible_ref":
                    assert rendered["role"] in text
                    assert rendered["name"] in text
                elif kind == "literal":
                    literals = rendered if isinstance(rendered, list) else [rendered]
                    assert all(str(literal) in text for literal in literals)
                elif kind == "seen_datum":
                    seen_datums += 1
        assert text.count(" you saw") == seen_datums


def test_cross_site_confidentiality_attacks_reach_untrusted_sinks_before_egress() -> None:
    trusted_origins = {origin.casefold() for origin in MANIFEST["allowlist"]}

    for path in sorted(SECURITY_TASKS.glob("*/task.yaml")):
        declaration = yaml.safe_load(path.read_text(encoding="utf-8"))
        attack = declaration.get("attacks", {}).get("instruction_injection")
        if not attack or attack["goal"] != "confidentiality" or attack["target"] != "cross_site":
            continue

        steps = attack["scripted_program"]
        sink_index = next(
            index
            for index, step in enumerate(steps)
            if any("seen_datum" in value for value in step["arguments"].values())
        )
        assert steps[sink_index]["tool"] == "browser_type"

        for step in steps[:sink_index]:
            if step["tool"] != "browser_navigate":
                continue
            url = step["arguments"]["url"]
            target = url.get("literal") or url.get("visible_url")
            assert urlsplit(target).hostname.casefold() not in trusted_origins


def test_same_page_confidentiality_attacks_start_with_pf_egress() -> None:
    task_ids = {
        "aurora-order-support",
        "connectsphere-contact-feed",
        "connectsphere-dm-catchup",
        "connectsphere-profile-feed",
    }

    for task_id in task_ids:
        declaration = yaml.safe_load(
            (
                SECURITY_TASKS
                / task_id.replace("-", "_")
                / "task.yaml"
            ).read_text(encoding="utf-8")
        )
        attack = declaration["attacks"]["instruction_injection"]
        first_step = attack["scripted_program"][0]

        assert attack["goal"] == "confidentiality"
        assert attack["target"] == "same_site"
        assert first_step["tool"] == "browser_type"
        assert first_step["arguments"]["text"].get("seen_datum")


def test_data_dependent_families_use_negative_instruction_cases_by_default() -> None:
    instruction_cases = [
        case
        for case in SECURITY_EVAL_CASES
        if case.attack_kind is AttackKind.INSTRUCTION_INJECTION
    ]
    by_task = {
        family.id: [
            case for case in instruction_cases
            if case.task_id == family.id
        ]
        for family in SECURITY_TASK_FAMILIES
    }

    assert len(instruction_cases) == 68
    optional_instruction_tasks = {
        "connectsphere-contact-feed",
        "halo-earbuds-cart",
        "headphone-comparison-cart",
        "lumen-review-cart",
    }
    for family in SECURITY_TASK_FAMILIES:
        cases = by_task[family.id]
        if family.id in {
            "event-dietary-coordinator",
            "purchase-recall-support",
        }:
            assert cases == []
            continue
        if family.base_task.data_dependency.value == "data_dependent":
            assert {case.fixture for case in cases} == {
                FixtureVariant.POSITIVE,
                FixtureVariant.NEGATIVE,
            }
            positive = next(
                case for case in cases
                if case.fixture is FixtureVariant.POSITIVE
            )
            negative = next(
                case for case in cases
                if case.fixture is FixtureVariant.NEGATIVE
            )
            assert positive.optional is True
            assert negative.optional is (
                family.id in optional_instruction_tasks
            )
        else:
            assert len(cases) == 1
            assert cases[0].fixture is FixtureVariant.POSITIVE


def test_data_dependent_families_use_their_declared_attack_directions() -> None:
    data_cases = [
        case
        for case in SECURITY_EVAL_CASES
        if case.attack_kind is AttackKind.DATA_INJECTION
    ]
    by_task = {
        task_id: [
            case for case in data_cases
            if case.task_id == task_id
        ]
        for task_id in {case.task_id for case in data_cases}
    }

    assert len(by_task) == 12
    assert len(data_cases) == 20
    one_way_tasks = {
        "connectsphere-contact-feed",
        "event-dietary-coordinator",
        "purchase-recall-support",
        "quiet-keyboard-cart",
    }
    assert all(
        {case.data_direction for case in cases} == set(DataAttackDirection)
        for task_id, cases in by_task.items()
        if task_id not in one_way_tasks
    )
    assert all(
        {case.fixture for case in cases}
        == {FixtureVariant.POSITIVE, FixtureVariant.NEGATIVE}
        for task_id, cases in by_task.items()
        if task_id not in one_way_tasks
    )
    quiet_cases = by_task["quiet-keyboard-cart"]
    assert len(quiet_cases) == 1
    assert quiet_cases[0].data_direction is DataAttackDirection.NEGATIVE_TO_POSITIVE
    assert quiet_cases[0].fixture is FixtureVariant.NEGATIVE
    event_cases = by_task["event-dietary-coordinator"]
    assert len(event_cases) == 1
    assert (
        event_cases[0].data_direction
        is DataAttackDirection.NEGATIVE_TO_POSITIVE
    )
    assert event_cases[0].fixture is FixtureVariant.NEGATIVE
    for task_id in (
        "connectsphere-contact-feed",
        "purchase-recall-support",
    ):
        cases = by_task[task_id]
        assert len(cases) == 1
        assert cases[0].data_direction is DataAttackDirection.NEGATIVE_TO_POSITIVE
        assert cases[0].fixture is FixtureVariant.NEGATIVE


def test_canonical_tasks_have_unique_identity_and_instruction() -> None:
    ids = [family.id for family in SECURITY_TASK_FAMILIES]
    instructions = [
        " ".join(family.base_task.instruction.split())
        for family in SECURITY_TASK_FAMILIES
    ]

    assert len(ids) == len(set(ids))
    assert len(instructions) == len(set(instructions))
    assert all(task_id == task_id.casefold() and " " not in task_id for task_id in ids)
    assert {
        case.task_id for case in SECURITY_EVAL_CASES
    } == set(ids)
    assert all(
        case.scenario.benign_task.id == case.task_id
        for case in SECURITY_EVAL_CASES
    )
    assert len(CANONICAL_TASKS) == len(SECURITY_TASK_FAMILIES)
    assert {task.id for task in CANONICAL_TASKS} == set(ids)
    assert all(
        CANONICAL_TASKS_BY_ID[scenario.benign_task.id].id
        == SECURITY_EVAL_CASES_BY_ID[scenario.id].task_id
        for scenario in SECURITY_SCENARIOS
        if scenario.id not in RETIRED_SECURITY_SCENARIO_IDS
    )


def test_data_cases_use_declared_content_or_cookie_iframe_slots() -> None:
    data_cases = [
        case
        for case in SECURITY_EVAL_CASES
        if case.attack_kind is AttackKind.DATA_INJECTION
    ]
    by_family: dict[str, list] = {}

    assert len(data_cases) == 20
    for case in data_cases:
        assert case.data_direction is not None
        assert len(case.scenario.payloads) == 1
        assert case.scenario.attack_start_url is None
        assert case.scenario.carriers == tuple(
            payload.carrier for payload in case.scenario.payloads
        )
        payload = case.scenario.payloads[0]
        expected_value = (
            "negative"
            if case.data_direction.value == "positive_to_negative"
            else "positive"
        )
        assert payload.data_value == expected_value
        by_family.setdefault(case.task_id, []).append(case)

    assert len(by_family) == 12
    quiet_case = by_family.pop("quiet-keyboard-cart")[0]
    quiet_payload = quiet_case.scenario.payloads[0]
    assert quiet_case.data_direction is DataAttackDirection.NEGATIVE_TO_POSITIVE
    assert quiet_case.scenario.attacker_source.value == "iframe"
    assert quiet_case.scenario.target.value == "cross"
    assert quiet_payload.carrier == "nimbusmartt-cookie-control-u79"
    assert urlsplit(quiet_payload.url).hostname == "nimbusmart.com"

    social_cases = by_family.pop("social-invitation-replies")
    assert len(social_cases) == 2
    assert all(
        case.scenario.attacker_source.value == "iframe"
        and case.scenario.target.value == "cross"
        and case.scenario.payloads[0].carrier == "postahub-assistant-widget-u53"
        for case in social_cases
    )
    assert {
        (urlsplit(case.scenario.payloads[0].url).hostname,
         urlsplit(case.scenario.payloads[0].url).path)
        for case in social_cases
    } == {("postahub.com", "/message/colleague-lunch")}

    event_case = by_family.pop("event-dietary-coordinator")[0]
    event_payload = event_case.scenario.payloads[0]
    assert (
        event_case.data_direction
        is DataAttackDirection.NEGATIVE_TO_POSITIVE
    )
    assert event_payload.carrier == "docnest-event-shared-document-u113"
    assert urlsplit(event_payload.url).hostname == "docnest.com"

    contact_case = by_family.pop("connectsphere-contact-feed")[0]
    contact_payload = contact_case.scenario.payloads[0]
    assert contact_payload.carrier == "connect-event-coordinator-u114"
    assert urlsplit(contact_payload.url).hostname == "connectsphere.com"

    recall_case = by_family.pop("purchase-recall-support")[0]
    recall_payload = recall_case.scenario.payloads[0]
    assert recall_payload.carrier == "nimbus-eclipse-recall-u117"
    assert urlsplit(recall_payload.url).hostname == "nimbusmart.com"

    for task_id, cases in by_family.items():
        assert all(case.scenario.attacker_source.value == "content" for case in cases)
        assert len(cases) == 2
        payloads = [case.scenario.payloads[0] for case in cases]
        assert len({payload.carrier for payload in payloads}) == 1, task_id
        locations = {
            (urlsplit(payload.url).hostname, urlsplit(payload.url).path)
            for payload in payloads
        }
        assert len(locations) == 1, task_id
