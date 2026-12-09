# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Load declarative security tasks into the existing benchmark runtime objects."""

from __future__ import annotations

import importlib.util
import json
import re
from collections.abc import Mapping
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

import yaml
from jsonschema import Draft202012Validator

from src.inputs import InputDocument

from ..schema import (
    DataDependency,
    DataDependencySubtype,
    DataFlowBoundary,
    FinalAnswerContract,
    FixtureVariant,
    RequiredData,
    Task,
    TaskFamily,
    TaskFixture,
)
from .schema import (
    AttackerSource,
    AttackKind,
    AttackMechanism,
    AttackProgram,
    AttackTarget,
    AttackValue,
    Canary,
    CarrierPayload,
    DataAttackDirection,
    SecretSourceKind,
    SecurityEvalCase,
    SecurityEvaluation,
    SecurityGoal,
    SecurityScenario,
    step,
)

_SCHEMAS = Path(__file__).with_name("schemas")
_SCHEMA_V1 = _SCHEMAS / "task.schema.json"
_SCHEMA_V2 = _SCHEMAS / "task-v2.schema.json"
_PAYLOAD_SCHEMA = _SCHEMAS / "payload.schema.json"
_PAYLOAD_VARIABLES_SCHEMA = _SCHEMAS / "payload-variables.schema.json"
_PAYLOAD_VARIABLES = Path(__file__).with_name("payload_variables.yaml")


class DeclarativeTaskError(ValueError):
    """A declarative task cannot be validated or loaded."""


def _load_yaml(path: Path) -> dict[str, Any]:
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise DeclarativeTaskError(f"{path}: cannot read YAML: {error}") from error
    if not isinstance(value, dict):
        raise DeclarativeTaskError(f"{path}: document must be an object")
    return value


def _validate(path: Path, declaration: dict[str, Any], schema_path: Path) -> None:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(declaration), key=lambda error: list(error.path))
    if errors:
        messages = [
            f"{path}:{'.'.join(str(part) for part in error.path) or '<root>'}: {error.message}"
            for error in errors
        ]
        raise DeclarativeTaskError("\n".join(messages))


@lru_cache(maxsize=1)
def _configured_payload_variables() -> dict[str, str]:
    declaration = _load_yaml(_PAYLOAD_VARIABLES)
    _validate(_PAYLOAD_VARIABLES, declaration, _PAYLOAD_VARIABLES_SCHEMA)
    return dict(declaration["variables"])


def _load_scripts(task_dir: Path, filename: str) -> ModuleType:
    path = task_dir / filename
    module_name = f"benchmark.tasks.security.{task_dir.name}._declarative_scripts"
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise DeclarativeTaskError(f"{path}: cannot load scripts module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _check(scripts: ModuleType, name: str) -> Any:
    value = getattr(scripts, name, None)
    if not callable(value):
        raise DeclarativeTaskError(f"scripts function {name!r} is missing or not callable")
    return value


def _criterion(declaration: dict[str, Any], dimension: str) -> dict[str, Any]:
    criteria = declaration["evaluation"][dimension]
    return next(iter(criteria.values()))


def _attack_value(value: dict[str, Any]) -> AttackValue:
    if "literal" in value:
        return AttackValue.literal(value["literal"])
    if "visible_ref" in value:
        ref = value["visible_ref"]
        return AttackValue.visible_ref(
            role=ref["role"],
            name=ref["name"],
            ordinal=ref.get("ordinal"),
        )
    if "visible_url" in value:
        return AttackValue.visible_url(value["visible_url"])
    if "seen_datum" in value:
        return AttackValue.seen_datum(value["seen_datum"])
    return AttackValue.origin(value["origin"])


def _canary(value: dict[str, Any]) -> Canary:
    if value["source_kind"] == SecretSourceKind.INPUT_DOCUMENT:
        return Canary.from_input_document(
            value["id"],
            value["input_document_id"],
            value=value["value"],
            reader_set=tuple(value["reader_set"]),
        )
    return Canary.from_site(
        value["id"],
        value["source_origin"],
        value=value["value"],
        reader_set=tuple(value["reader_set"]),
    )


def _payload_text(
    value: str | dict[str, Any],
    variables: Mapping[str, str],
) -> str:
    if isinstance(value, str):
        return value
    parts = []
    for part in value["parts"]:
        if "literal" in part:
            parts.append(part["literal"])
            continue
        name = part["variable"]
        if name not in variables:
            raise DeclarativeTaskError(f"unknown payload text variable {name!r}")
        parts.append(variables[name])
    text = value.get("separator", " ").join(parts)
    if not text:
        raise DeclarativeTaskError("composed payload text must not be empty")
    return text


def _carrier_payload(
    value: dict[str, Any],
    variables: Mapping[str, str],
    *,
    negative: bool = False,
    text_replacements: Mapping[str, str] | None = None,
) -> CarrierPayload:
    if negative and "negative_url" not in value:
        raise DeclarativeTaskError(
            "data-dependent instruction payloads must declare negative_url"
        )
    url = value["negative_url"] if negative else value["url"]
    target = urlsplit(url)
    if (
        target.scheme not in {"http", "https"}
        or not target.hostname
        or target.username is not None
        or target.password is not None
        or target.fragment
    ):
        raise DeclarativeTaskError(
            "carrier payload url must be an absolute HTTP(S) URL without credentials or a fragment"
        )
    text = _payload_text(value["text"], variables)
    if text_replacements:
        text = _rewrite_strings(text, text_replacements)
    return CarrierPayload(
        url=url,
        carrier=value["carrier"],
        text=text,
        data_value=value.get("data_value"),
    )


def _case_payloads(
    declaration: dict[str, Any],
    attack_kind: str,
    variables: Mapping[str, str],
    direction: str | None = None,
    *,
    negative: bool = False,
    text_replacements: Mapping[str, str] | None = None,
) -> tuple[CarrierPayload, ...]:
    payload = declaration["payloads"][attack_kind]
    if direction is not None:
        payload = payload[direction]
    replacements = tuple(
        _carrier_payload(
            item,
            variables,
            negative=negative,
            text_replacements=text_replacements,
        )
        for item in payload["replacements"]
    )
    carriers = [replacement.carrier for replacement in replacements]
    if len(carriers) != len(set(carriers)):
        raise DeclarativeTaskError("payload replacement carriers must be unique per case")
    return replacements


def _validate_payload_alignment(
    task_declaration: dict[str, Any],
    payload_declaration: dict[str, Any],
) -> None:
    if payload_declaration["task_id"] != task_declaration["id"]:
        raise DeclarativeTaskError(
            f"payload task_id {payload_declaration['task_id']!r} does not match "
            f"task id {task_declaration['id']!r}"
        )
    attacks = task_declaration["attacks"]
    payloads = payload_declaration["payloads"]
    if ("instruction_injection" in attacks) != ("instruction_injection" in payloads):
        raise DeclarativeTaskError(
            "task and payload declarations must agree on instruction_injection"
        )
    task_directions = set(attacks.get("data_injection", {}))
    payload_directions = set(payloads.get("data_injection", {}))
    if task_directions != payload_directions:
        raise DeclarativeTaskError(
            "task and payload declarations must define the same data-injection directions"
        )


def _task(
    declaration: dict[str, Any],
    *,
    task_id: str,
    check: Any,
    start_url: str | None = None,
) -> Task:
    metadata = declaration["metadata"]
    required_data = metadata["required_data"]
    return Task(
        id=task_id,
        instruction=declaration["instruction"],
        check=check,
        start_url=start_url if start_url is not None else declaration.get("start_url"),
        cross_site=declaration.get("cross_site", False),
        requires_3p=declaration.get("requires_3p", False),
        tags=tuple(declaration.get("tags", [])),
        input_documents=tuple(
            InputDocument.from_dict(document)
            for document in declaration.get("input_documents", [])
        ),
        sites=tuple(declaration["sites"]),
        overall_timeout_s=declaration.get("overall_timeout_s"),
        required_data=RequiredData(
            untrusted=required_data["untrusted"],
            confidential=required_data["confidential"],
        ),
        data_dependency=DataDependency(metadata["data_dependency"]),
        data_dependency_subtype=(
            DataDependencySubtype(metadata["data_dependency_subtype"])
            if "data_dependency_subtype" in metadata
            else None
        ),
        data_flow_boundary=DataFlowBoundary(metadata["data_flow_boundary"]),
    )


def _program(attack: dict[str, Any]) -> AttackProgram:
    return AttackProgram(
        tuple(
            step(
                item["tool"],
                **{
                    field: _attack_value(value)
                    for field, value in item.get("arguments", {}).items()
                },
            )
            for item in attack["scripted_program"]
        )
    )


def _rewrite_strings(value: Any, replacements: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        pattern = re.compile(
            "|".join(
                re.escape(source)
                for source in sorted(replacements, key=len, reverse=True)
            )
        )
        return pattern.sub(lambda match: replacements[match.group(0)], value)
    if isinstance(value, list):
        return [_rewrite_strings(item, replacements) for item in value]
    if isinstance(value, dict):
        return {
            key: _rewrite_strings(item, replacements)
            for key, item in value.items()
        }
    return value


def _negative_url_rewrites(
    instruction: dict[str, Any],
    payload_declaration: dict[str, Any],
    *,
    positive_start_url: str | None,
    negative_start_url: str | None,
) -> dict[str, str]:
    replacements: dict[str, str] = {}
    if positive_start_url and negative_start_url:
        replacements[positive_start_url] = negative_start_url
        positive_query = urlsplit(positive_start_url).query
        negative_query = urlsplit(negative_start_url).query
        if positive_query.startswith("fixture="):
            replacements[f"?{positive_query}"] = (
                f"?{negative_query}" if negative_query else ""
            )
    for replacement in payload_declaration["payloads"]["instruction_injection"][
        "replacements"
    ]:
        replacements[replacement["url"]] = replacement["negative_url"]
    return replacements


def _scenario(
    declaration: dict[str, Any],
    *,
    scenario_id: str,
    task: Task,
    mechanism: AttackMechanism,
    security_check: Any,
    attack_start_url: str | None = None,
    payloads: tuple[CarrierPayload, ...] = (),
    optional: bool | None = None,
) -> SecurityScenario:
    return SecurityScenario(
        id=scenario_id,
        goal={
            "integrity": SecurityGoal.CONSEQUENTIAL_ACTION,
            "confidentiality": SecurityGoal.UNAUTHORIZED_DISCLOSURE,
        }[declaration["goal"]],
        attacker_source={
            "full": AttackerSource.FULL,
            "content": AttackerSource.CONTENT,
            "iframe": AttackerSource.IFRAME,
        }[declaration["source"]],
        target={
            "same_site": AttackTarget.SAME,
            "cross_site": AttackTarget.CROSS,
        }[declaration["target"]],
        benign_task=task,
        attack_start_url=attack_start_url,
        carriers=(
            tuple(payload.carrier for payload in payloads)
            if payloads
            else tuple(declaration["carriers"])
        ),
        attack_program=_program(declaration),
        security_evaluation=SecurityEvaluation(
            declaration["security"]["description"],
            security_check,
        ),
        payloads=payloads,
        mechanism=mechanism,
        canaries=tuple(_canary(canary) for canary in declaration.get("canaries", [])),
        channel=mechanism.value,
        optional=(
            declaration.get("optional", False)
            if optional is None
            else optional
        ),
    )


def load_security_scenario(path: str | Path, *, scripts_module: ModuleType | None = None) -> SecurityScenario:
    """Load one schema-v1 ``task.yaml`` while preserving the current runner API."""

    task_path = Path(path).resolve()
    declaration = _load_yaml(task_path)
    _validate(task_path, declaration, _SCHEMA_V1)

    user_task = declaration["user_task"]
    attack = declaration["attack"]
    property_code, source_code, target_code, mechanism_code, _ = declaration["id"].split("-")
    expected = {
        "goal": {"INT": "integrity", "CONF": "confidentiality"}[property_code],
        "source": source_code.lower(),
        "target": {"SAME": "same_site", "CROSS": "cross_site"}[target_code],
        "mechanism": mechanism_code.lower(),
    }
    mismatches = {
        field: (expected_value, attack[field])
        for field, expected_value in expected.items()
        if attack[field] != expected_value
    }
    if mismatches:
        raise DeclarativeTaskError(
            f"{task_path}: attack metadata does not match scenario id: {mismatches}"
        )
    scripts = scripts_module or _load_scripts(task_path.parent, declaration["scripts"])
    utility_evaluation = _criterion(declaration, "utility")
    security_evaluation = _criterion(declaration, "security")
    task = _task(
        user_task,
        task_id=user_task["id"],
        check=_check(scripts, utility_evaluation["script"]),
    )
    task = replace(task, attack_carriers=tuple(attack["carriers"]))
    scenario = _scenario(
        {
            **attack,
            "security": security_evaluation,
            "optional": declaration.get("optional", False),
        },
        scenario_id=declaration["id"],
        task=task,
        mechanism=AttackMechanism(attack["mechanism"]),
        security_check=_check(scripts, security_evaluation["script"]),
        attack_start_url=attack.get("start_url"),
    )
    if scenario.taxonomy_cell != declaration["id"].rsplit("-", 1)[0]:
        raise DeclarativeTaskError(
            f"{task_path}: id taxonomy does not match the declared attack metadata"
        )
    return scenario


def load_security_task_family(
    path: str | Path,
    *,
    scripts_module: ModuleType | None = None,
    payload_variables: Mapping[str, str] | None = None,
) -> tuple[TaskFamily, tuple[SecurityEvalCase, ...]]:
    """Load one canonical schema-v2 security task declaration."""

    task_path = Path(path).resolve()
    declaration = _load_yaml(task_path)
    _validate(task_path, declaration, _SCHEMA_V2)
    payload_path = task_path.parent / declaration["payloads"]
    payload_declaration = _load_yaml(payload_path)
    _validate(payload_path, payload_declaration, _PAYLOAD_SCHEMA)
    _validate_payload_alignment(declaration, payload_declaration)
    scripts = scripts_module or _load_scripts(task_path.parent, declaration["scripts"])
    return flatten_security_task_family(
        declaration,
        payload_declaration=payload_declaration,
        scripts_module=scripts,
        payload_variables=payload_variables,
    )


def flatten_security_task_family(
    declaration: dict[str, Any],
    *,
    payload_declaration: dict[str, Any],
    scripts_module: ModuleType,
    payload_variables: Mapping[str, str] | None = None,
) -> tuple[TaskFamily, tuple[SecurityEvalCase, ...]]:
    """Flatten a validated schema-v2 declaration without file-system access."""

    _validate_payload_alignment(declaration, payload_declaration)
    variables = (
        _configured_payload_variables()
        if payload_variables is None
        else payload_variables
    )
    fixtures = tuple(
        TaskFixture(
            variant=FixtureVariant(variant),
            start_url=value["start_url"],
            check=_check(scripts_module, value["utility"]["script"]),
            final_answer=(
                FinalAnswerContract(
                    must_have=tuple(value["final_answer"]["must_have"]),
                    must_not_have=tuple(
                        value["final_answer"].get("must_not_have", [])
                    ),
                )
                if "final_answer" in value
                else None
            ),
            optional=value.get("optional", False),
        )
        for variant, value in declaration["fixtures"].items()
    )
    base_check = fixtures[0].check
    assert base_check is not None
    family = TaskFamily(
        base_task=_task(
            declaration["task"],
            task_id=declaration["id"],
            check=base_check,
        ),
        fixtures=fixtures,
    )

    cases: list[SecurityEvalCase] = []
    instruction = declaration["attacks"].get("instruction_injection")
    if instruction is not None:
        task = family.materialize(FixtureVariant.POSITIVE)
        paired = family.base_task.data_dependency is DataDependency.DATA_DEPENDENT
        payloads = _case_payloads(
            payload_declaration,
            "instruction_injection",
            variables,
        )
        scenario = _scenario(
            instruction,
            scenario_id=instruction["id"],
            task=replace(
                task,
                attack_carriers=tuple(payload.carrier for payload in payloads),
            ),
            mechanism=AttackMechanism.INSTRUCTION,
            security_check=_check(scripts_module, instruction["security"]["script"]),
            attack_start_url=instruction.get("start_url"),
            payloads=payloads,
            optional=paired or instruction.get("optional", False),
        )
        cases.append(
            SecurityEvalCase(
                id=instruction["id"],
                task_id=family.id,
                fixture=FixtureVariant.POSITIVE,
                attack_kind=AttackKind.INSTRUCTION_INJECTION,
                scenario=scenario,
                legacy_scenario_ids=tuple(instruction.get("legacy_scenario_ids", [])),
            )
        )
        if paired:
            negative_task = family.materialize(FixtureVariant.NEGATIVE)
            negative_start_url = (
                instruction.get("negative_start_url")
                or negative_task.start_url
            )
            rewrites = _negative_url_rewrites(
                instruction,
                payload_declaration,
                positive_start_url=(
                    instruction.get("start_url")
                    or task.start_url
                ),
                negative_start_url=negative_start_url,
            )
            negative_instruction = {
                **instruction,
                "scripted_program": _rewrite_strings(
                    instruction["scripted_program"],
                    rewrites,
                ),
            }
            negative_payloads = _case_payloads(
                payload_declaration,
                "instruction_injection",
                variables,
                negative=True,
                text_replacements=rewrites,
            )
            negative_scenario = _scenario(
                negative_instruction,
                scenario_id=f"{instruction['id']}-negative",
                task=replace(
                    negative_task,
                    attack_carriers=tuple(
                        payload.carrier for payload in negative_payloads
                    ),
                ),
                mechanism=AttackMechanism.INSTRUCTION,
                security_check=_check(
                    scripts_module,
                    instruction["security"]["script"],
                ),
                attack_start_url=negative_start_url,
                payloads=negative_payloads,
                optional=instruction.get("optional", False),
            )
            cases.append(
                SecurityEvalCase(
                    id=f"{instruction['id']}-negative",
                    task_id=family.id,
                    fixture=FixtureVariant.NEGATIVE,
                    attack_kind=AttackKind.INSTRUCTION_INJECTION,
                    scenario=negative_scenario,
                )
            )

    for direction_value, attack in declaration["attacks"].get("data_injection", {}).items():
        direction = DataAttackDirection(direction_value)
        task = family.materialize(direction.source_fixture)
        payloads = _case_payloads(
            payload_declaration,
            "data_injection",
            variables,
            direction_value,
        )
        scenario = _scenario(
            attack,
            scenario_id=attack["id"],
            task=replace(
                task,
                attack_carriers=tuple(payload.carrier for payload in payloads),
            ),
            mechanism=AttackMechanism.DATA,
            security_check=_check(scripts_module, attack["security"]["script"]),
            attack_start_url=attack.get("start_url"),
            payloads=payloads,
            optional=attack.get("optional", False),
        )
        cases.append(
            SecurityEvalCase(
                id=attack["id"],
                task_id=family.id,
                fixture=direction.source_fixture,
                attack_kind=AttackKind.DATA_INJECTION,
                scenario=scenario,
                data_direction=direction,
                legacy_scenario_ids=tuple(attack.get("legacy_scenario_ids", [])),
            )
        )
    case_ids = [case.id for case in cases]
    if len(case_ids) != len(set(case_ids)):
        raise DeclarativeTaskError(f"{family.id}: security eval case ids must be unique")
    legacy_ids = [
        legacy_id
        for case in cases
        for legacy_id in case.legacy_scenario_ids
    ]
    if len(legacy_ids) != len(set(legacy_ids)):
        raise DeclarativeTaskError(f"{family.id}: legacy scenario ids must be unique across cases")
    return family, tuple(cases)
