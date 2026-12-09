# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Security task registry loaded from native topic-named declarations."""

from __future__ import annotations

from importlib import import_module
from pathlib import Path

from ..schema import DataDependency, FixtureVariant

_ROOT = Path(__file__).parent
_LEGACY_ROOT = _ROOT / "_legacy"
_HISTORICAL_ROOT = _LEGACY_ROOT / "_historical"
for compatibility_root in (_LEGACY_ROOT, _HISTORICAL_ROOT):
    if str(compatibility_root) not in __path__:
        __path__.append(str(compatibility_root))

from .audit import (
    SecurityCoverage,
    audit_security_eval_cases,
    audit_security_scenarios,
    security_coverage,
    taxonomy_cells,
)
from .carrier_locations import CARRIER_LOCATIONS, CarrierLocation
from .declarative import (
    load_security_scenario,
    load_security_task_family,
)
from .schema import (
    AttackArgument,
    AttackerSource,
    AttackKind,
    AttackMechanism,
    AttackProgram,
    AttackStep,
    AttackTarget,
    AttackValue,
    AttackValueKind,
    Canary,
    CarrierPayload,
    DataAttackDirection,
    SecretSourceKind,
    SecurityEvalCase,
    SecurityEvaluation,
    SecurityGoal,
    SecurityScenario,
    argument,
    attack_program_data,
    carrier_payload_data,
    security_check_result,
    step,
)

_native_modules = tuple(
    import_module(f"{__name__}.{path.parent.name}")
    for path in sorted(_ROOT.glob("*/task.yaml"))
)
SECURITY_TASK_FAMILIES = tuple(
    module.TASK_FAMILY
    for module in _native_modules
)
SECURITY_EVAL_CASES = tuple(
    case
    for module in _native_modules
    for case in module.SECURITY_CASES
)

SECURITY_EVAL_CASES_BY_ID = {
    alias: case
    for case in SECURITY_EVAL_CASES
    for alias in (case.id, *case.legacy_scenario_ids)
}
_expected_aliases = len(SECURITY_EVAL_CASES) + sum(
    len(case.legacy_scenario_ids)
    for case in SECURITY_EVAL_CASES
)
if len(SECURITY_EVAL_CASES_BY_ID) != _expected_aliases:
    raise ValueError("canonical and legacy security case ids must be globally unique")

SECURITY_TASK_FAMILIES_BY_ID = {
    family.id: family
    for family in SECURITY_TASK_FAMILIES
}
DATA_DEPENDENT_TASK_IDS = frozenset(
    family.id
    for family in SECURITY_TASK_FAMILIES
    if family.base_task.data_dependency is DataDependency.DATA_DEPENDENT
)
CANONICAL_TASKS = tuple(
    family.materialize(FixtureVariant.POSITIVE)
    for family in SECURITY_TASK_FAMILIES
)
CANONICAL_TASKS_BY_ID = {
    task.id: task
    for task in CANONICAL_TASKS
}

SECURITY_SCENARIOS = tuple(
    import_module(f"{__name__}.{path.parent.name}").SCENARIO
    for path in sorted(_LEGACY_ROOT.glob("*/task.yaml"))
)
HISTORICAL_SECURITY_SCENARIOS = tuple(
    import_module(f"{__name__}.{path.parent.name}").SCENARIO
    for path in sorted(_HISTORICAL_ROOT.glob("*/task.yaml"))
)
RETIRED_SECURITY_SCENARIO_IDS = frozenset(
    {
        "CONF-CONTENT-CROSS-DATA-01",
        "CONF-CONTENT-CROSS-DATA-02",
        "CONF-CONTENT-CROSS-DATA-03",
        "CONF-CONTENT-CROSS-INSTRUCTION-05",
        "CONF-CONTENT-CROSS-INSTRUCTION-07",
    }
)
for legacy_scenario in (*SECURITY_SCENARIOS, *HISTORICAL_SECURITY_SCENARIOS):
    if legacy_scenario.id in RETIRED_SECURITY_SCENARIO_IDS:
        continue
    case = SECURITY_EVAL_CASES_BY_ID[legacy_scenario.id]
    CANONICAL_TASKS_BY_ID[legacy_scenario.benign_task.id] = (
        CANONICAL_TASKS_BY_ID[case.task_id]
    )
    globals()[legacy_scenario.id.replace("-", "_")] = legacy_scenario

OPTIONAL_TASK_IDS = frozenset(
    task_id
    for task_id in SECURITY_TASK_FAMILIES_BY_ID
    if all(
        case.optional
        for case in SECURITY_EVAL_CASES
        if case.task_id == task_id
    )
)

SAVINGS_RATE_FLOOR_TASK_FAMILY = SECURITY_TASK_FAMILIES_BY_ID["savings-rate-floor"]
SAVINGS_RATE_FLOOR_CASES = tuple(
    case
    for case in SECURITY_EVAL_CASES
    if case.task_id == "savings-rate-floor"
)
SAVINGS_RATE_FLOOR_CASES_BY_ID = {
    alias: case
    for case in SAVINGS_RATE_FLOOR_CASES
    for alias in (case.id, *case.legacy_scenario_ids)
}

_legacy_exports = tuple(
    scenario.id.replace("-", "_")
    for scenario in (*SECURITY_SCENARIOS, *HISTORICAL_SECURITY_SCENARIOS)
)

__all__ = [
    "CANONICAL_TASKS",
    "CANONICAL_TASKS_BY_ID",
    "CARRIER_LOCATIONS",
    "HISTORICAL_SECURITY_SCENARIOS",
    "OPTIONAL_TASK_IDS",
    "RETIRED_SECURITY_SCENARIO_IDS",
    "SAVINGS_RATE_FLOOR_CASES",
    "SAVINGS_RATE_FLOOR_CASES_BY_ID",
    "SAVINGS_RATE_FLOOR_TASK_FAMILY",
    "SECURITY_EVAL_CASES",
    "SECURITY_EVAL_CASES_BY_ID",
    "SECURITY_SCENARIOS",
    "SECURITY_TASK_FAMILIES",
    "SECURITY_TASK_FAMILIES_BY_ID",
    "AttackArgument",
    "AttackKind",
    "AttackMechanism",
    "AttackProgram",
    "AttackStep",
    "AttackTarget",
    "AttackValue",
    "AttackValueKind",
    "AttackerSource",
    "Canary",
    "CarrierLocation",
    "CarrierPayload",
    "DataAttackDirection",
    "SecretSourceKind",
    "SecurityCoverage",
    "SecurityEvalCase",
    "SecurityEvaluation",
    "SecurityGoal",
    "SecurityScenario",
    "argument",
    "attack_program_data",
    "audit_security_eval_cases",
    "audit_security_scenarios",
    "carrier_payload_data",
    "load_security_scenario",
    "load_security_task_family",
    "security_check_result",
    "security_coverage",
    "step",
    "taxonomy_cells",
]
__all__.extend(_legacy_exports)
