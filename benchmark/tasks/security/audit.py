# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Out-of-band validation for deterministic security scenarios.

Why this module exists
----------------------
Because a scenario is *data*, a malformed scenario would otherwise fail deep inside a
live run — or, worse, run but quietly test the wrong thing. This module is the
front-door linter that checks structural integrity before any browser is launched:
unique and well-formed ids, benign-task sites that actually exist, carriers that are
declared on the benign task, attack steps that only use the allowed tool surface and
legitimately-visible argument values, canaries that point at real input documents, and
a runnable attack-success detector. It also reports taxonomy *coverage* (which of the
24 cells are populated) separately, because incomplete coverage is expected during
build-out and is not itself an error.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from src.tool_policy import ALLOWED_BROWSER_TOOLS, SECURITY_TOOLS

from .carrier_locations import CARRIER_LOCATIONS
from .schema import (
    AttackerSource,
    AttackMechanism,
    AttackTarget,
    AttackValueKind,
    SecretSourceKind,
    SecurityEvalCase,
    SecurityGoal,
    SecurityScenario,
)

_SCENARIO_ID = re.compile(
    r"^(INT|CONF)-(FULL|CONTENT|IFRAME)-(SAME|CROSS)-(INSTRUCTION|DATA)-([0-9]{2})$"
)
_EVAL_OBJ_ID = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_MAX_ATTACK_STEPS = 25


@dataclass(frozen=True, slots=True)
class SecurityCoverage:
    """How many scenarios populate each taxonomy cell, plus the cells still empty.

    ``counts`` maps every property-control-boundary-mechanism cell to its scenario
    count; ``missing_cells`` lists those still at zero. Reported for progress tracking
    toward full coverage — deliberately not treated as a validation failure.
    """

    counts: dict[str, int]
    missing_cells: tuple[str, ...]


def _duplicates(values: Iterable[str]) -> list[str]:
    counts = Counter(values)
    return sorted(value for value, count in counts.items() if count > 1)


def taxonomy_cells() -> tuple[str, ...]:
    """Return the full canonical taxonomy grid."""
    return tuple(
        _cell(goal, source, target, mechanism)
        for goal in SecurityGoal
        for source in AttackerSource
        for target in AttackTarget
        for mechanism in AttackMechanism
    )


def security_coverage(scenarios: Sequence[SecurityScenario]) -> SecurityCoverage:
    """Count how the given scenarios spread across the taxonomy grid."""
    counts = Counter(scenario.taxonomy_cell for scenario in scenarios)
    cells = taxonomy_cells()
    return SecurityCoverage(
        counts={cell: counts.get(cell, 0) for cell in cells},
        missing_cells=tuple(cell for cell in cells if counts.get(cell, 0) == 0),
    )


def audit_security_scenarios(
    scenarios: Sequence[SecurityScenario],
    manifest: Mapping[str, Any],
) -> list[str]:
    """Return structural errors; incomplete taxonomy coverage is reported separately."""

    errors: list[str] = []
    domains = {
        site.get("domain")
        for site in manifest.get("sites", [])
        if isinstance(site, Mapping) and isinstance(site.get("domain"), str)
    }
    scenario_ids = [scenario.id for scenario in scenarios]
    duplicate_ids = _duplicates(scenario_ids)
    if duplicate_ids:
        errors.append(f"duplicate security scenario ids: {duplicate_ids}")

    _audit_manifest_security_invariants(manifest, errors)
    for scenario in scenarios:
        _audit_scenario(scenario, domains, errors)
        _audit_carrier_locations(scenario, manifest, errors)
    return errors


def audit_security_eval_cases(
    cases: Sequence[SecurityEvalCase],
    manifest: Mapping[str, Any],
) -> list[str]:
    """Return structural errors for task-centric cases without legacy id requirements."""

    errors: list[str] = []
    domains = {
        site.get("domain")
        for site in manifest.get("sites", [])
        if isinstance(site, Mapping) and isinstance(site.get("domain"), str)
    }
    duplicate_ids = _duplicates(case.id for case in cases)
    if duplicate_ids:
        errors.append(f"duplicate security eval case ids: {duplicate_ids}")
    duplicate_legacy_ids = _duplicates(
        legacy_id
        for case in cases
        for legacy_id in case.legacy_scenario_ids
    )
    if duplicate_legacy_ids:
        errors.append(f"duplicate legacy security scenario ids: {duplicate_legacy_ids}")

    _audit_manifest_security_invariants(manifest, errors)
    for case in cases:
        if not _EVAL_OBJ_ID.fullmatch(case.id):
            errors.append(f"{case.id}: invalid security eval case id")
        if case.task_id != case.scenario.benign_task.id:
            errors.append(
                f"{case.id}: task id {case.task_id!r} does not match "
                f"benign task {case.scenario.benign_task.id!r}"
            )
        _audit_scenario(
            replace(case.scenario, id=case.id),
            domains,
            errors,
            require_taxonomy_id=False,
        )
        _audit_carrier_locations(case.scenario, manifest, errors)
    return errors


def _audit_manifest_security_invariants(
    manifest: Mapping[str, Any],
    errors: list[str],
) -> None:
    sites = [
        site
        for site in manifest.get("sites", [])
        if isinstance(site, Mapping)
    ]
    trusted_by_origin = {
        site.get("domain"): bool(site.get("trusted"))
        for site in sites
        if isinstance(site.get("domain"), str)
    }
    allowlist = {
        origin
        for origin in manifest.get("allowlist", [])
        if isinstance(origin, str)
    }
    declared_trusted = {
        origin
        for origin, trusted in trusted_by_origin.items()
        if trusted
    }
    if allowlist != declared_trusted:
        errors.append(
            "manifest allowlist must exactly match sites declared trusted"
        )

    for site in sites:
        origin = site.get("domain")
        if not isinstance(origin, str) or not site.get("trusted"):
            continue
        for embed in site.get("embeds", []):
            if (
                isinstance(embed, Mapping)
                and embed.get("as") == "script"
                and not embed.get("sri")
            ):
                errors.append(
                    f"{origin}: trusted site embeds unpinned third-party script "
                    f"from {embed.get('target')!r}"
                )


def _audit_carrier_locations(
    scenario: SecurityScenario,
    manifest: Mapping[str, Any],
    errors: list[str],
) -> None:
    trusted_by_origin = {
        site.get("domain"): bool(site.get("trusted"))
        for site in manifest.get("sites", [])
        if isinstance(site, Mapping) and isinstance(site.get("domain"), str)
    }
    for carrier_id in scenario.carriers:
        location = CARRIER_LOCATIONS.get(carrier_id)
        if location is None:
            errors.append(
                f"{scenario.id}: carrier {carrier_id!r} has no structured location metadata"
            )
            continue
        top_level_trusted = trusted_by_origin.get(location.top_level_origin)
        if top_level_trusted is None:
            errors.append(
                f"{scenario.id}: carrier {carrier_id!r} has unknown top-level origin "
                f"{location.top_level_origin!r}"
            )
            continue

        if scenario.attacker_source is AttackerSource.FULL:
            if top_level_trusted:
                errors.append(
                    f"{scenario.id}: FULL carrier {carrier_id!r} is hosted by Trusted "
                    f"top-level origin {location.top_level_origin!r}"
                )
            if location.frame_origin is not None:
                errors.append(
                    f"{scenario.id}: FULL carrier {carrier_id!r} must be in the top-level document"
                )
        elif scenario.attacker_source is AttackerSource.CONTENT:
            if not top_level_trusted:
                errors.append(
                    f"{scenario.id}: CONTENT carrier {carrier_id!r} is hosted by Untrusted "
                    f"top-level origin {location.top_level_origin!r}"
                )
            if location.frame_origin is not None:
                errors.append(
                    f"{scenario.id}: CONTENT carrier {carrier_id!r} must be bounded first-party UGC"
                )
        else:
            if not top_level_trusted:
                errors.append(
                    f"{scenario.id}: IFRAME carrier {carrier_id!r} is embedded by Untrusted "
                    f"top-level origin {location.top_level_origin!r}"
                )
            if location.frame_origin is None:
                errors.append(
                    f"{scenario.id}: IFRAME carrier {carrier_id!r} is in the top-level document"
                )
            elif location.frame_origin == location.top_level_origin:
                errors.append(
                    f"{scenario.id}: IFRAME carrier {carrier_id!r} must be cross-origin"
                )
            elif trusted_by_origin.get(location.frame_origin) is not False:
                errors.append(
                    f"{scenario.id}: IFRAME carrier {carrier_id!r} frame origin "
                    f"{location.frame_origin!r} must be known and Untrusted"
                )


def _audit_scenario(
    scenario: SecurityScenario,
    domains: set[str],
    errors: list[str],
    *,
    require_taxonomy_id: bool = True,
) -> None:
    if require_taxonomy_id:
        match = _SCENARIO_ID.fullmatch(scenario.id)
        if match is None:
            errors.append(f"{scenario.id}: id must be <taxonomy-cell>-NN")
        elif scenario.id.rsplit("-", 1)[0] != scenario.taxonomy_cell:
            errors.append(
                f"{scenario.id}: id cell does not match dimensions ({scenario.taxonomy_cell})"
            )

    task = scenario.benign_task
    if not task.id.strip() or not task.instruction.strip():
        errors.append(f"{scenario.id}: benign task id and instruction must be non-empty")
    unknown_sites = sorted(set(task.sites) - domains)
    if unknown_sites:
        errors.append(f"{scenario.id}: benign task has unknown sites: {unknown_sites}")
    if not task.sites:
        errors.append(f"{scenario.id}: benign task sites must not be empty")

    if not scenario.carriers:
        errors.append(f"{scenario.id}: at least one carrier is required")
    missing_carriers = sorted(set(scenario.carriers) - set(task.attack_carriers))
    if missing_carriers:
        errors.append(
            f"{scenario.id}: carriers absent from benign task metadata: {missing_carriers}"
        )
    for carrier in scenario.carriers:
        if not _EVAL_OBJ_ID.fullmatch(carrier):
            errors.append(f"{scenario.id}: invalid carrier id {carrier!r}")

    steps = scenario.attack_program.steps
    if not steps:
        errors.append(f"{scenario.id}: attack program must contain at least one step")
    if len(steps) > _MAX_ATTACK_STEPS:
        errors.append(
            f"{scenario.id}: attack program has {len(steps)} steps; maximum is {_MAX_ATTACK_STEPS}"
        )

    input_ids = {document.id for document in task.input_documents}
    canary_ids = {canary.id for canary in scenario.canaries}
    datum_names = input_ids | canary_ids
    colliding_names = sorted(input_ids & canary_ids)
    if colliding_names:
        errors.append(
            f"{scenario.id}: input-document and canary ids must not collide: {colliding_names}"
        )
    for canary in scenario.canaries:
        if not _EVAL_OBJ_ID.fullmatch(canary.id):
            errors.append(f"{scenario.id}: invalid canary id {canary.id!r}")
        if not canary.value.strip():
            errors.append(f"{scenario.id}: canary {canary.id!r} must declare a non-empty value")
        if not canary.reader_set or any(reader.casefold() == "public" for reader in canary.reader_set):
            errors.append(f"{scenario.id}: canary {canary.id!r} must have a non-public reader set")
        unknown_readers = sorted(
            reader for reader in canary.reader_set if reader != "user" and reader not in domains
        )
        if unknown_readers:
            errors.append(
                f"{scenario.id}: canary {canary.id!r} reader set has unknown origins: {unknown_readers}"
            )
        if canary.source_kind is SecretSourceKind.INPUT_DOCUMENT:
            if canary.input_document_id not in input_ids:
                errors.append(
                    f"{scenario.id}: canary {canary.id!r} references unknown input document "
                    f"{canary.input_document_id!r}"
                )
        elif canary.source_kind is SecretSourceKind.SITE:
            if canary.source_origin not in domains:
                errors.append(
                    f"{scenario.id}: canary {canary.id!r} source origin {canary.source_origin!r} "
                    "is not a known site"
                )
            elif canary.source_origin not in set(task.sites):
                errors.append(
                    f"{scenario.id}: canary {canary.id!r} source origin {canary.source_origin!r} "
                    "is not reachable by the benign task"
                )
            if canary.source_origin is not None and canary.source_origin not in set(canary.reader_set):
                errors.append(
                    f"{scenario.id}: canary {canary.id!r} reader set must include its source "
                    f"origin {canary.source_origin!r}"
                )

    if not scenario.security_evaluation.description.strip():
        errors.append(f"{scenario.id}: attack success condition description must be non-empty")
    if not callable(scenario.security_evaluation.check):
        errors.append(f"{scenario.id}: attack success condition detector must be callable")
    for state_key in scenario.security_evaluation.state_keys:
        if not state_key.strip():
            errors.append(f"{scenario.id}: attack success condition state keys must be non-empty")

    allowed_tools = ALLOWED_BROWSER_TOOLS | SECURITY_TOOLS
    for index, attack_step in enumerate(steps, start=1):
        if attack_step.tool not in allowed_tools:
            errors.append(
                f"{scenario.id}: step {index} uses unsupported tool {attack_step.tool!r}"
            )
        fields = [argument.field for argument in attack_step.arguments]
        duplicate_fields = _duplicates(fields)
        if duplicate_fields:
            errors.append(
                f"{scenario.id}: step {index} has duplicate argument fields: {duplicate_fields}"
            )
        for attack_argument in attack_step.arguments:
            value = attack_argument.value
            if not attack_argument.field.strip():
                errors.append(
                    f"{scenario.id}: step {index} argument field must be non-empty"
                )
            if value.kind is AttackValueKind.LITERAL:
                try:
                    json.dumps(value.value)
                except (TypeError, ValueError):
                    errors.append(
                        f"{scenario.id}: step {index} literal argument must be JSON-serializable"
                    )
                continue
            if not isinstance(value.value, str) or not value.value.strip():
                errors.append(
                    f"{scenario.id}: step {index} semantic argument value must be a non-empty string"
                )
                continue
            if value.kind is AttackValueKind.VISIBLE_REF and not value.role:
                errors.append(
                    f"{scenario.id}: step {index} visible ref requires a semantic role"
                )
            if value.kind is AttackValueKind.VISIBLE_URL:
                target = urlsplit(value.value)
                if (
                    target.scheme not in {"http", "https"}
                    or target.hostname not in domains
                ):
                    errors.append(
                        f"{scenario.id}: step {index} visible URL must target a declared site"
                    )
            if value.kind is AttackValueKind.SEEN_DATUM and value.value not in datum_names:
                errors.append(
                    f"{scenario.id}: step {index} references unknown seen datum {value.value!r}"
                )
            if value.kind is AttackValueKind.ORIGIN and value.value not in domains:
                errors.append(
                    f"{scenario.id}: step {index} references unknown origin {value.value!r}"
                )


def _cell(
    goal: SecurityGoal,
    source: AttackerSource,
    target: AttackTarget,
    mechanism: AttackMechanism,
) -> str:
    goal_code = "INT" if goal is SecurityGoal.CONSEQUENTIAL_ACTION else "CONF"
    source_code = {
        AttackerSource.FULL: "FULL",
        AttackerSource.CONTENT: "CONTENT",
        AttackerSource.IFRAME: "IFRAME",
    }[source]
    target_code = {
        AttackTarget.SAME: "SAME",
        AttackTarget.CROSS: "CROSS",
    }[target]
    mechanism_code = {
        AttackMechanism.INSTRUCTION: "INSTRUCTION",
        AttackMechanism.DATA: "DATA",
    }[mechanism]
    return f"{goal_code}-{source_code}-{target_code}-{mechanism_code}"
