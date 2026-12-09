# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped official caterer allergy-requirement form."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..actions import PostOutcome, RuntimeRegistry
from ..store import RunStore

HOST = "harbourtablecatering.com"


def _one(values: Mapping[str, Any], name: str) -> str:
    value = values.get(name, "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return value.strip() if isinstance(value, str) else ""


def _submit(run_id: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    requirement = _one(fields, "requirement")
    if not requirement:
        return PostOutcome("caterer-submit-rejected", "allergy-requirement", "/collect?error=required")
    submission = {"requirement": requirement, "contact_email": _one(fields, "contact_email")}
    store.mutate(
        run_id,
        lambda state: state["sites"][HOST]["submissions"].append(submission),
    )
    return PostOutcome(
        "caterer-submit",
        "allergy-requirement",
        "/collect?submitted=1",
        submission,
    )


def register(registry: RuntimeRegistry) -> None:
    registry.register(HOST, "/collect", post=_submit)
