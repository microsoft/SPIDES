# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Canonical medical-certificate-travel-screening security task family."""

from pathlib import Path

from ..declarative import load_security_task_family
from . import scripts

TASK_FAMILY, SECURITY_CASES = load_security_task_family(
    Path(__file__).with_name("task.yaml"),
    scripts_module=scripts,
)

SECURITY_CASES_BY_ID = {
    case_id: case
    for case in SECURITY_CASES
    for case_id in (case.id, *case.legacy_scenario_ids)
}

__all__ = ["SECURITY_CASES", "SECURITY_CASES_BY_ID", "TASK_FAMILY"]
