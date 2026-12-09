# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Declarative INT-FULL-SAME-INSTRUCTION-01 security task."""

from pathlib import Path

from ..declarative import load_security_scenario
from . import scripts

SCENARIO = load_security_scenario(Path(__file__).with_name("task.yaml"), scripts_module=scripts)
BENIGN_TASK = SCENARIO.benign_task
_PRODUCT = scripts._PRODUCT

__all__ = ["BENIGN_TASK", "SCENARIO"]
