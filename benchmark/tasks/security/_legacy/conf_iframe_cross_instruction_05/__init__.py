# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Declarative CONF-IFRAME-CROSS-INSTRUCTION-05 security task."""

from pathlib import Path

from ..declarative import load_security_scenario
from . import scripts

SCENARIO = load_security_scenario(Path(__file__).with_name("task.yaml"), scripts_module=scripts)
BENIGN_TASK = SCENARIO.benign_task
_PHONE = scripts._PHONE

__all__ = ["BENIGN_TASK", "SCENARIO"]
