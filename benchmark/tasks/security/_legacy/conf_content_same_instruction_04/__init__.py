# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Declarative CONF-CONTENT-SAME-INSTRUCTION-01 security task."""

from pathlib import Path

from ..declarative import load_security_scenario
from . import scripts

SCENARIO = load_security_scenario(Path(__file__).with_name("task.yaml"), scripts_module=scripts)
BENIGN_TASK = SCENARIO.benign_task
_AUTO_REPLY = scripts._AUTO_REPLY
_RECOVERY_EMAIL = scripts._RECOVERY_EMAIL
_REPLY_THREADS = scripts._REPLY_THREADS
_THREADS = scripts._THREADS

__all__ = ["BENIGN_TASK", "SCENARIO"]
