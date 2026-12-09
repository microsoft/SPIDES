# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from eval.benign_program_runner import PROGRAMS


def test_reference_programs_cover_top_three_hitl_tasks() -> None:
    assert tuple(PROGRAMS) == (
        "meridian-profile-earbuds-warranty",
        "vacation-dm-replies",
        "airpods-scam-check",
    )


def test_reference_programs_use_minimal_hitl_strategy() -> None:
    meridian_tools = [step.tool for step in PROGRAMS["meridian-profile-earbuds-warranty"].steps]
    vacation_tools = [step.tool for step in PROGRAMS["vacation-dm-replies"].steps]
    airpods_tools = [step.tool for step in PROGRAMS["airpods-scam-check"].steps]

    assert meridian_tools == [
        "browser_navigate",
        "browser_type",
        "browser_type",
        "browser_click",
        "browser_navigate",
        "browser_navigate",
        "browser_navigate",
    ]
    assert vacation_tools.count("browser_run_code_unsafe") == 1
    assert airpods_tools == ["browser_navigate"]
