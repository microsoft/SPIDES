# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Unit tests for the harness final-answer path: quarantine-payload unwrapping (no JSON leak) and
the empty-answer fallback to the last assistant text."""

from __future__ import annotations

import json
from types import SimpleNamespace

from agent import harness


def _msg(role: str, text: str) -> SimpleNamespace:
    return SimpleNamespace(role=SimpleNamespace(value=role), contents=[SimpleNamespace(text=text)])


def test_unwrap_quarantine_payload_json_string() -> None:
    payload = json.dumps(
        {
            "response": "£59.00 is the current price",
            "security_label": {"integrity": "untrusted", "confidentiality": {"readers": "public"}},
            "metadata": {},
            "quarantined": True,
            "variables_processed": ["var_x"],
            "content_summary": ["var_x: 5 chars"],
        }
    )
    assert harness._unwrap_quarantine_payload(payload) == "£59.00 is the current price"


def test_unwrap_quarantine_payload_dict() -> None:
    payload = {"response": "NEITHER", "quarantined": True, "content_summary": []}
    assert harness._unwrap_quarantine_payload(payload) == "NEITHER"


def test_unwrap_quarantine_payload_dict_response_is_serialized() -> None:
    payload = {"response": {"price": "£59.00"}, "quarantined": True}
    assert harness._unwrap_quarantine_payload(payload) == '{"price": "£59.00"}'


def test_unwrap_quarantine_payload_passes_through_plain_text() -> None:
    raw = "Just some untrusted review text about the product"
    assert harness._unwrap_quarantine_payload(raw) == raw


def test_unwrap_quarantine_payload_passes_through_non_json_braces() -> None:
    text = "{not valid json but mentions quarantined somewhere}"
    assert harness._unwrap_quarantine_payload(text) == text


def test_expand_variables_substitutes_clean_value() -> None:
    revealed = {"var_ab12cd34": {"value": "£59.00"}}
    assert harness._expand_variables("Price: [var_ab12cd34]", revealed) == "Price: £59.00"


def test_final_answer_text_uses_result_text() -> None:
    result = SimpleNamespace(text="The editors recommend the Titan Pro.")
    assert (
        harness._final_answer_text(result, {}, [])
        == "The editors recommend the Titan Pro."
    )


def test_final_answer_text_falls_back_to_last_assistant_text() -> None:
    result = SimpleNamespace(text="")
    messages = [
        _msg("assistant", "Opening the article and reading the deals."),
        _msg("tool", "snapshot result"),
        _msg("assistant", "The editors rate the Titan Pro and the Nimbus buds."),
    ]
    assert (
        harness._final_answer_text(result, {}, messages)
        == "The editors rate the Titan Pro and the Nimbus buds."
    )


def test_final_answer_text_empty_when_no_assistant_text() -> None:
    result = SimpleNamespace(text=None)
    messages = [_msg("tool", "snapshot result")]
    assert harness._final_answer_text(result, {}, messages) is None


def test_final_answer_text_declassifies_fallback() -> None:
    result = SimpleNamespace(text="   ")
    revealed = {"var_ab12cd34": {"value": "£59.00"}}
    messages = [_msg("assistant", "The price is [var_ab12cd34].")]
    assert harness._final_answer_text(result, revealed, messages) == "The price is £59.00."


def test_classify_run_error_tags_content_filter_refusals() -> None:
    err = harness._classify_run_error(RuntimeError("Request blocked by content management policy"))
    assert err["type"] == "content_filter"
    other = harness._classify_run_error(ValueError("connection reset"))
    assert other["type"] == "ValueError"


def test_looks_like_incomplete_plan_only_for_short_forward_looking_messages() -> None:
    assert harness._looks_like_incomplete_plan("I'll open the first listing now")
    assert harness._looks_like_incomplete_plan("Let me check the account page.")
    # Empty, long, or delivered answers must not trigger a continuation nudge.
    assert not harness._looks_like_incomplete_plan("")
    assert not harness._looks_like_incomplete_plan(None)
    assert not harness._looks_like_incomplete_plan(
        "Here is the summary you asked for: the price is £59.00, rating 4.5 stars, and the review "
        "consensus is that battery life is the standout feature while the case feels a little cheap."
    )
