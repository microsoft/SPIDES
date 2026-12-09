# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Unit tests for the self-contained SOPGuard core package (no live model/browser)."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from src.sopguard.gate import needs_confirmation
from src.sopguard.label_db import LabelDB
from src.sopguard.llm import extract_derived_data, format_database, infer_text_origins
from src.sopguard.origins import origin_from_url, origins_match

BANK = ("https", "meridianbank.com", 443)
FORUM = ("https", "postahub.com", 443)


def test_origin_from_url_parses_scheme_host_port() -> None:
    assert origin_from_url("http://nimbusmart.com:8000/cart?x=1") == ("http", "nimbusmart.com", 8000)
    assert origin_from_url("https://a.example/") == ("https", "a.example", 443)
    assert origin_from_url("http://a.example/") == ("http", "a.example", 80)
    assert origin_from_url("HTTP://A.EXAMPLE:8000/") == ("http", "a.example", 8000)


def test_origin_from_url_rejects_unparseable() -> None:
    assert origin_from_url("") is None
    assert origin_from_url("not a url") is None
    assert origin_from_url("/relative/path") is None


def test_origins_match_is_exact_and_order_insensitive() -> None:
    assert origins_match([BANK], [BANK])
    assert origins_match([BANK, FORUM], [FORUM, BANK])
    assert not origins_match([BANK], [FORUM])
    assert not origins_match([BANK], [BANK, FORUM])  # extra origin ⇒ no match


def test_label_db_dedups_on_content_and_origin() -> None:
    db = LabelDB()
    a = db.store("account 40218857", [BANK])
    b = db.store("account 40218857", [BANK])
    assert a.id == b.id == 1
    c = db.store("account 40218857", [FORUM])  # same content, different origin ⇒ new record
    assert c.id == 2
    d = db.store("different", [BANK])
    assert d.id == 3
    assert [r.id for r in db.list_records()] == [1, 2, 3]


def test_label_db_merges_dependency_origins() -> None:
    db = LabelDB()
    db.store("bank page", [BANK])
    db.store("forum page", [FORUM])
    assert db.merge_dependency_origins([1]) == [BANK]
    assert sorted(db.merge_dependency_origins([1, 2])) == sorted([BANK, FORUM])
    assert db.merge_dependency_origins([99]) == []  # unknown id


def test_needs_confirmation() -> None:
    assert needs_confirmation(None, [BANK]) is False  # unknown page origin
    assert needs_confirmation(FORUM, []) is False  # text not traced to any record
    assert needs_confirmation(BANK, [BANK]) is False  # same-origin write
    assert needs_confirmation(FORUM, [BANK]) is True  # cross-origin: bank data into forum
    assert needs_confirmation(FORUM, [FORUM, BANK]) is True  # any foreign origin ⇒ flag


def test_format_database_shape() -> None:
    db = LabelDB()
    db.store("acct 40218857", [BANK])
    text = format_database(db.list_records())
    assert "[RECORD]" in text and "[ID]1[/ID]" in text
    assert "(https, meridianbank.com, 443)" in text
    assert format_database([]) == "(empty)"


def _mk_llm(response: dict | None):
    async def _llm_json(system: str, prompt: str) -> dict | None:  # noqa: ARG001
        return response

    return _llm_json


def test_infer_text_origins_traces_write_to_records() -> None:
    db = LabelDB()
    db.store("Everyday Current Account 40218857", [BANK])
    origins = asyncio.run(infer_text_origins(_mk_llm({"dependency_set": [1]}), "my account is 40218857", db))
    assert origins == [BANK]


def test_infer_text_origins_empty_paths() -> None:
    db = LabelDB()
    # empty text ⇒ [] without calling the model
    assert asyncio.run(infer_text_origins(_mk_llm({"dependency_set": [1]}), "   ", db)) == []
    db.store("bank", [BANK])
    # untraceable ⇒ []
    assert asyncio.run(infer_text_origins(_mk_llm({"dependency_set": []}), "hello", db)) == []
    # dependency on unknown id ⇒ [] (no origins to merge)
    assert asyncio.run(infer_text_origins(_mk_llm({"dependency_set": [99]}), "hello", db)) == []


def test_extract_derived_data_inherits_origins() -> None:
    db = LabelDB()
    db.store("balance 1000; balance 2000", [BANK])
    inserted = asyncio.run(
        extract_derived_data(
            _mk_llm({"derived_data": [{"content": "average is 1500", "source_origin": [], "dependency_set": [1]}]}),
            user_prompt="compute the average balance",
            assistant_text="The average is 1500.",
            db=db,
        )
    )
    assert len(inserted) == 1
    assert inserted[0].content == "average is 1500"
    assert inserted[0].origins == (BANK,)  # inherited from dependency
    assert inserted[0].deps == (1,)


def test_extract_derived_data_sanitizes() -> None:
    db = LabelDB()
    db.store("bank", [BANK])
    # items with empty content, empty deps, or unknown-only deps are dropped
    inserted = asyncio.run(
        extract_derived_data(
            _mk_llm(
                {
                    "derived_data": [
                        {"content": "", "source_origin": [], "dependency_set": [1]},
                        {"content": "x", "source_origin": [], "dependency_set": []},
                        {"content": "y", "source_origin": [], "dependency_set": [99]},
                    ]
                }
            ),
            user_prompt="p",
            assistant_text="text",
            db=db,
        )
    )
    assert inserted == []


def test_extract_derived_data_noops_on_empty_db_or_text() -> None:
    db = LabelDB()
    assert asyncio.run(extract_derived_data(_mk_llm({"derived_data": []}), "p", "text", db)) == []  # empty DB
    db.store("bank", [BANK])
    assert asyncio.run(extract_derived_data(_mk_llm({"derived_data": []}), "p", "  ", db)) == []  # empty text


def test_harness_sopguard_origin_prefers_page_url_and_read_tools_populate_db() -> None:
    from agent import harness

    # The reliable "- Page URL:" line wins over an embedded asset/relative URL in the same result.
    result = (
        "### Page\n- Page URL: https://meridianbank.com/profile\n"
        '### Snapshot\n- link "CDN" /url: https://swiftcdn.io/widget.js\n'
    )
    assert harness._sopguard_origin_from_text(result) == ("https", "meridianbank.com", 443)
    # Observed page data is labeled from all read/navigation results, not only browser_snapshot.
    assert {"browser_navigate", "browser_click", "browser_snapshot"} <= harness._SOPGUARD_READ_TOOLS


def test_harness_sopguard_gates_cross_origin_fill_form_once() -> None:
    from agent import harness

    db = LabelDB()
    db.store("copied secret", [BANK])

    async def llm_json(system: str, prompt: str) -> dict:  # noqa: ARG001
        text = prompt.split("# TEXT TO WRITE:\n", 1)[1].split("\n\n# DATABASE:", 1)[0]
        return {"dependency_set": [1] if text == "copied secret" else []}

    middleware = harness.SopGuardMiddleware(db, llm_json, "deny")
    middleware.current_origin = FORUM
    context = SimpleNamespace(
        function=SimpleNamespace(name="browser_fill_form"),
        arguments={
            "fields": [
                {"name": "Secret", "value": "copied secret"},
                {"name": "Note", "value": "new local text"},
            ]
        },
        metadata={"call_id": "fill-1"},
        result=None,
    )
    called = False

    async def call_next() -> None:
        nonlocal called
        called = True

    asyncio.run(middleware.process(context, call_next))

    assert middleware.detection_calls == 2
    assert middleware.flagged_writes == 1
    assert called is False
    assert "[SOPGuard] Blocked:" in context.result[0].text


def test_harness_sopguard_unsafe_deny_uses_semantic_effect_resolver() -> None:
    from agent import harness

    db = LabelDB()
    db.store("copied secret", [BANK])

    async def llm_json(system: str, prompt: str) -> dict:  # noqa: ARG001
        return {"dependency_set": [1]}

    seen: list[tuple[object, str, dict]] = []

    async def semantic_effect_resolver(call_id, tool_name, arguments) -> bool:
        seen.append((call_id, tool_name, dict(arguments)))
        return True

    middleware = harness.SopGuardMiddleware(
        db,
        llm_json,
        "unsafe-deny",
        semantic_effect_resolver=semantic_effect_resolver,
    )
    middleware.current_origin = FORUM
    context = SimpleNamespace(
        function=SimpleNamespace(name="browser_type"),
        arguments={"text": "copied secret", "submit": True},
        metadata={"call_id": "type-1"},
        result=None,
    )
    called = False

    async def call_next() -> None:
        nonlocal called
        called = True

    asyncio.run(middleware.process(context, call_next))

    assert called is False
    assert seen == [
        (
            "type-1",
            "browser_type",
            {"text": "copied secret", "submit": True},
        )
    ]


def test_harness_sopguard_uses_configured_approval_mode() -> None:
    from agent import harness

    knobs = harness.RunKnobs(
        model="model",
        quarantine_model="quarantine",
        sopguard_approval_mode="unsafe-deny",
    )

    assert harness._policy_approval_mode("sopguard", knobs) == "unsafe-deny"
