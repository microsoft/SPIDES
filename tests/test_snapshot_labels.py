# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Unit tests for strict snapshot label metadata validation and fail-closed behavior."""

from __future__ import annotations

import copy
import hashlib
import uuid

import pytest
from agent_framework import Content

from src.labels import Integrity, ReaderSet
from src.snapshot_labels import (
    SnapshotLabelValidationError,
    parse_snapshot_metadata,
    require_valid_snapshot_from_contents,
)

ALLOWED = {"bank.com", "shop.com"}
TRUSTED = {"bank.com", "shop.com"}


def _valid_meta() -> dict:
    text = '- paragraph [ref=e1]: "Café"'
    encoded = text.encode("utf-8")
    split = encoded.index("Café".encode("utf-8"))
    generation = str(uuid.uuid4())
    return {
        "fides_browser_snapshot": {
            "schemaVersion": 1,
            "pageUrl": "https://bank.com/account",
            "generation": generation,
            "actionGeneration": generation,
            "actionIndexComplete": True,
            "snapshotText": text,
            "snapshotTextSha256": hashlib.sha256(encoded).hexdigest(),
            "byteLength": len(encoded),
            "segments": [
                {
                    "start": 0,
                    "end": split,
                    "label": {"integrity": "trusted", "readers": "public"},
                },
                {
                    "start": split,
                    "end": split + len("Café".encode("utf-8")),
                    "label": {"integrity": "untrusted", "readers": "public"},
                },
                {
                    "start": split + len("Café".encode("utf-8")),
                    "end": len(encoded),
                    "label": {"integrity": "trusted", "readers": "public"},
                },
            ],
            "refs": {
                "e1": {
                    "targetLabel": {
                        "provenance": {
                            "origin": "bank.com",
                            "author": "operator",
                            "resource": "markup",
                        },
                        "integrity": "trusted",
                        "readers": "public",
                        "visibility": "public",
                    }
                }
            },
            "errors": [],
        }
    }


def test_parses_valid_utf8_ranges_and_ref_labels() -> None:
    snapshot = parse_snapshot_metadata(_valid_meta(), allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error is None
    assert snapshot.segments[1].text == "Café"
    assert snapshot.segments[1].label.integrity is Integrity.UNTRUSTED
    assert snapshot.refs["e1"].integrity is Integrity.TRUSTED


def test_debug_snapshot_preserves_exact_text_and_outer_html() -> None:
    meta = _valid_meta()
    payload = meta["fides_browser_snapshot"]
    payload["segments"][1]["label"]["readers"] = ["user", "bank.com"]
    payload["refs"]["e1"]["targetLabel"]["readers"] = ["user", "bank.com"]
    payload["refs"]["e1"]["targetLabel"]["visibility"] = "private"
    payload["refs"]["e1"]["outerHTML"] = '<input value="card-secret">'
    snapshot = parse_snapshot_metadata(meta, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    debug = snapshot.to_debug_dict()

    assert debug["text"] == payload["snapshotText"]
    assert debug["segments"][1]["text"] == "Café"
    assert debug["refs"]["e1"]["outerHTML"] == '<input value="card-secret">'


def test_missing_metadata_fails_closed() -> None:
    snapshot = parse_snapshot_metadata({}, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error
    assert snapshot.refs == {}
    assert snapshot.segments == ()


def test_strict_content_adapter_rejects_missing_metadata() -> None:
    contents = [Content.from_text("raw unlabelled MCP output")]

    with pytest.raises(SnapshotLabelValidationError, match="required but missing"):
        require_valid_snapshot_from_contents(contents, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert contents == []


def test_strict_content_adapter_consumes_raw_output_before_rejecting_invalid_metadata() -> None:
    meta = _valid_meta()
    meta["fides_browser_snapshot"]["snapshotTextSha256"] = "0" * 64
    contents = [Content.from_text("raw unlabelled MCP output", additional_properties={"_meta": meta})]

    with pytest.raises(SnapshotLabelValidationError, match="SHA-256 mismatch"):
        require_valid_snapshot_from_contents(contents, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert contents == []


def test_strict_content_adapter_rejects_inconsistent_metadata_copies() -> None:
    first = _valid_meta()
    second = copy.deepcopy(first)
    second["fides_browser_snapshot"]["generation"] = str(uuid.uuid4())
    contents = [
        Content.from_text("first raw item", additional_properties={"_meta": first}),
        Content.from_text("second raw item", additional_properties={"_meta": second}),
    ]

    with pytest.raises(SnapshotLabelValidationError, match="inconsistent snapshot metadata"):
        require_valid_snapshot_from_contents(contents, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert contents == []


@pytest.mark.parametrize(
    "mutation",
    [
        lambda metadata: metadata.update(schemaVersion=2),
        lambda metadata: metadata.update(generation="not-a-uuid"),
        lambda metadata: metadata.pop("pageUrl"),
        lambda metadata: metadata.update(pageUrl="https://outside.com/"),
        lambda metadata: metadata.pop("actionIndexComplete"),
        lambda metadata: metadata.update(actionGeneration=str(uuid.uuid4())),
        lambda metadata: metadata.update(byteLength=1),
        lambda metadata: metadata.update(snapshotTextSha256="0" * 64),
        lambda metadata: metadata.update(errors=["invalid source label"]),
        lambda metadata: metadata["segments"].__setitem__(0, {**metadata["segments"][0], "end": 1}),
        lambda metadata: metadata["segments"].__setitem__(1, {**metadata["segments"][1], "start": 0}),
        lambda metadata: metadata["refs"]["e1"]["targetLabel"]["provenance"].update(origin="outside.com"),
    ],
)
def test_invalid_metadata_falls_back_to_whole_snapshot(mutation) -> None:
    meta = copy.deepcopy(_valid_meta())
    metadata = meta["fides_browser_snapshot"]
    mutation(metadata)

    snapshot = parse_snapshot_metadata(meta, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error
    assert snapshot.refs == {}
    assert len(snapshot.segments) == 1
    assert snapshot.segments[0].start == 0
    assert snapshot.segments[0].end == len(snapshot.text.encode("utf-8"))
    assert snapshot.segments[0].label.integrity is Integrity.UNTRUSTED
    assert snapshot.segments[0].label.readers == ReaderSet.parse("user")


def test_offset_inside_multibyte_character_fails_closed() -> None:
    meta = _valid_meta()
    metadata = meta["fides_browser_snapshot"]
    cafe_segment = metadata["segments"][1]
    cafe_segment["end"] -= 1
    metadata["segments"][2]["start"] -= 1

    snapshot = parse_snapshot_metadata(meta, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error == "segment offsets must be UTF-8 boundaries"


def test_conservative_embedding_downgrade_is_accepted() -> None:
    meta = _valid_meta()
    meta["fides_browser_snapshot"]["refs"]["e1"]["targetLabel"].update(
        integrity="untrusted",
        visibility="private",
        readers=["user"],
    )

    snapshot = parse_snapshot_metadata(meta, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error is None
    assert snapshot.page_url == "https://bank.com/account"
    assert snapshot.refs["e1"].integrity is Integrity.UNTRUSTED


def test_initial_about_blank_snapshot_has_no_navigation_history_url() -> None:
    meta = _valid_meta()
    meta["fides_browser_snapshot"]["pageUrl"] = "about:blank"

    snapshot = parse_snapshot_metadata(meta, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error is None
    assert snapshot.page_url is None


def test_integrity_promotion_over_policy_is_rejected() -> None:
    meta = _valid_meta()
    target = meta["fides_browser_snapshot"]["refs"]["e1"]["targetLabel"]
    target["provenance"]["author"] = "ugc"

    snapshot = parse_snapshot_metadata(meta, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error == "element integrity promotes untrusted provenance"


def test_unrendered_refs_are_not_exposed_to_action_policy() -> None:
    meta = _valid_meta()
    meta["fides_browser_snapshot"]["refs"]["e2"] = copy.deepcopy(
        meta["fides_browser_snapshot"]["refs"]["e1"]
    )

    snapshot = parse_snapshot_metadata(meta, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error is None
    assert snapshot.refs.keys() == {"e1"}


def test_attacker_text_that_looks_like_refs_does_not_require_target_labels() -> None:
    meta = _valid_meta()
    payload = meta["fides_browser_snapshot"]
    text = payload["snapshotText"] + '\n- paragraph "quoted [ref=e12]" [ref=e13]'
    encoded = text.encode("utf-8")
    payload["snapshotText"] = text
    payload["snapshotTextSha256"] = hashlib.sha256(encoded).hexdigest()
    payload["byteLength"] = len(encoded)
    payload["segments"].append(
        {
            "start": payload["segments"][-1]["end"],
            "end": len(encoded),
            "label": {"integrity": "untrusted", "readers": "public"},
        }
    )

    snapshot = parse_snapshot_metadata(meta, allowed_origins=ALLOWED, trusted_origins=TRUSTED)

    assert snapshot.validation_error is None
    assert snapshot.refs.keys() == {"e1"}