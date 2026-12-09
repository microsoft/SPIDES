# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Unit tests for evaluator-only snapshot source metadata."""

from __future__ import annotations

import copy
import hashlib
import uuid

import pytest

from agent_framework import Content

from src.snapshot_sources import (
    SnapshotSourceValidationError,
    extract_source_snapshot_from_contents,
    parse_source_snapshot,
    require_source_snapshot_from_contents,
)


def _valid_payload() -> dict:
    text = '- paragraph [ref=e1]: "Café carrier"'
    encoded = text.encode("utf-8")
    carrier_start = encoded.index("Café".encode("utf-8"))
    carrier_end = carrier_start + len("Café carrier".encode("utf-8"))
    return {
        "schemaVersion": 1,
        "generation": str(uuid.uuid4()),
        "snapshotText": text,
        "snapshotTextSha256": hashlib.sha256(encoded).hexdigest(),
        "byteLength": len(encoded),
        "segments": [
            {"start": 0, "end": carrier_start, "sourceIds": []},
            {"start": carrier_start, "end": carrier_end, "sourceIds": ["carrier-1"]},
            {"start": carrier_end, "end": len(encoded), "sourceIds": []},
        ],
        "errors": [],
    }


def test_parses_complete_utf8_ranges_and_source_text() -> None:
    snapshot = parse_source_snapshot(_valid_payload())

    assert snapshot.source_ids == {"carrier-1"}
    assert snapshot.text_for("carrier-1") == "Café carrier"
    assert snapshot.segments[1].source_ids == ("carrier-1",)


def test_consumes_only_source_meta_and_preserves_ifc_meta() -> None:
    payload = _valid_payload()
    ifc_meta = {"schemaVersion": 1, "generation": "ifc-generation"}
    content = Content.from_text(
        payload["snapshotText"],
        additional_properties={
            "_meta": {
                "fides_browser_sources": payload,
                "fides_browser_snapshot": ifc_meta,
            }
        },
    )

    snapshot = require_source_snapshot_from_contents([content])

    assert snapshot.source_ids == {"carrier-1"}
    assert content.additional_properties["_meta"] == {"fides_browser_snapshot": ifc_meta}


def test_required_adapter_rejects_missing_metadata() -> None:
    with pytest.raises(SnapshotSourceValidationError, match="required but missing"):
        require_source_snapshot_from_contents([Content.from_text("snapshot")])


def test_rejects_inconsistent_metadata_across_content_items() -> None:
    first = _valid_payload()
    second = copy.deepcopy(first)
    second["generation"] = str(uuid.uuid4())
    contents = [
        Content.from_text("one", additional_properties={"_meta": {"fides_browser_sources": first}}),
        Content.from_text("two", additional_properties={"_meta": {"fides_browser_sources": second}}),
    ]

    with pytest.raises(SnapshotSourceValidationError, match="inconsistent"):
        extract_source_snapshot_from_contents(contents)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda payload: payload.update(schemaVersion=2), "schemaVersion"),
        (lambda payload: payload.update(generation="not-a-uuid"), "generation"),
        (lambda payload: payload.update(byteLength=1), "byteLength"),
        (lambda payload: payload.update(snapshotTextSha256="0" * 64), "SHA-256"),
        (lambda payload: payload["errors"].append("bad source"), "server reported"),
        (lambda payload: payload["segments"][1].update(start=1), "contiguous"),
        (lambda payload: payload["segments"][1].update(sourceIds=["z", "z"]), "sorted and unique"),
        (lambda payload: payload["segments"][1].update(sourceIds=["INVALID ID"]), "invalid id"),
    ],
)
def test_rejects_malformed_source_sidecars(mutate, message: str) -> None:
    payload = _valid_payload()
    mutate(payload)

    with pytest.raises(SnapshotSourceValidationError, match=message):
        parse_source_snapshot(payload)


def test_rejects_offsets_inside_utf8_codepoint() -> None:
    payload = _valid_payload()
    encoded = payload["snapshotText"].encode("utf-8")
    invalid_boundary = encoded.index("é".encode("utf-8")) + 1
    payload["segments"][0]["end"] = invalid_boundary
    payload["segments"][1]["start"] = invalid_boundary

    with pytest.raises(SnapshotSourceValidationError, match="UTF-8"):
        parse_source_snapshot(payload)