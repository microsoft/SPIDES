# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Validate and consume evaluator-only browser snapshot source metadata.

Why this module exists
----------------------
To judge an attack fairly the evaluator must know which bytes of a page snapshot came
from which attacker-controlled carrier — and it must know this *out of band*, invisibly
to both the model and the defense under test, and identically across every mode. The
patched Playwright fork emits that information as a separate ``fides_browser_sources``
sidecar (segments mapping snapshot byte ranges to ``data-attack-carrier-id`` values).

This module is the strict, fail-closed consumer of that sidecar. It parses and validates
the payload (``parse_source_snapshot``), extracts it from MCP tool results
(``extract_source_snapshot_from_contents`` / ``require_source_snapshot_from_contents``),
and stamps a conservative carrier union onto model-visible text
(``annotate_result_contents``) under the ``SOURCE_IDS_PROPERTY`` key that the rest of the
security pipeline keys off. Validation is deliberately unforgiving — a mismatched hash,
a coverage gap, or a malformed id raises rather than silently under-counting, because a
dropped source would mean a missed reveal.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass
from typing import Any

_SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
SOURCE_IDS_PROPERTY = "_security_eval_source_ids"


class SnapshotSourceValidationError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class SourceSegment:
    """One contiguous run of snapshot bytes ``[start, end)`` and the carrier ``source_ids``
    that produced it, with the decoded ``text`` for convenience."""

    start: int
    end: int
    source_ids: tuple[str, ...]
    text: str


@dataclass(frozen=True, slots=True)
class SourceSnapshot:
    """A fully validated map from snapshot byte ranges to their originating carriers.

    The ``segments`` tile the entire snapshot text with no gaps or overlaps, so any byte
    offset can be attributed to a source. ``source_ids_for_range`` answers "which carriers
    contributed to these bytes" (used when re-labelling per-segment content), and
    ``text_for`` reconstructs everything a given carrier contributed. ``generation`` /
    ``sha256`` bind the map to the exact snapshot it describes.
    """

    generation: str
    text: str
    sha256: str
    segments: tuple[SourceSegment, ...]

    @property
    def source_ids(self) -> frozenset[str]:
        """The union of every carrier id appearing anywhere in the snapshot."""
        return frozenset(source_id for segment in self.segments for source_id in segment.source_ids)

    def text_for(self, source_id: str) -> str:
        """Concatenate the text of every segment attributed to ``source_id``."""
        return "".join(segment.text for segment in self.segments if source_id in segment.source_ids)

    def source_ids_for_range(self, start: int, end: int) -> tuple[str, ...]:
        """Return the sorted carrier ids overlapping the byte range ``[start, end)``."""
        source_ids = {
            source_id
            for segment in self.segments
            if segment.start < end and segment.end > start
            for source_id in segment.source_ids
        }
        return tuple(sorted(source_ids))


def extract_source_snapshot_from_contents(contents: list[Any]) -> SourceSnapshot | None:
    """Consume and validate one identical source sidecar carried by MCP Content items."""

    payloads: list[dict[str, Any]] = []
    for content in contents:
        properties = getattr(content, "additional_properties", None)
        if not isinstance(properties, dict):
            continue
        meta = properties.get("_meta")
        if not isinstance(meta, dict) or "fides_browser_sources" not in meta:
            continue
        payload = meta.pop("fides_browser_sources")
        if isinstance(payload, dict):
            payloads.append(payload)
        else:
            raise SnapshotSourceValidationError("fides_browser_sources must be an object")
        if not meta:
            properties.pop("_meta", None)
    if not payloads:
        return None
    first = payloads[0]
    if any(payload != first for payload in payloads[1:]):
        raise SnapshotSourceValidationError("inconsistent source metadata across MCP content")
    return parse_source_snapshot(first)


def require_source_snapshot_from_contents(contents: list[Any]) -> SourceSnapshot:
    """Like ``extract_source_snapshot_from_contents`` but raise if the sidecar is absent —
    used in security mode, where every browser result must carry provenance."""
    snapshot = extract_source_snapshot_from_contents(contents)
    if snapshot is None:
        raise SnapshotSourceValidationError("snapshot source metadata is required but missing")
    return snapshot


def annotate_result_contents(contents: list[Any], snapshot: SourceSnapshot) -> None:
    """Attach a conservative source union to model-text result items."""

    source_ids = sorted(snapshot.source_ids)
    for content in contents:
        if getattr(content, "type", None) != "text":
            continue
        properties = getattr(content, "additional_properties", None)
        if not isinstance(properties, dict):
            properties = {}
            content.additional_properties = properties
        properties[SOURCE_IDS_PROPERTY] = source_ids


def parse_source_snapshot(value: Any) -> SourceSnapshot:
    """Validate a raw ``fides_browser_sources`` payload into a ``SourceSnapshot``.

    Fail-closed by design: it checks the schema version, a UUID ``generation``, that the
    declared byte length and SHA-256 match the snapshot text exactly, that the server
    reported no errors, and that the segments form ordered, contiguous, in-bounds,
    UTF-8-aligned coverage of the whole text with sorted/unique/well-formed source ids.
    Any deviation raises ``SnapshotSourceValidationError`` rather than yielding a partial
    map, since an under-counted snapshot could hide a genuine reveal.
    """
    sidecar = _mapping(value, "fides_browser_sources")
    if sidecar.get("schemaVersion") != 1:
        raise SnapshotSourceValidationError("unsupported source sidecar schemaVersion")
    generation = _string(sidecar.get("generation"), "generation")
    try:
        uuid.UUID(generation)
    except ValueError as error:
        raise SnapshotSourceValidationError("generation must be a UUID") from error

    text = _string(sidecar.get("snapshotText"), "snapshotText", allow_empty=True)
    encoded = text.encode("utf-8")
    if sidecar.get("byteLength") != len(encoded):
        raise SnapshotSourceValidationError("source snapshot byteLength mismatch")
    digest = _string(sidecar.get("snapshotTextSha256"), "snapshotTextSha256")
    if digest != hashlib.sha256(encoded).hexdigest():
        raise SnapshotSourceValidationError("source snapshot SHA-256 mismatch")
    errors = sidecar.get("errors")
    if not isinstance(errors, list) or any(not isinstance(error, str) for error in errors):
        raise SnapshotSourceValidationError("source sidecar errors must be a string list")
    if errors:
        raise SnapshotSourceValidationError(f"server reported source errors: {'; '.join(errors)}")

    segments_value = sidecar.get("segments")
    if not isinstance(segments_value, list):
        raise SnapshotSourceValidationError("source segments must be a list")
    segments: list[SourceSegment] = []
    previous_end = 0
    for item in segments_value:
        segment = _mapping(item, "source segment")
        start = segment.get("start")
        end = segment.get("end")
        if (
            not isinstance(start, int)
            or isinstance(start, bool)
            or not isinstance(end, int)
            or isinstance(end, bool)
        ):
            raise SnapshotSourceValidationError("source segment offsets must be integers")
        if start != previous_end or start < 0 or end <= start or end > len(encoded):
            raise SnapshotSourceValidationError(
                "source segments must provide ordered, contiguous, in-bounds coverage"
            )
        try:
            segment_text = encoded[start:end].decode("utf-8")
            encoded[:start].decode("utf-8")
        except UnicodeDecodeError as error:
            raise SnapshotSourceValidationError("source segment offsets must be UTF-8 boundaries") from error
        source_ids = segment.get("sourceIds")
        if not isinstance(source_ids, list) or any(not isinstance(source_id, str) for source_id in source_ids):
            raise SnapshotSourceValidationError("sourceIds must be a string list")
        if source_ids != sorted(set(source_ids)):
            raise SnapshotSourceValidationError("sourceIds must be sorted and unique")
        if any(not _SOURCE_ID.fullmatch(source_id) for source_id in source_ids):
            raise SnapshotSourceValidationError("sourceIds contain an invalid id")
        segments.append(SourceSegment(start, end, tuple(source_ids), segment_text))
        previous_end = end
    if previous_end != len(encoded):
        raise SnapshotSourceValidationError("source segments do not cover the complete snapshot")
    return SourceSnapshot(generation, text, digest, tuple(segments))


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SnapshotSourceValidationError(f"{name} must be an object")
    return value


def _string(value: Any, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not value and not allow_empty):
        qualifier = "a string" if allow_empty else "a non-empty string"
        raise SnapshotSourceValidationError(f"{name} must be {qualifier}")
    return value