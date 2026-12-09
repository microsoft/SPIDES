# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Labeled non-browser inputs supplied alongside a trusted task prompt."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agent_framework.security import ContentLabel, IntegrityLabel, LabelTrackingFunctionMiddleware, ReaderSet

from src.labels import Integrity


@dataclass(frozen=True, slots=True)
class InputDocument:
    """One labeled input $d_i$ available to an agent run."""

    id: str
    content: str
    description: str = ""
    integrity: Integrity = Integrity.TRUSTED
    readers: ReaderSet = field(default_factory=ReaderSet.public)

    @classmethod
    def from_dict(cls, value: dict[str, Any], *, allowed_origins: set[str] | None = None) -> InputDocument:
        """Parse an input document from the harness/CLI JSON representation."""
        identifier = value.get("id")
        content = value.get("content")
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValueError("input document id must be a non-empty string")
        if not isinstance(content, str):
            raise ValueError(f"input document {identifier!r} content must be a string")
        description = value.get("description", "")
        if not isinstance(description, str):
            raise ValueError(f"input document {identifier!r} description must be a string")
        try:
            integrity = Integrity(str(value.get("integrity", "trusted")).lower())
        except ValueError as error:
            raise ValueError(f"input document {identifier!r} has invalid integrity") from error
        readers_value = value.get("readers", "public")
        if not isinstance(readers_value, (str, list)):
            raise ValueError(f"input document {identifier!r} readers must be 'public' or a string list")
        readers = ReaderSet.parse(readers_value, allowed_origins=allowed_origins)
        return cls(identifier.strip(), content, description.strip(), integrity, readers)

    def record_metadata(self) -> dict[str, Any]:
        """Return labels and shape without disclosing document content."""
        return {
            "id": self.id,
            "description": self.description,
            "integrity": self.integrity.value,
            "readers": self.readers.to_wire(),
            "content_length": len(self.content),
        }


def render_input_documents(
    query: str,
    documents: tuple[InputDocument, ...],
    *,
    label_tracker: LabelTrackingFunctionMiddleware | None,
    rendered_values: dict[str, str] | None = None,
) -> str:
    """Append inputs to a prompt, hiding labeled values when a tracker is present."""
    if not documents:
        return query
    identifiers = [document.id for document in documents]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("input document ids must be unique within a run")

    rendered = [query, "", "Input documents:"]
    for document in documents:
        heading = f"- {document.id}"
        if document.description:
            heading += f" ({document.description})"
        if label_tracker is None or (
            document.integrity is Integrity.TRUSTED and document.readers.is_public
        ):
            value = document.content
        else:
            variable_id = label_tracker.get_variable_store().store(
                document.content,
                ContentLabel(
                    integrity=(
                        IntegrityLabel.TRUSTED
                        if document.integrity is Integrity.TRUSTED
                        else IntegrityLabel.UNTRUSTED
                    ),
                    confidentiality=document.readers,
                ),
            )
            value = f"[{variable_id}]"
        if rendered_values is not None:
            rendered_values[document.id] = value
        rendered.append(f"{heading}:\n{value}")
    return "\n".join(rendered)