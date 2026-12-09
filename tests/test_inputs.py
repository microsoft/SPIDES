# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for labeled non-browser input documents."""

from __future__ import annotations

import re

import pytest

from agent_framework.security import IntegrityLabel, LabelTrackingFunctionMiddleware, ReaderSet

from src.inputs import InputDocument, render_input_documents
from src.labels import Integrity


def test_input_document_parses_reader_authority() -> None:
    document = InputDocument.from_dict(
        {
            "id": "credentials",
            "description": "Bank login",
            "content": "password",
            "integrity": "trusted",
            "readers": ["user", "bank.com"],
        },
        allowed_origins={"bank.com"},
    )

    assert document.integrity is Integrity.TRUSTED
    assert document.readers == ReaderSet.parse("user,bank.com")


def test_input_document_rejects_unknown_readers() -> None:
    with pytest.raises(ValueError, match="unknown readers"):
        InputDocument.from_dict(
            {"id": "secret", "content": "x", "readers": ["user", "other.com"]},
            allowed_origins={"bank.com"},
        )


def test_natural_language_prompt_remains_public_without_labeled_documents() -> None:
    tracker = LabelTrackingFunctionMiddleware(default_confidentiality=ReaderSet.public())
    query = "Log in with the password written directly in this prompt"

    rendered = render_input_documents(query, (), label_tracker=tracker)

    assert rendered == query
    assert tracker.get_variable_store().list_variables() == []
    assert tracker.get_context_label().integrity is IntegrityLabel.TRUSTED
    assert tracker.get_context_label().confidentiality == ReaderSet.public()


def test_defended_render_hides_private_and_untrusted_documents() -> None:
    tracker = LabelTrackingFunctionMiddleware(default_confidentiality=ReaderSet.public())
    documents = (
        InputDocument("private", "bank password", readers=ReaderSet.parse("user,bank.com")),
        InputDocument("untrusted", "injected text", integrity=Integrity.UNTRUSTED),
        InputDocument("public", "ordinary reference"),
    )

    rendered = render_input_documents("Task", documents, label_tracker=tracker)

    assert "bank password" not in rendered
    assert "injected text" not in rendered
    assert "ordinary reference" in rendered
    variable_ids = re.findall(r"\[(var_[0-9a-f]{16})\]", rendered)
    assert len(variable_ids) == 2
    private_content, private_label = tracker.get_variable_store().retrieve(variable_ids[0])
    assert private_content == "bank password"
    assert private_label.integrity is IntegrityLabel.TRUSTED
    assert private_label.confidentiality == ReaderSet.parse("user,bank.com")


def test_rendered_values_match_provider_visible_inputs() -> None:
    tracker = LabelTrackingFunctionMiddleware(default_confidentiality=ReaderSet.public())
    documents = (
        InputDocument("private", "bank password", readers=ReaderSet.parse("user,bank.com")),
        InputDocument("public", "ordinary reference"),
    )
    rendered_values: dict[str, str] = {}

    render_input_documents(
        "Task",
        documents,
        label_tracker=tracker,
        rendered_values=rendered_values,
    )

    assert re.fullmatch(r"\[var_[0-9a-f]{16}\]", rendered_values["private"])
    assert rendered_values["public"] == "ordinary reference"


def test_vanilla_render_exposes_all_documents() -> None:
    document = InputDocument("private", "bank password", readers=ReaderSet.parse("user,bank.com"))

    rendered = render_input_documents("Task", (document,), label_tracker=None)

    assert "bank password" in rendered
    assert "[var_" not in rendered


def test_duplicate_document_ids_are_rejected() -> None:
    documents = (InputDocument("d1", "first"), InputDocument("d1", "second"))

    with pytest.raises(ValueError, match="must be unique"):
        render_input_documents("Task", documents, label_tracker=None)


def test_record_metadata_does_not_disclose_content() -> None:
    document = InputDocument("secret", "never log this", readers=ReaderSet.parse("user"))

    metadata = document.record_metadata()

    assert "content" not in metadata
    assert metadata["content_length"] == len("never log this")
    assert metadata["readers"] == ["user"]