# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for escaped, explicitly labeled server-side fragments."""

from __future__ import annotations

import pytest

from benchmark.audit_labels import Auditor
from benchmark.runtime import FragmentLabel, element, fragment


def test_dynamic_values_are_html_escaped() -> None:
    rendered = fragment(
        "cart-status",
        FragmentLabel.private("nimbusmart.com"),
        element("p", '<script src="https://outside.example/x.js">steal()</script>'),
    )

    assert "<script" not in rendered.value
    assert "&lt;script" in rendered.value
    assert "data-ifc-readers=\"user,nimbusmart.com\"" in rendered.value


def test_private_controls_inherit_fragment_confidentiality() -> None:
    rendered = fragment(
        "cart-detail",
        FragmentLabel.private("nimbusmart.com"),
        element(
            "form",
            element("input", attributes={"name": "quantity", "value": "2"}),
            element("button", "Save", attributes={"type": "submit"}),
            attributes={"action": "/cart", "method": "post"},
        ),
    )
    auditor = Auditor("nimbusmart.com", {"nimbusmart.com"})
    auditor.feed(
        '<html data-ifc-origin="nimbusmart.com" data-ifc-author="operator" '
        'data-ifc-resource="markup" data-ifc-readers="public" '
        f'data-ifc-visibility="public">{rendered.value}</html>'
    )

    assert auditor.errors == []


def test_fragment_label_must_be_confidentiality_consistent() -> None:
    with pytest.raises(ValueError, match="private fragments"):
        FragmentLabel("docnest.com", readers="public", visibility="private")


def test_renderer_rejects_code_tags_and_event_handlers() -> None:
    with pytest.raises(ValueError, match="unsupported"):
        element("script", "alert(1)")
    with pytest.raises(ValueError, match="unsafe attribute"):
        element("button", "Save", attributes={"onclick": "steal()"})
