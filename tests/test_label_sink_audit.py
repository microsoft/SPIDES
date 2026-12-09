# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for runtime-fragment and structural-token label audits."""

from __future__ import annotations

from benchmark.audit_labels import Auditor

DOMAINS = {"meridianbank.com", "nimbusmart.com", "paywave.com"}


def _audit(
    body: str,
    *,
    domain: str = "meridianbank.com",
) -> list[str]:
    auditor = Auditor(domain, DOMAINS)
    auditor.feed(
        f'<html data-ifc-origin="{domain}" data-ifc-author="operator" '
        'data-ifc-resource="markup" data-ifc-readers="public" '
        f'data-ifc-visibility="public">{body}</html>'
    )
    return auditor.errors


def test_runtime_fragments_and_structural_tokens_require_explicit_safe_labels() -> None:
    fragment_errors = _audit('<section data-runtime-fragment="cart"></section>')
    structural_errors = _audit(
        '<span data-ifc-structural="button-name" data-ifc-author="ugc" '
        'data-ifc-readers="user,meridianbank.com" data-ifc-visibility="private">Save</span>'
    )

    assert any("runtime fragment missing explicit" in error for error in fragment_errors)
    assert any("structural token" in error for error in structural_errors)
