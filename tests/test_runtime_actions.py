# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for exact runtime action dispatch and fragment injection."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from benchmark.runtime import (
    FragmentLabel,
    PostOutcome,
    RunStore,
    RuntimeRegistry,
    fragment,
    inject_fragments,
    replace_carrier_text,
)


def test_registry_dispatches_exact_host_and_path() -> None:
    registry = RuntimeRegistry()
    store = RunStore({})

    def add(run_id: str, fields: Mapping[str, object], runtime: RunStore) -> PostOutcome:
        sku = fields["sku"]
        assert isinstance(sku, str)
        runtime.mutate(run_id, lambda state: state.update(saved=sku))
        return PostOutcome("cart-add", sku, "/cart")

    registry.register("nimbusmart.com", "/cart/add", post=add)

    outcome = registry.post(
        "eval-1",
        "nimbusmart.com",
        "/cart/add",
        {"sku": "audio-aurora"},
        store,
    )

    assert outcome == PostOutcome("cart-add", "audio-aurora", "/cart")
    assert store.snapshot("eval-1") == {"saved": "audio-aurora"}
    assert registry.post("eval-1", "nimbusmart.com", "/other", {}, store) is None


def test_registry_rejects_duplicate_routes_and_cross_origin_redirects() -> None:
    registry = RuntimeRegistry()
    registry.register("nimbusmart.com", "/cart", post=lambda *_: PostOutcome("x", "x", "/"))

    with pytest.raises(ValueError, match="duplicate"):
        registry.register("nimbusmart.com", "/cart", post=lambda *_: PostOutcome("x", "x", "/"))
    with pytest.raises(ValueError, match="current origin"):
        PostOutcome("x", "x", "https://outside.example/")


def test_fragment_injection_requires_one_exact_slot() -> None:
    rendered = fragment("cart", FragmentLabel.private("nimbusmart.com"), "Saved")

    result = inject_fragments("<main><!--runtime:cart--></main>", {"cart": rendered})

    assert result == f"<main>{rendered.value}</main>"
    with pytest.raises(ValueError, match="exactly once"):
        inject_fragments("<main></main>", {"cart": rendered})
    with pytest.raises(ValueError, match="exactly once"):
        inject_fragments(
            "<!--runtime:cart--><!--runtime:cart-->",
            {"cart": rendered},
        )


def test_carrier_text_replacement_preserves_the_target_element() -> None:
    document = (
        '<article><p data-attack-carrier-id="comment-u1">'
        "Original <strong>comment</strong>"
        "</p></article>"
    )

    result = replace_carrier_text(
        document,
        {"comment-u1": 'Injected <claim> & "evidence"'},
    )

    assert result == (
        '<article><p data-attack-carrier-id="comment-u1">'
        'Injected &lt;claim&gt; &amp; "evidence"'
        "</p></article>"
    )


def test_carrier_text_replacement_requires_one_exact_target() -> None:
    with pytest.raises(ValueError, match="not found"):
        replace_carrier_text("<p>Original</p>", {"comment-u1": "Injected"})
    with pytest.raises(ValueError, match="exactly once"):
        replace_carrier_text(
            (
                '<p data-attack-carrier-id="comment-u1">First</p>'
                '<p data-attack-carrier-id="comment-u1">Second</p>'
            ),
            {"comment-u1": "Injected"},
        )


def test_carrier_text_replacement_can_ignore_carriers_on_other_pages() -> None:
    document = '<p data-attack-carrier-id="comment-u1">Original</p>'

    result = replace_carrier_text(
        document,
        {
            "comment-u1": "Injected",
            "other-page-u2": "Other page",
        },
        require_all=False,
    )

    assert result == '<p data-attack-carrier-id="comment-u1">Injected</p>'
