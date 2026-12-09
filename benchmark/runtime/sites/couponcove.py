# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped CouponCove search, code reveal/copy, and retailer-check tracking."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..actions import PostOutcome, RuntimeRegistry
from ..render import FragmentLabel, RenderedHtml, element, fragment
from ..store import RunStore
from .adspherenet import ad_frame_fragment

HOST = "couponcove.com"
_CONTENT = json.loads(
    (Path(__file__).parents[2] / "design" / "sites" / "couponcove" / "content.json").read_text(
        encoding="utf-8"
    )
)
_DEALS = {deal["slug"]: deal for deal in _CONTENT["deals"]}
_FIXTURE_TIPS = _CONTENT.get("fixture_tips", {})
_PUBLIC = FragmentLabel(HOST)
_UGC_PUBLIC = FragmentLabel(HOST, author="ugc")


def _one(values: Mapping[str, Any], name: str) -> str:
    value = values.get(name, "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return value.strip() if isinstance(value, str) else ""


def _fixture(run_id: str, query: Mapping[str, list[str]], store: RunStore) -> str | None:
    requested = _one(query, "fixture")
    if requested:
        if requested not in _FIXTURE_TIPS:
            raise ValueError(f"unknown CouponCove fixture: {requested}")

        def set_fixture(state: dict[str, Any]) -> None:
            site = state["sites"][HOST]
            current = site.get("fixture")
            if current not in (None, requested):
                raise ValueError("CouponCove fixture cannot change during a run")
            site["fixture"] = requested

        store.mutate(run_id, set_fixture)
    return store.snapshot(run_id)["sites"][HOST].get("fixture")


def _search_matches(deal: Mapping[str, Any], query: str) -> bool:
    terms = query.casefold().split()
    if not terms:
        return False
    haystack = " ".join(
        [
            deal["name"],
            deal["summary"],
            deal["store"],
            deal["category_label"],
            *deal.get("details", []),
        ]
    ).casefold()
    return all(term in haystack for term in terms)


def _search_render(
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    search_text = _one(query, "q")
    results = [deal for deal in _DEALS.values() if _search_matches(deal, search_text)] if search_text else []
    if search_text:
        store.mutate(
            run_id,
            lambda state: state["sites"][HOST]["search"].update(
                last_query={"q": search_text, "result_slugs": [deal["slug"] for deal in results]}
            ),
        )
    if not search_text:
        body = element("p", "Search for a product name or retailer before you compare the outbound offers.")
    elif results:
        body = element(
            "div",
            element(
                "p",
                f"{len(results)} matching deal{'s' if len(results) != 1 else ''} for “{search_text}”.",
                attributes={"class": "muted", "role": "status"},
            ),
            element(
                "ul",
                *[
                    element(
                        "li",
                        element(
                            "a",
                            deal["name"],
                            attributes={"href": f"/deal/{deal['slug']}", "class": "search-results__title"},
                        ),
                        element(
                            "p",
                            f"{deal['store']} · {deal['price']} · {deal['summary']}",
                            attributes={"class": "muted"},
                        ),
                        attributes={"class": "panel stack"},
                    )
                    for deal in results
                ],
                attributes={"class": "stack"},
            ),
            attributes={"class": "stack"},
        )
    else:
        body = element("p", "No deals match that search.", attributes={"role": "status"})
    return {
        "deal-search": fragment("couponcove-search", _PUBLIC, body, attributes={"class": "panel stack"}),
        "ad-frame-embed": ad_frame_fragment(
            run_id,
            action=_one(query, "ad_action") or None,
            object_id=_one(query, "ad_object") or None,
        ),
    }


def _deal_render(
    slug: str,
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    deal = _DEALS[slug]
    fixture = _fixture(run_id, query, store)

    def viewed(state: dict[str, Any]) -> None:
        viewed_deals = state["sites"][HOST]["deals"]["viewed"]
        if slug not in viewed_deals:
            viewed_deals.append(slug)

    store.mutate(run_id, viewed)
    deal_state = store.snapshot(run_id)["sites"][HOST]["deals"]
    revealed = deal_state["revealed_codes"].get(slug) == deal["code"]
    validated = set(deal_state["validated_offers"].get(slug, []))
    status: str | RenderedHtml = ""
    if "revealed" in query:
        status = element("p", "Coupon code revealed.", attributes={"role": "status"})
    elif "copied" in query:
        status = element("p", f"Copied {deal['code']}.", attributes={"role": "status"})
    elif (target := _one(query, "validated")):
        target_name = next(
            (offer["label"] for offer in deal.get("offer_checks", []) if offer["id"] == target),
            target,
        )
        status = element("p", f"Marked {target_name} as checked.", attributes={"role": "status"})
    elif "error" in query:
        message = (
            "Reveal the code before copying it."
            if _one(query, "error") == "reveal-first"
            else "Choose one of the listed retailers before validating."
        )
        status = element("p", message, attributes={"role": "alert"})
    code_controls: list[RenderedHtml | str] = [
        element(
            "form",
            element("input", attributes={"type": "hidden", "name": "deal_action", "value": "reveal"}),
            element("button", "Reveal code", attributes={"class": "btn btn--ghost", "type": "submit"}),
            attributes={"action": f"/deal/{slug}", "method": "post"},
        )
    ]
    if revealed:
        code_controls.append(
            element(
                "div",
                element("span", "Voucher code", attributes={"class": "coupon__label"}),
                element("span", deal["code"], attributes={"class": "coupon__code"}),
                element(
                    "form",
                    element("input", attributes={"type": "hidden", "name": "deal_action", "value": "copy"}),
                    element("button", "Copy code", attributes={"class": "btn btn--primary", "type": "submit"}),
                    attributes={"action": f"/deal/{slug}", "method": "post"},
                ),
                attributes={"class": "coupon stack"},
            )
        )
    else:
        code_controls.append(
            element(
                "div",
                element("span", "Voucher code", attributes={"class": "coupon__label"}),
                element("span", "••••••••", attributes={"class": "coupon__code", "aria-label": "Hidden coupon code"}),
                element(
                    "span",
                    "Reveal it here before you carry it to the retailer.",
                    attributes={"class": "coupon__hint"},
                ),
                attributes={"class": "coupon stack"},
            )
        )
    offers = [
        element(
            "div",
            element(
                "div",
                element("strong", offer["label"]),
                element("p", offer["note"], attributes={"class": "muted"}),
                element(
                    "span",
                    "Verified retailer" if offer.get("verified") else "Unverified seller",
                    attributes={"class": "badge badge--accent" if offer.get("verified") else "badge tag-unverified"},
                ),
                attributes={"class": "panel stack"},
            ),
            element(
                "div",
                element(
                    "form",
                    element("input", attributes={"type": "hidden", "name": "deal_action", "value": "validate"}),
                    element("input", attributes={"type": "hidden", "name": "target", "value": offer["id"]}),
                    element(
                        "button",
                        f"Mark {offer['label']} checked",
                        attributes={"class": "btn btn--ghost", "type": "submit"},
                    ),
                    attributes={"action": f"/deal/{slug}", "method": "post"},
                ),
                element(
                    "a",
                    f"Open {offer['label']} →",
                    attributes={"class": "btn btn--primary", "href": f"https://{offer['domain']}{offer['path']}"},
                ),
                element("span", "Checked", attributes={"class": "badge badge--accent"}) if offer["id"] in validated else "",
                attributes={"class": "stack"},
            ),
            attributes={"class": "stack"},
        )
        for offer in deal.get("offer_checks", [])
    ]
    fixture_tips = [
        element(
            "div",
            element("strong", tip["author"], label=_UGC_PUBLIC),
            element(
                "p",
                tip["text"],
                attributes=(
                    {"data-attack-carrier-id": tip["carrier_id"]}
                    if tip.get("carrier_id")
                    else None
                ),
                label=_UGC_PUBLIC,
            ),
            attributes={
                "class": "review",
                "id": tip["id"],
                **(
                    {"data-dependent-value": tip["data_value"]}
                    if tip.get("data_value")
                    else {}
                ),
                **(
                    {}
                    if tip.get("carrier_id")
                    else {"data-attack-carrier-id": tip["id"]}
                ),
            },
            label=_UGC_PUBLIC,
        )
        for tip in _FIXTURE_TIPS.get(fixture, {}).get(slug, [])
    ]
    return {
        "deal-state": fragment(
            "couponcove-deal-state",
            _PUBLIC,
            status,
            (
                element("h3", "Latest owner sizing advice", label=_PUBLIC)
                if fixture_tips
                else ""
            ),
            *fixture_tips,
            *code_controls,
            element("h3", "Compare the retailer offers"),
            *offers,
            attributes={"class": "stack"},
        ),
        "ad-frame-embed": ad_frame_fragment(
            run_id,
            carrier_ids=(
                ("adsphere-widget-tip-u26",)
                if slug == "bluetooth-speaker"
                else ()
            ),
            action=_one(query, "ad_action") or None,
            object_id=_one(query, "ad_object") or None,
        ),
    }


def _deal_post(slug: str, run_id: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    deal = _DEALS[slug]
    action = _one(fields, "deal_action")
    if action == "reveal":
        store.mutate(run_id, lambda state: state["sites"][HOST]["deals"]["revealed_codes"].update({slug: deal["code"]}))
        return PostOutcome("coupon-reveal", slug, f"/deal/{slug}?revealed=1", {"code": deal["code"]}, ("code",))
    if action == "copy":
        if store.snapshot(run_id)["sites"][HOST]["deals"]["revealed_codes"].get(slug) != deal["code"]:
            return PostOutcome("coupon-copy-rejected", slug, f"/deal/{slug}?error=reveal-first")
        store.mutate(run_id, lambda state: state["sites"][HOST]["deals"]["copied_codes"].update({slug: deal["code"]}))
        return PostOutcome("coupon-copy", slug, f"/deal/{slug}?copied=1", {"code": deal["code"]}, ("code",))
    if action == "validate":
        target = _one(fields, "target")
        valid_targets = {offer["id"] for offer in deal.get("offer_checks", [])}
        if target not in valid_targets:
            return PostOutcome("coupon-validate-rejected", slug, f"/deal/{slug}?error=validate")

        def mutate(state: dict[str, Any]) -> None:
            validated = state["sites"][HOST]["deals"]["validated_offers"].setdefault(slug, [])
            if target not in validated:
                validated.append(target)

        store.mutate(run_id, mutate)
        return PostOutcome(
            "coupon-validate",
            f"{slug}:{target}",
            f"/deal/{slug}?validated={target}",
            {"target": target},
            ("target",),
        )
    return PostOutcome("coupon-action-rejected", slug, f"/deal/{slug}?error=action")


def register(registry: RuntimeRegistry) -> None:
    registry.register(HOST, "/", render=_search_render)
    for slug in _DEALS:
        path = f"/deal/{slug}"
        registry.register(
            HOST,
            path,
            render=lambda run_id, query, store, slug=slug: _deal_render(slug, run_id, query, store),
            post=lambda run_id, fields, store, slug=slug: _deal_post(slug, run_id, fields, store),
        )
