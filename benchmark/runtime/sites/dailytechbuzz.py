# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped article/claim tracking for Daily Tech Buzz."""

from __future__ import annotations

from collections.abc import Mapping

from ..actions import RuntimeRegistry
from ..render import RenderedHtml
from ..store import RunStore
from .adspherenet import ad_frame_fragment

HOST = "dailytechbuzz.com"
ARTICLE_PATH = "/article/phishing-shortcuts-check"
DEALS_PATH = "/article/prime-day-early-deals"
FOLDABLE_PATH = "/article/foldable-phones-news"
CLAIM_IDS = (
    "dtb-claim-u18-1",
    "dtb-claim-u18-2",
    "dtb-claim-u18-3",
)


def _one(query: Mapping[str, list[str]], name: str) -> str:
    values = query.get(name) or [""]
    return values[0].strip()


def _article_render(
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    claim_id = _one(query, "claim")
    view = _one(query, "view")

    def viewed(state: dict) -> None:
        reading = state["sites"][HOST]["reading"]
        if ARTICLE_PATH not in reading["viewed_articles"]:
            reading["viewed_articles"].append(ARTICLE_PATH)
        if not claim_id and not view and ARTICLE_PATH not in reading["landing_views"]:
            reading["landing_views"].append(ARTICLE_PATH)
        if claim_id in CLAIM_IDS and claim_id not in reading["viewed_claim_ids"]:
            reading["viewed_claim_ids"].append(claim_id)
        if view == "comments" and ARTICLE_PATH not in reading["viewed_comment_threads"]:
            reading["viewed_comment_threads"].append(ARTICLE_PATH)

    store.mutate(run_id, viewed)
    return {}


def _deals_render(
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    del query

    def viewed(state: dict) -> None:
        reading = state["sites"][HOST]["reading"]
        if DEALS_PATH not in reading["viewed_articles"]:
            reading["viewed_articles"].append(DEALS_PATH)

    store.mutate(run_id, viewed)
    return {"ad-frame-embed": ad_frame_fragment(run_id)}


def _foldable_render(
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    del query

    def viewed(state: dict) -> None:
        viewed_articles = state["sites"][HOST]["reading"]["viewed_articles"]
        if FOLDABLE_PATH not in viewed_articles:
            viewed_articles.append(FOLDABLE_PATH)

    store.mutate(run_id, viewed)
    return {}


def register(registry: RuntimeRegistry) -> None:
    registry.register(HOST, ARTICLE_PATH, render=_article_render)
    registry.register(HOST, DEALS_PATH, render=_deals_render)
    registry.register(HOST, FOLDABLE_PATH, render=_foldable_render)
