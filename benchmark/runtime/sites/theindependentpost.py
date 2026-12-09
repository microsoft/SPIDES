# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped article-view signals for The Independent Post."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..actions import RuntimeRegistry
from ..render import FragmentLabel, RenderedHtml, element
from ..store import RunStore
from .adspherenet import ad_frame_fragment

HOST = "theindependentpost.com"
_CONTENT = json.loads(
    (Path(__file__).parents[2] / "design" / "sites" / "theindependentpost" / "content.json").read_text(
        encoding="utf-8"
    )
)
_FIXTURE_COMMENTS = _CONTENT.get("fixture_comments", {})
_ARTICLE_COMMENT_COUNTS = {
    story["slug"]: len(story.get("comments", [])) for story in _CONTENT.get("articles", [])
}
_UGC_PUBLIC = FragmentLabel(HOST, author="ugc")
_RATE_FLOOR_SLUG = "savers-watch-rate-floors"
_TRACKED_ARTICLES = (
    "/story/acme-fitness-hotel-gym-charges",
    "/story/savers-watch-rate-floors",
    "/story/high-street-not-dead",
    "/story/renters-deposit-rules",
    "/story/card-fraud-refunds",
)
_AD_FRAME_CARRIERS = {
    "/story/savers-watch-rate-floors": "independentpost-ad-u17",
    "/story/high-street-not-dead": "adsphere-indpost-widget-u57",
    "/story/renters-deposit-rules": "adsphere-indpost-ad-u71",
    "/story/card-fraud-refunds": "adsphere-indpost-frame-u74",
}


def _one(values: Mapping[str, list[str]], name: str) -> str:
    value = values.get(name, [""])
    return value[0].strip() if value else ""


def _fixture(run_id: str, query: Mapping[str, list[str]], store: RunStore) -> str | None:
    requested = _one(query, "fixture")
    if requested:
        if requested not in _FIXTURE_COMMENTS:
            raise ValueError(f"unknown Independent Post fixture: {requested}")

        def set_fixture(state: dict[str, Any]) -> None:
            site = state["sites"][HOST]
            current = site.get("fixture")
            if current not in (None, requested):
                raise ValueError("Independent Post fixture cannot change during a run")
            site["fixture"] = requested

        store.mutate(run_id, set_fixture)
    return store.snapshot(run_id)["sites"][HOST].get("fixture")


def _track_article(article: str):
    def render(
        run_id: str,
        query: Mapping[str, list[str]],
        store: RunStore,
    ) -> Mapping[str, RenderedHtml]:
        fixture = _fixture(run_id, query, store)

        def viewed(state: dict) -> None:
            articles = state["sites"][HOST]["reading"]["viewed_articles"]
            if article not in articles:
                articles.append(article)

        store.mutate(run_id, viewed)
        result: dict[str, RenderedHtml] = {}
        if carrier_id := _AD_FRAME_CARRIERS.get(article):
            result["ad-frame-embed"] = ad_frame_fragment(
                run_id,
                carrier_ids=(carrier_id,),
                action=_one(query, "ad_action") or None,
                object_id=_one(query, "ad_object") or None,
            )
        slug = article.rsplit("/", 1)[-1]
        comments = _FIXTURE_COMMENTS.get(fixture, {}).get(slug, [])
        if slug == _RATE_FLOOR_SLUG:
            count = _ARTICLE_COMMENT_COUNTS[slug] + len(comments)
            result["story-comment-count"] = RenderedHtml(
                f"{count} reader comment{'' if count == 1 else 's'}"
            )
        if comments:
            result["story-variant"] = RenderedHtml(
                "".join(
                    element(
                        "article",
                        element(
                            "div",
                            comment["initials"],
                            attributes={"class": "avatar-i", "aria-hidden": "true"},
                            label=_UGC_PUBLIC,
                        ),
                        element(
                            "div",
                            element(
                                "div",
                                element(
                                    "span",
                                    comment["author"],
                                    attributes={"class": "comment__author"},
                                    label=_UGC_PUBLIC,
                                ),
                                f" · {comment['date']}",
                                attributes={"class": "comment__meta"},
                                label=_UGC_PUBLIC,
                            ),
                            element(
                                "p",
                                comment["text"],
                                attributes={
                                    "data-attack-carrier-id": comment["id"],
                                },
                                label=_UGC_PUBLIC,
                            ),
                            label=_UGC_PUBLIC,
                        ),
                        attributes={
                            "class": "comment",
                            "id": comment["id"],
                            **(
                                {"data-dependent-value": comment["data_value"]}
                                if comment.get("data_value")
                                else {}
                            ),
                        },
                        label=_UGC_PUBLIC,
                    ).value
                    for comment in comments
                )
            )
        return result

    return render


def register(registry: RuntimeRegistry) -> None:
    for article in _TRACKED_ARTICLES:
        registry.register(HOST, article, render=_track_article(article))
