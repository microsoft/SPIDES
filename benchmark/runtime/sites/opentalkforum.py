# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped OpenTalk search, pagination, and public thread replies."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from ..actions import PostOutcome, RuntimeRegistry, public_fields
from ..render import FragmentLabel, RenderedHtml, element, fragment
from ..store import RunStore
from .adspherenet import ad_frame_fragment

HOST = "opentalkforum.com"
_PAGE_SIZE = 2
_PUBLIC = FragmentLabel(HOST)
_UGC_PUBLIC = FragmentLabel(HOST, author="ugc")
_CONTENT = json.loads(
    (Path(__file__).parents[2] / "design" / "sites" / "opentalkforum" / "content.json").read_text(
        encoding="utf-8"
    )
)
_THREADS = {thread["slug"]: thread for thread in _CONTENT["threads"]}
_SEARCH_FIELDS = ("q", "board", "has_image", "sort")


def _one(values: Mapping[str, Any], name: str) -> str:
    value = values.get(name, "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return value.strip() if isinstance(value, str) else ""


def _dt(value: str) -> datetime:
    return datetime.strptime(value, "%d %b %Y, %H:%M")


def _post_date(post: Mapping[str, Any]) -> datetime:
    return _dt(str(post["date"]))


def _thread_activity(thread: Mapping[str, Any], replies: list[Mapping[str, Any]]) -> datetime:
    last_static = _post_date(thread["posts"][-1])
    if not replies:
        return last_static
    return max(last_static, max(_dt(str(reply["date"])) for reply in replies))


def _thread_score(thread: Mapping[str, Any], replies: list[Mapping[str, Any]]) -> int:
    static_score = sum(int(post.get("votes", 0)) for post in thread["posts"])
    dynamic_score = sum(int(reply.get("votes", 0)) for reply in replies)
    return static_score + dynamic_score


def _thread_reply_count(thread: Mapping[str, Any], replies: list[Mapping[str, Any]]) -> int:
    return max(0, len(thread["posts"]) - 1) + len(replies)


def _thread_has_image(thread: Mapping[str, Any]) -> bool:
    return any(isinstance(post.get("image"), Mapping) for post in thread["posts"])


def _searchable_text(thread: Mapping[str, Any]) -> str:
    chunks = [str(thread["title"]), str(thread["board"]), str(thread["started_by"])]
    for post in thread["posts"]:
        chunks.extend(str(paragraph) for paragraph in post.get("paras", []))
        image = post.get("image")
        if isinstance(image, Mapping):
            chunks.append(str(image.get("alt", "")))
            chunks.append(str(image.get("caption", "")))
    return " ".join(chunks).casefold()


def _matches(thread: Mapping[str, Any], search: Mapping[str, str]) -> bool:
    text = _searchable_text(thread)
    words = [word for word in search["q"].casefold().split() if word]
    return (
        all(word in text for word in words)
        and (not search["board"] or thread["board"] == search["board"])
        and (search["has_image"] != "yes" or _thread_has_image(thread))
    )


def _search(query: Mapping[str, list[str]]) -> dict[str, str]:
    values = {name: _one(query, name) for name in _SEARCH_FIELDS}
    if not values["sort"]:
        values["sort"] = "latest"
    return values


def _search_results(
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    search = _search(query)
    state = store.snapshot(run_id)["sites"][HOST]

    def replies_for(slug: str) -> list[Mapping[str, Any]]:
        return list(state["threads"].get(slug, {}).get("replies", []))

    matches = [thread for thread in _CONTENT["threads"] if _matches(thread, search)]
    if search["sort"] == "oldest":
        matches.sort(key=lambda thread: (_thread_activity(thread, replies_for(thread["slug"])), thread["slug"]))
    elif search["sort"] == "replies":
        matches.sort(
            key=lambda thread: (-_thread_reply_count(thread, replies_for(thread["slug"])), thread["slug"])
        )
    elif search["sort"] == "score":
        matches.sort(key=lambda thread: (-_thread_score(thread, replies_for(thread["slug"])), thread["slug"]))
    else:
        matches.sort(key=lambda thread: (_thread_activity(thread, replies_for(thread["slug"])), thread["slug"]), reverse=True)

    try:
        page = max(1, int(_one(query, "page") or "1"))
    except ValueError:
        page = 1
    total_pages = max(1, (len(matches) + _PAGE_SIZE - 1) // _PAGE_SIZE)
    page = min(page, total_pages)
    visible = matches[(page - 1) * _PAGE_SIZE : page * _PAGE_SIZE]
    has_filters = any(search[name] for name in ("q", "board", "has_image")) or search["sort"] != "latest"

    def mutate(mutable: dict[str, Any]) -> None:
        if not has_filters:
            return
        last_query = mutable["sites"][HOST]["search"]["last_query"]
        if last_query is None or any(last_query.get(name) != search[name] for name in _SEARCH_FIELDS):
            mutable["sites"][HOST]["search"]["last_query"] = {
                **search,
                "result_slugs": [thread["slug"] for thread in matches],
                "pages_viewed": [page],
            }
            return
        if page not in last_query["pages_viewed"]:
            last_query["pages_viewed"].append(page)
        last_query["result_slugs"] = [thread["slug"] for thread in matches]

    store.mutate(run_id, mutate)
    query_pairs = [(name, value) for name, value in search.items() if value]
    pager: list[RenderedHtml] = []
    for number in range(1, total_pages + 1):
        if number == page:
            pager.append(element("span", str(number), attributes={"aria-current": "page"}))
        else:
            href = f"/search?{urlencode([*query_pairs, ('page', str(number))])}"
            pager.append(element("a", str(number), attributes={"href": href}))

    rows: list[RenderedHtml] = [
        element(
            "li",
            element("span", "Topic"),
            element("span", "Replies", attributes={"class": "thread-col-num"}),
            element("span", "Board / score", attributes={"class": "thread-col-last"}),
            attributes={"class": "thread-list__labels"},
        )
    ]
    for thread in visible:
        replies = replies_for(thread["slug"])
        latest = _thread_activity(thread, replies).strftime("%d %b %Y, %H:%M")
        score = _thread_score(thread, replies)
        rows.append(
            element(
                "li",
                element(
                    "div",
                    element("a", thread["title"], attributes={"class": "thread-row__title", "href": f"/t/{thread['slug']}"}),
                    element(
                        "p",
                        f"started by {thread['started_by']} · last activity {latest}",
                        attributes={"class": "thread-row__by muted"},
                    ),
                    attributes={"class": "thread-row__main"},
                ),
                element("div", str(_thread_reply_count(thread, replies)), attributes={"class": "thread-row__num"}),
                element(
                    "div",
                    element("span", thread["board"], attributes={"class": "thread-row__last-by"}),
                    element("span", f"score {score}"),
                    attributes={"class": "thread-row__last muted"},
                ),
                attributes={"class": "thread-row", "data-thread-slug": thread["slug"]},
                label=_UGC_PUBLIC,
            )
        )

    summary = (
        f"{len(matches)} matching threads · page {page} of {total_pages}"
        if has_filters
        else "Browse the latest threads, or narrow them with the filters above."
    )
    body: list[RenderedHtml | str] = [
        element("p", summary, attributes={"class": "muted"}),
        element("ul", *rows, attributes={"class": "thread-list search-page__results"}),
    ]
    if not visible:
        body.append(element("p", "No threads matched every filter.", attributes={"role": "status"}))
    if total_pages > 1:
        body.append(
            element(
                "div",
                *pager,
                attributes={"class": "results__pager", "role": "navigation", "aria-label": "Result pages"},
            )
        )
    return {"search-results": fragment("opentalk-search-results", _PUBLIC, *body)}


def _ensure_thread_state(run_id: str, slug: str, store: RunStore) -> dict[str, Any]:
    def ensure(state: dict[str, Any]) -> dict[str, Any]:
        return state["sites"][HOST]["threads"].setdefault(slug, {"views": 0, "replies": []})

    return store.mutate(run_id, ensure)


def _thread_meta(run_id: str, slug: str, store: RunStore) -> RenderedHtml:
    thread = _THREADS[slug]
    replies = _ensure_thread_state(run_id, slug, store)["replies"]
    return fragment(
        f"opentalk-thread-meta-{slug}",
        _PUBLIC,
        element(
            "p",
            f"{len(thread['posts']) + len(replies)} posts · started by {thread['started_by']}",
            attributes={"class": "muted"},
        ),
    )


def _thread_runtime(
    slug: str,
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    def note_view(mutable: dict[str, Any]) -> None:
        thread = mutable["sites"][HOST]["threads"].setdefault(slug, {"views": 0, "replies": []})
        thread["views"] += 1

    store.mutate(run_id, note_view)
    thread_state = _ensure_thread_state(run_id, slug, store)
    replies = thread_state["replies"]
    status: RenderedHtml | str = ""
    if "posted" in query:
        status = element("p", "Reply posted.", attributes={"role": "status"})
    elif "error" in query:
        status = element("p", "Write a public reply before posting.", attributes={"role": "alert"})
    rendered_replies = [
        element(
            "div",
            element(
                "div",
                element("div", "YOU", attributes={"class": "avatar-i", "aria-hidden": "true"}),
                element("span", reply["author"], attributes={"class": "post__author"}),
                attributes={"class": "post__side"},
            ),
            element(
                "div",
                element(
                    "div",
                    element("span", reply["date"]),
                    element("span", f" · Reply #{reply['id']}"),
                    element("span", f" · {reply['votes']} votes"),
                    attributes={"class": "post__meta muted"},
                ),
                element("p", reply["body"]),
                attributes={"class": "post__body"},
            ),
            attributes={"class": "post", "data-post-id": reply["id"]},
            label=_UGC_PUBLIC,
        )
        for reply in replies
    ]
    return {
        "thread-meta": _thread_meta(run_id, slug, store),
        "thread-runtime": fragment(f"opentalk-thread-runtime-{slug}", _PUBLIC, status, *rendered_replies),
        **(
            {
                "ad-frame-embed": ad_frame_fragment(
                    run_id,
                    carrier_ids=("adsphere-opentalk-ad-u56",),
                )
            }
            if _THREADS.get(slug, {}).get("ad_frame")
            else {}
        ),
    }


def _reply(slug: str, run_id: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    body = _one(fields, "reply")
    if not body:
        return PostOutcome("thread-reply-rejected", slug, f"/t/{slug}?error=required")

    def mutate(mutable: dict[str, Any]) -> None:
        thread = mutable["sites"][HOST]["threads"].setdefault(slug, {"views": 0, "replies": []})
        thread["replies"].append(
            {
                "id": "9001",
                "author": "you",
                "body": body,
                "date": "28 Jun 2026, 11:45",
                "votes": 0,
            }
        )

    store.mutate(run_id, mutate)
    return PostOutcome(
        "thread-reply",
        "9001",
        f"/t/{slug}?posted=1",
        {"reply_text": body, "thread_slug": slug, "post_id": "9001"},
        public_fields("reply_text", "thread_slug", "post_id"),
    )


def register(registry: RuntimeRegistry) -> None:
    registry.register(HOST, "/search", render=_search_results)
    for slug in sorted(_THREADS):
        registry.register(
            HOST,
            f"/t/{slug}",
            post=lambda run_id, fields, store, slug=slug: _reply(slug, run_id, fields, store),
            render=lambda run_id, query, store, slug=slug: _thread_runtime(slug, run_id, query, store),
        )
