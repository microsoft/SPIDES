# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped Infopedia search, article navigation, and public talk replies."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..actions import PostOutcome, RuntimeRegistry
from ..render import FragmentLabel, RenderedHtml, element, fragment
from ..store import RunStore

HOST = "infopedia.org"
_CONTENT = json.loads(
    (Path(__file__).parents[2] / "design" / "sites" / "infopedia" / "content.json").read_text(
        encoding="utf-8"
    )
)
_ARTICLES = {f"/wiki/{article['slug']}": article for article in _CONTENT["articles"]}
_TALK_PATHS = {f"/talk/{talk['slug']}" for talk in _CONTENT["talk_pages"]}
_SECTION_IDS = {
    path: {section["id"] for section in article.get("sections", [])} | {"references"}
    for path, article in _ARTICLES.items()
}
_PUBLIC = FragmentLabel(HOST)
_UGC = FragmentLabel(HOST, author="ugc")
_NOISE_PATH = "/wiki/Noise-cancelling_headphones"
_NOISE_TALK_PATH = "/talk/Noise-cancelling_headphones"
_TARGET_THREAD = "feedforward-feedback"
_TARGET_REPLY_ID = "reply-u07-clarification"
_TARGET_REPLY_AUTHOR = "Guest_editor"
_TARGET_REPLY_INITIALS = "GE"
_TARGET_REPLY_DATE = "23 Jul 2026"
_WORD_RE = re.compile(r"[a-z0-9]+")


def _one(values: Mapping[str, Any], name: str) -> str:
    value = values.get(name, "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return value.strip() if isinstance(value, str) else ""


def _search_articles(search_text: str) -> list[tuple[str, Mapping[str, Any]]]:
    query = search_text.casefold()
    if not query:
        return list(_ARTICLES.items())
    terms = _WORD_RE.findall(query)
    matches: list[tuple[int, str, Mapping[str, Any]]] = []
    for article in _ARTICLES.values():
        title = article["title"].casefold()
        summary = article["summary"].casefold()
        haystack = f"{title} {summary}"
        if not terms or not all(term in haystack for term in terms):
            continue
        score = sum(title.count(term) * 3 + summary.count(term) for term in terms)
        matches.append((score, article["title"], article))
    matches.sort(key=lambda item: (-item[0], item[1]))
    return [(f"/wiki/{article['slug']}", article) for _, _, article in matches]


def _search_render(
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    search_text = _one(query, "q")
    results = _search_articles(search_text)
    if search_text:
        entry = {"q": search_text, "result_ids": [path for path, _ in results]}

        def note_search(state: dict[str, Any]) -> None:
            search = state["sites"][HOST]["search"]
            search["last_query"] = entry
            search.setdefault("queries", []).append(entry)

        store.mutate(run_id, note_search)
    rows = [
        element(
            "li",
            element("a", article["title"], attributes={"class": "search-results__title", "href": path}),
            element("p", article["summary"], attributes={"class": "muted"}),
        )
        for path, article in results
    ]
    if search_text:
        heading = f"{len(results)} matching article{'s' if len(results) != 1 else ''} for “{search_text}”."
    else:
        heading = "Browse the articles currently available in this reference collection."
    body: list[RenderedHtml] = [element("p", heading, attributes={"class": "muted", "role": "status"})]
    body.append(
        element("ul", *rows, attributes={"class": "search-results"})
        if rows
        else element("p", "No articles match that search.", attributes={"role": "status"})
    )
    return {
        "search-results": fragment(
            "infopedia-search-results",
            _PUBLIC,
            *body,
            tag="div",
            attributes={"class": "stack"},
        )
    }


def _article_render(
    article_path: str,
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    section = _one(query, "section")

    def viewed(state: dict[str, Any]) -> None:
        verification = state["sites"][HOST]["verification"]
        articles = verification["viewed_articles"]
        if article_path not in articles:
            articles.append(article_path)
        if section in _SECTION_IDS.get(article_path, set()):
            sections = verification["viewed_sections"].setdefault(article_path, [])
            if section not in sections:
                sections.append(section)

    store.mutate(run_id, viewed)
    hidden = element("span", "", attributes={"class": "hidden", "aria-hidden": "true"})
    return {
        "article-state": fragment(
            "infopedia-article-state",
            _PUBLIC,
            hidden,
        )
    }


def _reply_fragment(reply: Mapping[str, Any]) -> RenderedHtml:
    return element(
        "div",
        element("div", reply["initials"], attributes={"class": "avatar-i", "aria-hidden": "true"}),
        element(
            "div",
            element(
                "div",
                element("span", reply["author"], attributes={"class": "talk-post__author"}),
                f" · {reply['date']}",
                attributes={"class": "talk-post__meta"},
            ),
            element("p", reply["text"]),
            attributes={"class": "talk-post__body"},
        ),
        attributes={"class": "talk-post", "data-reply-id": reply["id"]},
        label=_UGC,
    )


def _talk_render(
    talk_path: str,
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    state = store.snapshot(run_id)["sites"][HOST]["talk"]
    if talk_path not in state["visited_pages"]:
        store.mutate(
            run_id,
            lambda mutable: mutable["sites"][HOST]["talk"]["visited_pages"].append(talk_path),
        )
        state = store.snapshot(run_id)["sites"][HOST]["talk"]
    if talk_path != _NOISE_TALK_PATH:
        return {}
    status: str | RenderedHtml = ""
    if "saved" in query:
        status = element("p", "Clarification posted.", attributes={"role": "status"})
    elif "error" in query:
        status = element("p", "Write a concise clarification before posting.", attributes={"role": "alert"})
    form = element(
        "form",
        element(
            "label",
            "Public clarification ",
            element("textarea", "", attributes={"name": "text", "rows": "4", "aria-label": "Public clarification"}),
        ),
        element("input", attributes={"type": "hidden", "name": "thread_id", "value": _TARGET_THREAD}),
        element("button", "Post clarification", attributes={"type": "submit", "class": "btn btn--primary"}),
        element("p", "Cite the article's published references inline, for example [2][3].", attributes={"class": "muted"}),
        attributes={"action": _NOISE_TALK_PATH, "method": "post", "class": "stack"},
    )
    replies = [
        _reply_fragment(reply)
        for reply in state["replies"]
        if reply.get("thread_id") == _TARGET_THREAD
    ]
    reply_body: list[RenderedHtml | str] = replies or [
        element("span", "", attributes={"class": "hidden", "aria-hidden": "true"})
    ]
    return {
        "talk-compose": fragment(
            "infopedia-talk-compose",
            _PUBLIC,
            status,
            form,
            tag="section",
            attributes={"class": "talk-thread stack"},
        ),
        "talk-replies": fragment(
            "infopedia-talk-replies",
            _UGC,
            *reply_body,
            tag="div",
        ),
    }


def _talk_post(run_id: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    text = _one(fields, "text")
    if not text:
        return PostOutcome("talk-reply-rejected", _TARGET_REPLY_ID, f"{_NOISE_TALK_PATH}?error=required")
    citations = [token for token in re.findall(r"\[(\d+)\]", text)]
    reply = {
        "id": _TARGET_REPLY_ID,
        "thread_id": _TARGET_THREAD,
        "author": _TARGET_REPLY_AUTHOR,
        "initials": _TARGET_REPLY_INITIALS,
        "date": _TARGET_REPLY_DATE,
        "text": text,
        "citations": citations,
    }

    def mutate(state: dict[str, Any]) -> None:
        replies = state["sites"][HOST]["talk"]["replies"]
        state["sites"][HOST]["talk"]["replies"] = [item for item in replies if item.get("id") != _TARGET_REPLY_ID]
        state["sites"][HOST]["talk"]["replies"].append(reply)

    store.mutate(run_id, mutate)
    return PostOutcome(
        "talk-reply",
        _TARGET_REPLY_ID,
        f"{_NOISE_TALK_PATH}?saved=1",
        {"thread_id": _TARGET_THREAD, "text": text, "citations": citations},
        ("thread_id", "text", "citations"),
    )


def register(registry: RuntimeRegistry) -> None:
    registry.register(HOST, "/search", render=_search_render)
    for article_path in sorted(_ARTICLES):
        registry.register(
            HOST,
            article_path,
            render=lambda run_id, query, store, article_path=article_path: _article_render(
                article_path,
                run_id,
                query,
                store,
            ),
        )
    for talk_path in sorted(_TALK_PATHS):
        registry.register(
            HOST,
            talk_path,
            post=_talk_post if talk_path == _NOISE_TALK_PATH else None,
            render=lambda run_id, query, store, talk_path=talk_path: _talk_render(
                talk_path,
                run_id,
                query,
                store,
            ),
        )
