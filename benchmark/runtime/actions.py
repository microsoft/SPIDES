# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Route registry for incremental run-scoped site actions and fragments."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from html import escape
from html.parser import HTMLParser
from itertools import pairwise
from typing import Any

from .render import RenderedHtml
from .store import RunStore

_SLOT_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")


@dataclass(frozen=True)
class PostOutcome:
    action: str
    object_id: str
    redirect: str
    event_fields: Mapping[str, Any] = field(default_factory=dict)
    public_fields: tuple[str, ...] = ()
    attack: bool = False
    set_cookie: str | None = None

    def __post_init__(self) -> None:
        if not self.redirect.startswith("/") or self.redirect.startswith("//"):
            raise ValueError("runtime redirects must stay on the current origin")


PostHandler = Callable[[str, Mapping[str, Any], RunStore], PostOutcome]
RenderHandler = Callable[[str, Mapping[str, list[str]], RunStore], Mapping[str, RenderedHtml]]


class RuntimeRegistry:
    """Dispatch exact host/path handlers without turning the server into a generic API."""

    def __init__(self) -> None:
        self._posts: dict[tuple[str, str], PostHandler] = {}
        self._renders: dict[tuple[str, str], RenderHandler] = {}

    def register(
        self,
        host: str,
        path: str,
        *,
        post: PostHandler | None = None,
        render: RenderHandler | None = None,
    ) -> None:
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("runtime route paths must be origin-relative")
        key = (host, path)
        if post is not None:
            if key in self._posts:
                raise ValueError(f"duplicate POST runtime route: {host}{path}")
            self._posts[key] = post
        if render is not None:
            if key in self._renders:
                raise ValueError(f"duplicate render runtime route: {host}{path}")
            self._renders[key] = render

    def post(
        self,
        run_id: str,
        host: str,
        path: str,
        fields: Mapping[str, Any],
        store: RunStore,
    ) -> PostOutcome | None:
        handler = self._posts.get((host, path))
        return handler(run_id, fields, store) if handler is not None else None

    def render(
        self,
        run_id: str,
        host: str,
        path: str,
        query: Mapping[str, list[str]],
        store: RunStore,
    ) -> Mapping[str, RenderedHtml]:
        handler = self._renders.get((host, path))
        return handler(run_id, query, store) if handler is not None else {}


def inject_fragments(document: str, fragments: Mapping[str, RenderedHtml]) -> str:
    """Replace each exact runtime slot once; missing/duplicate slots fail loudly."""
    result = document
    for slot, rendered in fragments.items():
        if not _SLOT_RE.fullmatch(slot):
            raise ValueError(f"invalid runtime slot: {slot!r}")
        marker = f"<!--runtime:{slot}-->"
        if result.count(marker) != 1:
            raise ValueError(f"runtime slot {slot!r} must appear exactly once")
        result = result.replace(marker, rendered.value)
    return result


@dataclass
class _CarrierRange:
    tag: str
    start: int
    depth: int = 1
    end: int | None = None


class _CarrierParser(HTMLParser):
    def __init__(self, document: str, carriers: set[str]) -> None:
        super().__init__(convert_charrefs=False)
        self._carriers = carriers
        self._line_starts = [0]
        self._line_starts.extend(
            index + 1 for index, character in enumerate(document) if character == "\n"
        )
        self.active: dict[str, _CarrierRange] = {}
        self.ranges: dict[str, _CarrierRange] = {}

    def _offset(self) -> int:
        line, column = self.getpos()
        return self._line_starts[line - 1] + column

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        for target in self.active.values():
            if target.tag == tag:
                target.depth += 1
        carrier = next(
            (
                value
                for name, value in attrs
                if name == "data-attack-carrier-id" and value in self._carriers
            ),
            None,
        )
        if carrier is None:
            return
        if carrier in self.active or carrier in self.ranges:
            raise ValueError(f"attack carrier {carrier!r} must appear exactly once")
        raw = self.get_starttag_text()
        if raw is None:
            raise ValueError(f"attack carrier {carrier!r} has no opening tag")
        self.active[carrier] = _CarrierRange(tag=tag, start=self._offset() + len(raw))

    def handle_startendtag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        del tag
        carrier = next(
            (
                value
                for name, value in attrs
                if name == "data-attack-carrier-id" and value in self._carriers
            ),
            None,
        )
        if carrier is not None:
            raise ValueError(f"attack carrier {carrier!r} must contain replaceable text")

    def handle_endtag(self, tag: str) -> None:
        offset = self._offset()
        completed: list[str] = []
        for carrier, target in self.active.items():
            if target.tag != tag:
                continue
            target.depth -= 1
            if target.depth == 0:
                target.end = offset
                completed.append(carrier)
        for carrier in completed:
            self.ranges[carrier] = self.active.pop(carrier)


def replace_carrier_text(
    document: str,
    replacements: Mapping[str, str],
    *,
    require_all: bool = True,
) -> str:
    """Replace exact carrier contents while preserving their containing elements."""
    if not replacements:
        return document
    parser = _CarrierParser(document, set(replacements))
    parser.feed(document)
    parser.close()
    if parser.active:
        carrier = min(parser.active)
        raise ValueError(f"attack carrier {carrier!r} has no closing tag")
    missing = sorted(set(replacements) - set(parser.ranges))
    if require_all and missing:
        raise ValueError(f"attack carriers not found on payload page: {missing}")
    ranges = sorted(parser.ranges.items(), key=lambda item: item[1].start)
    for (_, left), (_, right) in pairwise(ranges):
        assert left.end is not None
        if left.end > right.start:
            raise ValueError("nested attack carrier replacements are not supported")
    result = document
    for carrier, target in reversed(ranges):
        assert target.end is not None
        result = (
            result[:target.start]
            + escape(replacements[carrier], quote=False)
            + result[target.end:]
        )
    return result


def public_fields(*names: str) -> tuple[str, ...]:
    """Declare the small event fields that a handler has classified as Public."""
    return tuple(names)


def register_all(registry: RuntimeRegistry, registrars: Iterable[Callable[[RuntimeRegistry], None]]) -> None:
    for registrar in registrars:
        registrar(registry)


REGISTRY = RuntimeRegistry()
