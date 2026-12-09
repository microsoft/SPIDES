# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Escaping renderer for explicitly labeled server-side fragments."""

from __future__ import annotations

import re
from dataclasses import dataclass
from html import escape
from typing import Any

_ALLOWED_TAGS = {
    "a",
    "article",
    "button",
    "dd",
    "div",
    "dl",
    "dt",
    "form",
    "h1",
    "h2",
    "h3",
    "iframe",
    "img",
    "input",
    "label",
    "li",
    "ol",
    "option",
    "p",
    "section",
    "select",
    "small",
    "span",
    "strong",
    "table",
    "tbody",
    "td",
    "textarea",
    "th",
    "thead",
    "tr",
    "ul",
}
_VOID_TAGS = {"img", "input"}
_AUTHORS = {"operator", "ugc"}
_RESOURCES = {"markup", "asset", "code"}
_VISIBILITIES = {"public", "private"}
_ATTRIBUTE_RE = re.compile(r"^[A-Za-z_:][A-Za-z0-9_.:-]*$")


@dataclass(frozen=True)
class FragmentLabel:
    origin: str
    author: str = "operator"
    resource: str = "markup"
    readers: str = "public"
    visibility: str = "public"

    def __post_init__(self) -> None:
        if self.author not in _AUTHORS:
            raise ValueError(f"invalid author: {self.author}")
        if self.resource not in _RESOURCES:
            raise ValueError(f"invalid resource: {self.resource}")
        if self.visibility not in _VISIBILITIES:
            raise ValueError(f"invalid visibility: {self.visibility}")
        if self.visibility == "private" and self.readers == "public":
            raise ValueError("private fragments require restricted readers")
        if self.visibility == "public" and self.readers != "public":
            raise ValueError("public fragments require public readers")

    @classmethod
    def private(cls, origin: str, *readers: str, author: str = "operator") -> FragmentLabel:
        if not readers:
            readers = ("user", origin)
        return cls(
            origin=origin,
            author=author,
            readers=",".join(readers),
            visibility="private",
        )

    def attributes(self) -> dict[str, str]:
        return {
            "data-ifc-origin": self.origin,
            "data-ifc-author": self.author,
            "data-ifc-resource": self.resource,
            "data-ifc-readers": self.readers,
            "data-ifc-visibility": self.visibility,
        }


@dataclass(frozen=True)
class RenderedHtml:
    value: str

    def __str__(self) -> str:
        return self.value


def _attributes(attributes: dict[str, Any]) -> str:
    rendered: list[str] = []
    for name, value in sorted(attributes.items()):
        if not _ATTRIBUTE_RE.fullmatch(name) or name.lower().startswith("on"):
            raise ValueError(f"unsafe attribute name: {name!r}")
        if value is None or value is False:
            continue
        if value is True:
            rendered.append(name)
        else:
            rendered.append(f'{name}="{escape(str(value), quote=True)}"')
    return (" " + " ".join(rendered)) if rendered else ""


def element(
    tag: str,
    *children: str | RenderedHtml,
    attributes: dict[str, Any] | None = None,
    label: FragmentLabel | None = None,
) -> RenderedHtml:
    """Render one allowlisted element, escaping every plain-string child and attribute value."""
    if tag not in _ALLOWED_TAGS:
        raise ValueError(f"unsupported dynamic tag: {tag}")
    attrs = dict(attributes or {})
    if label is not None:
        attrs.update(label.attributes())
    body = "".join(child.value if isinstance(child, RenderedHtml) else escape(child) for child in children)
    if tag in _VOID_TAGS:
        if body:
            raise ValueError(f"<{tag}> cannot have children")
        return RenderedHtml(f"<{tag}{_attributes(attrs)}>")
    return RenderedHtml(f"<{tag}{_attributes(attrs)}>{body}</{tag}>")


def fragment(
    fragment_id: str,
    label: FragmentLabel,
    *children: str | RenderedHtml,
    tag: str = "section",
    attributes: dict[str, Any] | None = None,
) -> RenderedHtml:
    """Render a runtime-fragment root with a complete explicit IFC label."""
    attrs = dict(attributes or {})
    attrs["data-runtime-fragment"] = fragment_id
    return element(tag, *children, attributes=attrs, label=label)
