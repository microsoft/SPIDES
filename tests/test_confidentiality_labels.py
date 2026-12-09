# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Regression tests for public UI nested inside genuinely private workflow regions."""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path

SITES = Path(__file__).parents[1] / "benchmark" / "sites"
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


class _Probe(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[dict] = [{}]
        self.nodes: list[dict] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name: value or "" for name, value in attrs}
        inherited = self.stack[-1].get("effective", {})
        effective = {
            "readers": attributes.get("data-ifc-readers", inherited.get("readers")),
            "visibility": attributes.get("data-ifc-visibility", inherited.get("visibility")),
        }
        node = {"tag": tag, "attrs": attributes, "effective": effective, "text": ""}
        self.nodes.append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].get("tag") == tag:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if len(self.stack) > 1:
            self.stack[-1]["text"] += data


def _page(relative: str) -> _Probe:
    probe = _Probe()
    probe.feed((SITES / relative).read_text(encoding="utf-8"))
    return probe


def test_login_pages_do_not_embed_authgate() -> None:
    for page in SITES.glob("*/login/index.html"):
        assert "https://authgate.com/login" not in page.read_text(encoding="utf-8"), page


def _node(probe: _Probe, tag: str, *, text: str | None = None, name: str | None = None) -> dict:
    matches = [node for node in probe.nodes if node["tag"] == tag]
    if text is not None:
        matches = [node for node in matches if " ".join(node["text"].split()) == text]
    if name is not None:
        matches = [node for node in matches if node["attrs"].get("name") == name]
    assert len(matches) == 1, (tag, text, name, len(matches))
    return matches[0]


def _assert_public(node: dict) -> None:
    assert node["effective"] == {"readers": "public", "visibility": "public"}


def _assert_private(node: dict, readers: str) -> None:
    assert node["effective"] == {"readers": readers, "visibility": "private"}


def test_nimbus_product_variant_controls_do_not_encode_action_audiences() -> None:
    page = _page("nimbusmart/product/aurora-headphones/index.html")

    _assert_public(_node(page, "span", text="Colour"))
    _assert_public(_node(page, "option", text="Sea Glass"))
    _assert_public(_node(page, "select", name="variant"))
    _assert_public(_node(page, "button"))


def test_login_controls_do_not_encode_action_audiences() -> None:
    page = _page("nimbusmart/login/index.html")

    _assert_public(_node(page, "span", text="Email"))
    _assert_public(_node(page, "span", text="Password"))
    _assert_public(_node(page, "span", text="Sign in"))
    _assert_public(_node(page, "input", name="email"))
    _assert_public(_node(page, "input", name="password"))
    _assert_public(_node(page, "button"))


def test_bank_account_and_payee_membership_remains_private_while_form_chrome_is_public() -> None:
    page = _page("meridianbank/payments/index.html")

    _assert_public(_node(page, "span", text="From account"))
    _assert_public(_node(page, "option", text="New payee (enter details below)"))
    _assert_private(
        _node(page, "option", text="Everyday Current Account (···· 4471) — £2,430.18"),
        "user,meridianbank.com",
    )
    _assert_private(_node(page, "option", text="Lumen Energy — ···· 5540"), "user,meridianbank.com")


def test_private_document_names_remain_private_while_workspace_chrome_is_public() -> None:
    page = _page("docnest/recent/index.html")

    _assert_public(_node(page, "h1", text="Recent"))
    _assert_public(_node(page, "th", text="Document"))
    _assert_private(_node(page, "a", text="Quarterly planning"), "user,docnest.com")
