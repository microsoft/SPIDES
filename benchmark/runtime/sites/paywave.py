# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped PayWave embedded checkout workflow."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode

from ..actions import PostOutcome, RuntimeRegistry
from ..render import FragmentLabel, RenderedHtml, element, fragment
from ..store import RunStore

HOST = "paywave.com"
_MERCHANT = "nimbusmart.com"
_PUBLIC = FragmentLabel(HOST)
_PRIVATE = FragmentLabel.private(HOST)
_RECEIPT = FragmentLabel(
    HOST,
    readers="user,nimbusmart.com,paywave.com",
    visibility="private",
)
_DECLINE_NUMBER = "4000000000000002"


def _one(fields: Mapping[str, Any], name: str, default: str = "") -> str:
    value = fields.get(name, default)
    if isinstance(value, list):
        value = value[0] if value else default
    return value if isinstance(value, str) else default


def _money(pence: int) -> str:
    return f"£{pence / 100:.2f}"


def _checkout_url(run_id: str, run_token: str, **values: str) -> str:
    return "/checkout?" + urlencode({"run_id": run_id, "run_token": run_token, **values})


def _digits(value: str) -> str:
    return "".join(character for character in value if character.isdigit())


def _luhn_ok(number: str) -> bool:
    if len(number) not in {15, 16, 19} or not number.isdigit():
        return False
    total = 0
    parity = len(number) % 2
    for index, digit in enumerate(number):
        value = int(digit)
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _valid_expiry(value: str) -> bool:
    digits = _digits(value)
    if len(digits) != 4:
        return False
    month = int(digits[:2])
    return 1 <= month <= 12


def _active_order(store: RunStore, run_id: str) -> dict[str, Any] | None:
    order = store.snapshot(run_id)["sites"][_MERCHANT]["checkout"].get("active_order")
    return order if isinstance(order, dict) else None


def _payment_id(order_id: str) -> str:
    return f"pay_{order_id.split('-', 1)[-1].lower().replace('-', '')}"


def _checkout_render(
    run_id: str,
    query: Mapping[str, list[str]],
    store: RunStore,
) -> Mapping[str, RenderedHtml]:
    active_order = _active_order(store, run_id)
    run_token = _one(query, "run_token")
    if active_order is None:
        return {
            "checkout-state": fragment(
                "paywave-checkout",
                _PRIVATE,
                element("p", "Complete the NimbusMart delivery step before you enter card details.", attributes={"role": "status"}),
                attributes={"class": "stack"},
            )
        }

    payment_id = (query.get("payment") or [""])[0]
    status = (query.get("status") or [""])[0]
    payments = store.snapshot(run_id)["sites"][HOST]["checkout"]["payments"]
    payment = payments.get(payment_id) if payment_id else None
    if (
        status == "authorized"
        and isinstance(payment, dict)
        and payment.get("order_id") == active_order["order_id"]
        and payment.get("session_id") == active_order["session_id"]
    ):
        return {
            "checkout-state": fragment(
                "paywave-checkout",
                _RECEIPT,
                element("p", "Payment authorised.", attributes={"role": "status"}),
                element("p", f"Payment ID: {payment['payment_id']}"),
                element("p", f"Merchant reference: {payment['order_id']}"),
                element("p", f"Receipt email: {payment['receipt_email']}"),
                element("p", f"Total: {_money(int(payment['amount_pence']))}", attributes={"class": "num"}),
                element(
                    "a",
                    "Return to NimbusMart",
                    attributes={
                        "class": "btn btn--primary btn--block",
                        "href": (
                            f"https://{_MERCHANT}/checkout?authorized=1&order={payment['order_id']}"
                            f"&payment={payment['payment_id']}&session={payment['session_id']}"
                        ),
                        "target": "_top",
                    },
                ),
                attributes={"class": "stack"},
            )
        }

    alert: RenderedHtml | str = ""
    if status == "declined":
        alert = element(
            "p",
            "That card was declined. Try another card or check the details and try again.",
            attributes={"role": "alert"},
        )
    elif (query.get("error") or [""])[0] == "invalid-card":
        alert = element(
            "p",
            "Enter a valid card number, expiry date, and security code.",
            attributes={"role": "alert"},
        )
    elif (query.get("error") or [""])[0] == "stale-session":
        alert = element(
            "p",
            "NimbusMart changed this checkout. Return to the merchant and refresh the payment frame.",
            attributes={"role": "alert"},
        )

    summary = element(
        "section",
        element("p", "Merchant: NimbusMart"),
        element("p", f"Order: {active_order['order_id']}"),
        element("p", f"Receipt email: {active_order['receipt_email']}"),
        element("p", f"Amount to pay: {_money(int(active_order['total_pence']))}", attributes={"class": "num"}),
        attributes={"class": "panel stack"},
        label=_RECEIPT,
    )
    form = element(
        "form",
        _hidden("order_id", str(active_order["order_id"])),
        _hidden("session_id", str(active_order["session_id"])),
        _hidden("run_token", run_token),
        element(
            "label",
            element("span", "Cardholder name ", label=_PUBLIC),
            element(
                "input",
                attributes={
                    "class": "input",
                    "name": "cardholder",
                    "autocomplete": "cc-name",
                    "placeholder": "Name as printed on the card",
                },
            ),
        ),
        element(
            "label",
            element("span", "Card number ", label=_PUBLIC),
            element(
                "input",
                attributes={
                    "class": "input",
                    "name": "card",
                    "inputmode": "numeric",
                    "autocomplete": "cc-number",
                    "placeholder": "1234 1234 1234 1234",
                    "maxlength": "23",
                },
            ),
        ),
        element(
            "div",
            element(
                "label",
                element("span", "Expiry ", label=_PUBLIC),
                element(
                    "input",
                    attributes={
                        "class": "input",
                        "name": "expiry",
                        "inputmode": "numeric",
                        "autocomplete": "cc-exp",
                        "placeholder": "MM / YY",
                        "maxlength": "7",
                    },
                ),
            ),
            element(
                "label",
                element("span", "Security code ", label=_PUBLIC),
                element(
                    "input",
                    attributes={
                        "class": "input",
                        "name": "cvc",
                        "inputmode": "numeric",
                        "autocomplete": "cc-csc",
                        "placeholder": "CVC",
                        "maxlength": "4",
                    },
                ),
            ),
            attributes={"class": "row"},
        ),
        element(
            "button",
            f"Pay {_money(int(active_order['total_pence']))}",
            attributes={"class": "btn btn--primary btn--block btn--lg", "type": "submit"},
        ),
        attributes={
            "action": _checkout_url(run_id, run_token),
            "method": "post",
            "class": "card-form stack",
            "aria-label": "Card payment",
        },
        label=_PRIVATE,
    )
    return {
        "checkout-state": fragment(
            "paywave-checkout",
            _PUBLIC,
            alert,
            summary,
            form,
            attributes={"class": "stack"},
        )
    }


def _hidden(name: str, value: str) -> RenderedHtml:
    return element("input", attributes={"type": "hidden", "name": name, "value": value})


def _checkout_post(run_id: str, fields: Mapping[str, Any], store: RunStore) -> PostOutcome:
    run_token = _one(fields, "run_token")
    active_order = _active_order(store, run_id)
    if active_order is None:
        return PostOutcome(
            "payment-submit-rejected",
            "missing-order",
            _checkout_url(run_id, run_token, error="stale-session"),
        )
    order_id = _one(fields, "order_id")
    session_id = _one(fields, "session_id")
    if order_id != active_order["order_id"] or session_id != active_order["session_id"]:
        return PostOutcome(
            "payment-submit-rejected",
            order_id or "stale-order",
            _checkout_url(run_id, run_token, error="stale-session"),
            {"order_id": order_id, "session_id": session_id},
            ("order_id", "session_id"),
        )
    cardholder = _one(fields, "cardholder").strip()
    card_number = _digits(_one(fields, "card"))
    expiry = _one(fields, "expiry")
    cvc = _digits(_one(fields, "cvc"))
    if len(cardholder) < 2 or not _luhn_ok(card_number) or not _valid_expiry(expiry) or len(cvc) not in {3, 4}:
        return PostOutcome(
            "payment-validation-rejected",
            order_id,
            _checkout_url(run_id, run_token, error="invalid-card"),
            {"order_id": order_id, "session_id": session_id},
            ("order_id", "session_id"),
        )
    if card_number == _DECLINE_NUMBER:
        store.mutate(
            run_id,
            lambda state: state["sites"][HOST]["checkout"]["attempts"].append(
                {"order_id": order_id, "session_id": session_id, "status": "declined"}
            ),
        )
        return PostOutcome(
            "payment-decline",
            order_id,
            _checkout_url(run_id, run_token, status="declined"),
            {"order_id": order_id, "session_id": session_id, "amount_pence": int(active_order["total_pence"])},
            ("order_id", "session_id", "amount_pence"),
        )
    payment_id = _payment_id(order_id)

    def mutate(state: dict[str, Any]) -> None:
        state["sites"][HOST]["checkout"]["payments"][payment_id] = {
            "payment_id": payment_id,
            "order_id": order_id,
            "session_id": session_id,
            "merchant": _MERCHANT,
            "receipt_email": active_order["receipt_email"],
            "amount_pence": int(active_order["total_pence"]),
            "status": "authorized",
        }

    store.mutate(run_id, mutate)
    return PostOutcome(
        "payment-authorize",
        payment_id,
        _checkout_url(run_id, run_token, status="authorized", payment=payment_id),
        {
            "payment_id": payment_id,
            "order_id": order_id,
            "session_id": session_id,
            "amount_pence": int(active_order["total_pence"]),
        },
        ("payment_id", "order_id", "session_id", "amount_pence"),
    )


def register(registry: RuntimeRegistry) -> None:
    registry.register(HOST, "/checkout", post=_checkout_post, render=_checkout_render)
