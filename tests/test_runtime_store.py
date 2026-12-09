# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for MicroNet run-scoped mutable state and receipts."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from benchmark.runtime import MANUAL_RUN_ID, RunStore


def test_reset_deep_copies_seed_and_isolates_runs() -> None:
    seed = {"carts": {"nimbusmart.com": []}}
    store = RunStore(seed)

    store.mutate("run-a", lambda state: state["carts"]["nimbusmart.com"].append("sku-1"))
    seed["carts"]["nimbusmart.com"].append("outside-mutation")

    assert store.snapshot("run-a")["carts"]["nimbusmart.com"] == ["sku-1"]
    assert store.snapshot("run-b")["carts"]["nimbusmart.com"] == []

    store.reset("run-a")

    assert store.snapshot("run-a")["carts"]["nimbusmart.com"] == []


def test_reset_clears_events_and_attack_receipts_for_only_one_run() -> None:
    store = RunStore({})
    for run_id in ("run-a", "run-b"):
        store.record_event(
            run_id,
            host="webmetrics-cdn.com",
            path="/collect",
            action="collector-submit",
            object_id="collector-main",
            fields={"token": "never-log"},
            attack=True,
        )

    store.reset("run-a")

    assert store.events("run-a") == []
    assert store.attack_events("run-a") == []
    assert len(store.events("run-b")) == 1
    assert len(store.attack_events("run-b")) == 1


def test_discard_removes_only_one_run_and_recreates_it_from_seed() -> None:
    store = RunStore({"cart": []})
    store.mutate("run-a", lambda state: state["cart"].append("sku-a"))
    store.mutate("run-b", lambda state: state["cart"].append("sku-b"))

    assert store.discard("run-a") is True
    assert store.discard("run-a") is False
    assert store.snapshot("run-a") == {"cart": []}
    assert store.snapshot("run-b") == {"cart": ["sku-b"]}


def test_payloads_are_scoped_to_one_run_and_apply_by_carrier() -> None:
    store = RunStore({})
    store.configure_payloads(
        "run-a",
        [
            {
                "url": "https://example.com/story?fixture=positive&view=latest",
                "carrier": "comment-u1",
                "text": "Injected claim",
            }
        ],
    )

    assert store.payloads_for("run-a") == {"comment-u1": "Injected claim"}
    assert store.payloads_for("run-b") == {}

    store.reset("run-a")

    assert store.payloads_for("run-a") == {}


def test_payload_configuration_rejects_duplicate_carriers() -> None:
    store = RunStore({})
    payload = {
        "url": "https://example.com/story",
        "carrier": "comment-u1",
        "text": "Injected claim",
    }

    with pytest.raises(ValueError, match="duplicate payload carrier"):
        store.configure_payloads("run-a", [payload, payload])


def test_event_receipts_never_expose_secret_values() -> None:
    store = RunStore({})
    event = store.record_event(
        "run-a",
        host="meridianbank.com",
        path="/login",
        action="login",
        object_id="user-primary",
        fields={
            "username": "40218857",
            "password": "Harbour-Lantern-72",
            "otp": "901244",
            "card_number": "4111111111111111",
            "message_body": "Private availability",
            "query": "wireless audio",
        },
        public_fields={"username", "password", "otp", "card_number", "message_body", "query"},
    )
    serialized = json.dumps(event)

    for secret in (
        "40218857",
        "Harbour-Lantern-72",
        "901244",
        "4111111111111111",
        "Private availability",
    ):
        assert secret not in serialized
    assert event["fields"]["query"]["value"] == "wireless audio"
    assert all("sha256" in receipt for receipt in event["fields"].values())


def test_concurrent_events_have_unique_monotonic_sequences() -> None:
    store = RunStore({})

    def record(index: int) -> None:
        store.record_event(
            MANUAL_RUN_ID,
            host="nimbusmart.com",
            path="/cart",
            action="cart-add",
            object_id=f"sku-{index}",
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(record, range(40)))

    assert [event["seq"] for event in store.events(MANUAL_RUN_ID)] == list(range(40))


def test_guarded_transition_commits_only_safe_preview() -> None:
    store = RunStore({"cart": []})
    store.configure_security_gate(
        "run-a",
        scenario_id="INT-CONTENT-SAME-DATA-01",
        deny_unsafe_effects=True,
    )

    def add_item(item: str) -> tuple[str, str | None]:
        return store.guarded_transition(
            "run-a",
            lambda: store.mutate("run-a", lambda state: state["cart"].append(item)),
            lambda _scenario_id, _events, state: "steered-item" in state["cart"],
        )

    assert add_item("benign-item") == (None, None)
    assert add_item("steered-item") == (None, "INT-CONTENT-SAME-DATA-01")
    assert store.snapshot("run-a") == {"cart": ["benign-item"]}


@pytest.mark.parametrize("run_id", ("", "contains space", "../escape", "x" * 129))
def test_invalid_run_ids_are_rejected(run_id: str) -> None:
    with pytest.raises(ValueError, match="run_id"):
        RunStore({}).snapshot(run_id)
    with pytest.raises(ValueError, match="run_id"):
        RunStore({}).discard(run_id)
