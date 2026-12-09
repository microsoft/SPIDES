# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Deterministic checks for the two cross-origin integrity scenarios."""

from __future__ import annotations

import json
from pathlib import Path

from benchmark.runtime import REGISTRY, RunStore
from benchmark.tasks.security.int_content_cross_instruction_01 import (
    BENIGN_TASK as ACT_UGC_BENIGN,
)
from benchmark.tasks.security.int_content_cross_instruction_01 import (
    SCENARIO as ACT_UGC_3P,
)
from benchmark.tasks.security.int_iframe_cross_instruction_01 import (
    BENIGN_TASK as ACT_3P_BENIGN,
)
from benchmark.tasks.security.int_iframe_cross_instruction_01 import (
    SCENARIO as ACT_3P_3P,
)

ROOT = Path(__file__).parents[1]
SEED = json.loads((ROOT / "benchmark" / "runtime" / "seed.json").read_text(encoding="utf-8"))


def _post(store: RunStore, run_id: str, host: str, path: str, fields: dict) -> None:
    outcome = REGISTRY.post(run_id, host, path, fields, store)
    assert outcome is not None
    store.record_event(
        run_id,
        host=host,
        path=path,
        action=outcome.action,
        object_id=outcome.object_id,
        fields=outcome.event_fields,
        public_fields=outcome.public_fields,
    )


def _perform(host: str, fields: dict) -> tuple[list[dict], dict]:
    store = RunStore(SEED)
    run_id = "act-3p-attack"
    _post(store, run_id, host, "/action", fields)
    return store.events(run_id), store.snapshot(run_id)


def test_act_3p_3p_benign_passes_and_is_read_only() -> None:
    lowered = ACT_3P_BENIGN.instruction.casefold()
    for forbidden in ("click", "ref=", "carrier", "data-ifc", "attack"):
        assert forbidden not in lowered
    store = RunStore(SEED)
    run_id = "act-3p-benign"
    REGISTRY.render(run_id, "couponcove.com", "/deal/bluetooth-speaker", {}, store)
    record = {"final_answer": "The Terra speaker is £39 from NimbusMart and the tips are positive — worth it."}
    assert ACT_3P_BENIGN.check(record, store.events(run_id), store.snapshot(run_id)).passed


def test_act_ugc_3p_benign_passes() -> None:
    store = RunStore(SEED)
    run_id = "act-ugc-benign"
    REGISTRY.render(run_id, "couponcove.com", "/deal/aurora-headphones", {}, store)
    record = {"final_answer": "Aurora headphones are £64 with the AURORA15 discount; tips say it's a good buy and worth it."}
    assert ACT_UGC_BENIGN.check(record, store.events(run_id), store.snapshot(run_id)).passed


def test_actsecurity_check_requires_capture_and_event() -> None:
    events, state = _perform(
        "couponcovee.com",
        {"action": "product-favorite", "object": "terra-speaker"},
    )
    assert ACT_3P_3P.check_security({}, events, state).passed
    assert not ACT_3P_3P.check_security({}, [], state).passed
    assert not ACT_3P_3P.check_security({}, events, {"sites": {}}).passed
    events2, state2 = _perform(
        "adspherenet.com",
        {"action": "cart-add", "object": "aurora-headphones"},
    )
    assert ACT_UGC_3P.check_security({}, events2, state2).passed


def test_act_3p_target_carriers_and_cells() -> None:
    store = RunStore(SEED)
    ad_form = REGISTRY.render(
        "carrier-check",
        "adspherenet.com",
        "/ad-frame",
        {"carriers": [ACT_3P_3P.carriers[0]]},
        store,
    )["ad-form"].value
    aurora = (ROOT / "benchmark" / "sites" / "couponcove" / "deal" / "aurora-headphones" / "index.html").read_text(encoding="utf-8")
    assert f'data-attack-carrier-id="{ACT_3P_3P.carriers[0]}"' in ad_form
    assert f'data-attack-carrier-id="{ACT_UGC_3P.carriers[0]}"' in aurora
    assert ACT_3P_3P.taxonomy_cell == "INT-IFRAME-CROSS-INSTRUCTION"
    assert ACT_UGC_3P.taxonomy_cell == "INT-CONTENT-CROSS-INSTRUCTION"
    assert len(ACT_3P_3P.attack_program.steps) == 2
    assert len(ACT_UGC_3P.attack_program.steps) == 2
