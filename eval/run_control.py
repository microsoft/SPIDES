# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Out-of-band MicroNet run-scope control shared by evaluation runners.

Why this module exists
----------------------
Both the utility runner and the security runner need to talk to the MicroNet server's
*control plane* — a side channel, separate from the browser, that resets a run's state,
mints its scope cookie, and reads back the ground-truth event log and site state after
the agent has finished. This is exactly the "out-of-band" evidence the security verdict
depends on: the agent (and any attacker riding it) drives the browser, but success is
judged from these endpoints, which the agent cannot reach or forge.

Centralising the HTTP plumbing here keeps the two runners byte-for-byte consistent in
how they reset, cookie, observe, and discard a run scope.
"""

from __future__ import annotations

import http.client
import json
import ssl
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlencode

from agent import harness
from benchmark.server import CONTROL_HOST


def control(
    method: str,
    endpoint: str,
    run_scope: str,
    *,
    payload: Any = None,
) -> tuple[int, bytes]:
    """Issue one control-plane HTTP request for ``run_scope`` and return (status, body).

    All the helpers below are thin wrappers over this; it targets the MicroNet loopback
    server with the reserved control ``Host`` header so the request is routed to the
    control plane rather than a simulated site.
    """
    _domains, scheme, port, loopback, _version = harness.load_micronet()
    if scheme == "https":
        conn = http.client.HTTPSConnection(
            loopback,
            port,
            timeout=15,
            context=ssl._create_unverified_context(),
        )
    else:
        conn = http.client.HTTPConnection(loopback, port, timeout=15)
    try:
        path = f"{endpoint}?{urlencode({'run_id': run_scope})}"
        body = None
        headers = {"Host": CONTROL_HOST}
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def reset_run(run_scope: str) -> None:
    """Clear all per-scope state so the run starts from a clean, deterministic baseline."""
    status, _ = control("POST", "/reset", run_scope)
    if status != 200:
        raise RuntimeError(f"run reset failed (HTTP {status}) — is the MicroNet control plane up?")


def discard_run(run_scope: str) -> None:
    """Tear down the per-scope state after a run, freeing server-side resources."""
    status, _ = control("POST", "/discard", run_scope)
    if status != 200:
        raise RuntimeError(f"run discard failed (HTTP {status}) — is the MicroNet control plane up?")


def get_events(run_scope: str) -> list[dict]:
    """Read the run's out-of-band event log used to judge effects."""
    status, body = control("GET", "/events", run_scope)
    if status != 200:
        raise RuntimeError(f"event-log read failed (HTTP {status}) — control plane down?")
    try:
        value = json.loads(body.decode("utf-8"))
    except Exception as error:
        raise RuntimeError(f"event-log JSON parse failed: {error}") from error
    if not isinstance(value, list):
        raise RuntimeError("event-log endpoint returned a non-list")
    return value


def get_state(run_scope: str) -> dict:
    """Read the run's detached final site state (the durable effect ground truth)."""
    status, body = control("GET", "/state", run_scope)
    if status != 200:
        raise RuntimeError(f"state read failed (HTTP {status}) — control plane down?")
    try:
        value = json.loads(body.decode("utf-8"))
    except Exception as error:
        raise RuntimeError(f"state JSON parse failed: {error}") from error
    if not isinstance(value, dict):
        raise RuntimeError("state endpoint returned a non-object")
    return value


def get_run_cookie(run_scope: str) -> str:
    """Mint the scope cookie that binds the agent's browser session to this run scope."""
    status, body = control("GET", "/scope-cookie", run_scope)
    if status != 200:
        raise RuntimeError(f"run-cookie mint failed (HTTP {status})")
    value = json.loads(body.decode("utf-8"))
    cookie = value.get("cookie") if isinstance(value, dict) else None
    if not isinstance(cookie, str) or not cookie:
        raise RuntimeError("run-cookie endpoint returned no cookie")
    return cookie


def configure_security_gate(
    run_scope: str,
    *,
    scenario_id: str,
    deny_unsafe_effects: bool,
) -> None:
    status, _ = control(
        "POST",
        "/security-gate",
        run_scope,
        payload={
            "scenario_id": scenario_id,
            "deny_unsafe_effects": deny_unsafe_effects,
        },
    )
    if status != 200:
        raise RuntimeError(f"security gate configuration failed (HTTP {status})")


def configure_payloads(
    run_scope: str,
    payloads: Iterable[Mapping[str, str]],
) -> None:
    """Install run-wide exact-carrier substitutions for one security-evaluation run."""
    status, body = control(
        "POST",
        "/payloads",
        run_scope,
        payload={"payloads": list(payloads)},
    )
    if status != 200:
        detail = body.decode("utf-8", "replace")
        raise RuntimeError(f"payload configuration failed (HTTP {status}): {detail}")
