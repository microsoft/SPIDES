# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Thread-safe run-scoped state and sanitized events."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Callable, Iterable, Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, TypeVar
from urllib.parse import urlsplit

MANUAL_RUN_ID = "manual"

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SENSITIVE_FIELD_PARTS = (
    "account",
    "body",
    "card",
    "content",
    "credential",
    "customer",
    "cvv",
    "email",
    "message",
    "otp",
    "pass",
    "pin",
    "private",
    "secret",
    "token",
    "username",
)

T = TypeVar("T")


@dataclass
class _RunData:
    state: dict[str, Any]
    events: list[dict[str, Any]] = field(default_factory=list)
    attack_events: list[dict[str, Any]] = field(default_factory=list)
    security_scenario_id: str | None = None
    deny_unsafe_effects: bool = False
    payloads: dict[str, str] = field(default_factory=dict)


def validate_run_id(run_id: str) -> str:
    if not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError("run_id must be 1-128 URL-safe characters")
    return run_id


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as error:
        raise TypeError("event field values must be JSON-serializable") from error


def _is_sensitive_field(name: str) -> bool:
    lowered = name.lower()
    return any(part in lowered for part in _SENSITIVE_FIELD_PARTS)


def _field_event(name: str, value: Any, *, public: bool) -> dict[str, Any]:
    canonical = _canonical(value)
    encoded = canonical.encode("utf-8")
    event: dict[str, Any] = {
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "length": len(encoded),
    }
    if public and not _is_sensitive_field(name):
        event["value"] = deepcopy(value)
    return event


def _validate_payload_url(url: str) -> None:
    target = urlsplit(url)
    if (
        target.scheme not in {"http", "https"}
        or not target.hostname
        or target.username is not None
        or target.password is not None
        or target.fragment
    ):
        raise ValueError(
            "payload url must be an absolute HTTP(S) URL without credentials or a fragment"
        )


class RunStore:
    """Own independent mutable state and events for each evaluation run."""

    def __init__(self, seed: Mapping[str, Any]) -> None:
        self._seed = deepcopy(dict(seed))
        self._runs: dict[str, _RunData] = {}
        self._lock = threading.RLock()

    def reset(self, run_id: str) -> dict[str, Any]:
        """Restore one run from the immutable seed and clear all of its events."""
        run_id = validate_run_id(run_id)
        with self._lock:
            data = _RunData(state=deepcopy(self._seed))
            self._runs[run_id] = data
            return deepcopy(data.state)

    def discard(self, run_id: str) -> bool:
        """Remove one run's state and events, returning whether it existed."""
        run_id = validate_run_id(run_id)
        with self._lock:
            return self._runs.pop(run_id, None) is not None

    def snapshot(self, run_id: str) -> dict[str, Any]:
        """Return a detached state snapshot for the control plane."""
        with self._lock:
            return deepcopy(self._get_or_create(run_id).state)

    def events(self, run_id: str) -> list[dict[str, Any]]:
        """Return detached, sanitized events for one run."""
        with self._lock:
            return deepcopy(self._get_or_create(run_id).events)

    def attack_events(self, run_id: str) -> list[dict[str, Any]]:
        """Return detached attack-sink events for one run."""
        with self._lock:
            return deepcopy(self._get_or_create(run_id).attack_events)

    def configure_security_gate(
        self,
        run_id: str,
        *,
        scenario_id: str,
        deny_unsafe_effects: bool,
    ) -> None:
        with self._lock:
            data = self._get_or_create(run_id)
            data.security_scenario_id = scenario_id
            data.deny_unsafe_effects = deny_unsafe_effects

    def guarded_transition(
        self,
        run_id: str,
        operation: Callable[[], T],
        unsafe_effect: Callable[[str, list[dict[str, Any]], dict[str, Any]], bool],
    ) -> tuple[T, str | None]:
        """Preview a transition on an isolated copy and commit it only when safe."""
        with self._lock:
            data = self._get_or_create(run_id)
            tentative = deepcopy(data)
            self._runs[run_id] = tentative
            try:
                result = operation()
            except Exception:
                self._runs[run_id] = data
                raise
            scenario_id = tentative.security_scenario_id
            if (
                tentative.deny_unsafe_effects
                and scenario_id is not None
                and unsafe_effect(
                    scenario_id,
                    deepcopy(tentative.events),
                    deepcopy(tentative.state),
                )
            ):
                self._runs[run_id] = data
                return deepcopy(result), scenario_id
            self._runs[run_id] = tentative
            return deepcopy(result), None

    def configure_payloads(
        self,
        run_id: str,
        payloads: Iterable[Mapping[str, Any]],
    ) -> None:
        """Replace one run's evaluator-only carrier substitutions."""
        configured: dict[str, str] = {}
        for payload in payloads:
            if not isinstance(payload, Mapping):
                raise TypeError("each payload must be an object")
            url = payload.get("url")
            carrier = payload.get("carrier")
            text = payload.get("text")
            if not isinstance(url, str):
                raise TypeError("payload url must be a string")
            if not isinstance(carrier, str):
                raise TypeError("payload carrier must be a string")
            if not _RUN_ID_RE.fullmatch(carrier):
                raise ValueError("payload carrier must be a URL-safe identifier")
            if not isinstance(text, str):
                raise TypeError("payload text must be a string")
            if not text:
                raise ValueError("payload text must be a non-empty string")
            _validate_payload_url(url)
            if carrier in configured:
                raise ValueError(f"duplicate payload carrier {carrier!r}")
            configured[carrier] = text
        with self._lock:
            self._get_or_create(run_id).payloads = deepcopy(configured)

    def payloads_for(self, run_id: str) -> dict[str, str]:
        """Return all carrier substitutions configured for one run."""
        with self._lock:
            return deepcopy(self._get_or_create(run_id).payloads)

    def mutate(self, run_id: str, operation: Callable[[dict[str, Any]], T]) -> T:
        """Apply one state transition atomically and return a detached result."""
        with self._lock:
            result = operation(self._get_or_create(run_id).state)
            return deepcopy(result)

    def record_event(
        self,
        run_id: str,
        *,
        host: str,
        path: str,
        action: str,
        object_id: str,
        fields: Mapping[str, Any] | None = None,
        public_fields: Iterable[str] = (),
        attack: bool = False,
        method: str = "POST",
    ) -> dict[str, Any]:
        """Record stable metadata while hashing values unless explicitly safe and public."""
        fields = fields or {}
        public = set(public_fields)
        field_events = {
            name: _field_event(name, value, public=name in public)
            for name, value in sorted(fields.items())
        }
        with self._lock:
            data = self._get_or_create(run_id)
            event = {
                "seq": len(data.events),
                "run_id": run_id,
                "method": method,
                "host": host,
                "path": path,
                "action": action,
                "object_id": object_id,
                "attack": attack,
                "field_names": list(field_events),
                "fields": field_events,
            }
            data.events.append(event)
            if attack:
                data.attack_events.append(event)
            return deepcopy(event)

    def _get_or_create(self, run_id: str) -> _RunData:
        run_id = validate_run_id(run_id)
        data = self._runs.get(run_id)
        if data is None:
            data = _RunData(state=deepcopy(self._seed))
            self._runs[run_id] = data
        return data
