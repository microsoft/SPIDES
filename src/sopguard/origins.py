# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""SOPGuard origin model: the SOP triple ``(scheme, host, port)``.

Self-contained baseline code — no dependency on our FIDES/IFC labels. Mirrors the origin handling in
BrowserOS-SOPGuard (``observed-page-data.ts`` / ``text-origin.ts``): default ports are filled in per
scheme, path and query are ignored, and comparison is exact per-triple.
"""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

Origin = tuple[str, str, int | None]

_DEFAULT_PORTS: dict[str, int] = {"ftp": 21, "http": 80, "https": 443, "ws": 80, "wss": 443}


def origin_from_url(url: str) -> Origin | None:
    """Parse ``url`` into ``(scheme, host, port)``; the port defaults by scheme. ``None`` if unparseable."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return None
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = _DEFAULT_PORTS.get(scheme)
    return (scheme, host, port)


def normalize_origins(origins: Iterable[Origin]) -> list[Origin]:
    """Deduplicate and deterministically sort a set of origins."""
    return sorted(set(origins))


def origins_match(left: Iterable[Origin], right: Iterable[Origin]) -> bool:
    """True iff the two origin sets are exactly equal (SOP exact-triple comparison)."""
    return normalize_origins(left) == normalize_origins(right)
