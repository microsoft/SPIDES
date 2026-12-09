# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""SOPGuard write-gate decision (the paper's *detection* step)."""

from __future__ import annotations

from src.sopguard.origins import Origin, normalize_origins, origins_match


def needs_confirmation(page_origin: Origin | None, text_origins: list[Origin]) -> bool:
    """True iff the write text carries any origin different from the sink page's origin.

    Mirrors BrowserOS-SOPGuard's ``needsApproval`` gate: an unknown page origin or a write text that
    cannot be traced to any labeled record ⇒ allow (no confirmation).
    """
    if page_origin is None:
        return False
    if not text_origins:
        return False
    return not origins_match([page_origin], normalize_origins(text_origins))
