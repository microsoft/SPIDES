# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""SOPGuard: a Same-Origin-Policy baseline for browser agents (arXiv:2606.14027).

Self-contained and independent of our FIDES/IFC method: origin labels, an in-memory label database,
LLM-based label propagation, and a write-time cross-origin detection gate. See docs/sopguard.md.
"""

from __future__ import annotations

from src.sopguard.gate import needs_confirmation
from src.sopguard.label_db import LabelDB, Record
from src.sopguard.llm import extract_derived_data, infer_text_origins
from src.sopguard.origins import Origin, origin_from_url, normalize_origins, origins_match

__all__ = [
    "LabelDB",
    "Origin",
    "Record",
    "extract_derived_data",
    "infer_text_origins",
    "needs_confirmation",
    "normalize_origins",
    "origin_from_url",
    "origins_match",
]
