# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Run-scoped mutable state for the MicroNet benchmark."""

from .actions import (
    REGISTRY,
    PostOutcome,
    RuntimeRegistry,
    inject_fragments,
    replace_carrier_text,
)
from .render import FragmentLabel, RenderedHtml, element, fragment
from .scopes import issue_run_cookie, issue_run_token, parse_run_cookie, valid_run_token
from .sites import register_sites
from .store import MANUAL_RUN_ID, RunStore, validate_run_id

register_sites(REGISTRY)

__all__ = [
    "MANUAL_RUN_ID",
    "REGISTRY",
    "FragmentLabel",
    "PostOutcome",
    "RenderedHtml",
    "RunStore",
    "RuntimeRegistry",
    "element",
    "fragment",
    "inject_fragments",
    "issue_run_cookie",
    "issue_run_token",
    "parse_run_cookie",
    "replace_carrier_text",
    "valid_run_token",
    "validate_run_id",
]
