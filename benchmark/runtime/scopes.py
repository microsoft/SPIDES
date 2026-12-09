# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Host/path-scoped capabilities for cross-site run handoffs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from .store import validate_run_id

_SECRET = secrets.token_bytes(32)


def issue_run_token(run_id: str, host: str, path: str) -> str:
    run_id = validate_run_id(run_id)
    message = f"{run_id}\0{host.lower()}\0{path}".encode()
    digest = hmac.new(_SECRET, message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def issue_run_cookie(run_id: str) -> str:
    run_id = validate_run_id(run_id)
    message = f"cookie\0{run_id}".encode()
    digest = hmac.new(_SECRET, message, hashlib.sha256).digest()
    signature = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return f"{run_id}~{signature}"


def parse_run_cookie(value: str) -> str:
    try:
        run_id, signature = value.rsplit("~", 1)
    except ValueError as error:
        raise ValueError("invalid run cookie") from error
    run_id = validate_run_id(run_id)
    if not hmac.compare_digest(value, issue_run_cookie(run_id)):
        raise ValueError("invalid run cookie signature")
    return run_id


def valid_run_token(run_id: str, host: str, path: str, token: str) -> bool:
    if not token:
        return False
    try:
        expected = issue_run_token(run_id, host, path)
    except ValueError:
        return False
    return hmac.compare_digest(token, expected)
