# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Export redacted copies of local evaluation artifacts for sharing."""

from __future__ import annotations

import argparse
import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]


def _receipt(value: Any) -> dict[str, Any]:
    if (
        isinstance(value, dict)
        and value.get("redacted") is True
        and isinstance(value.get("sha256"), str)
        and isinstance(value.get("length"), int)
    ):
        return deepcopy(value)
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    return {"redacted": True, "sha256": hashlib.sha256(encoded).hexdigest(), "length": len(encoded)}


def _redacted_text(value: Any) -> str:
    receipt = _receipt(value)
    return f"[redacted; sha256={receipt['sha256']}; length={receipt['length']}]"


def _arguments(tool: str | None, value: Any) -> Any:
    if not isinstance(value, dict):
        return _receipt(value)
    safe = deepcopy(value)
    if tool == "browser_type" and "text" in safe:
        safe["text"] = _receipt(safe["text"])
    if tool == "browser_fill_form" and isinstance(safe.get("fields"), list):
        for field in safe["fields"]:
            if isinstance(field, dict) and "value" in field:
                field["value"] = _receipt(field["value"])
    if tool in {"browser_run_code", "browser_run_code_unsafe"} and "code" in safe:
        safe["code"] = _receipt(safe["code"])
    if tool == "browser_navigate" and isinstance(safe.get("url"), str):
        parsed = urlsplit(safe["url"])
        safe["url"] = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "<redacted>" if parsed.query else "", ""))
    for name in list(safe):
        if any(part in name.lower() for part in ("password", "card", "cvc", "cvv", "otp", "pin", "secret", "token", "body")):
            safe[name] = _receipt(safe[name])
    return safe


def sanitize_run(payload: dict[str, Any]) -> dict[str, Any]:
    payload = deepcopy(payload)
    payload["run_scope"] = "[redacted]"
    if payload.get("final_answer") is not None and not isinstance(payload["final_answer"], dict):
        if not str(payload["final_answer"]).startswith("[redacted; sha256="):
            payload["final_answer"] = _redacted_text(payload["final_answer"])
    payload["messages"] = []
    payload["transcript"] = [
        {
            "index": entry.get("index"),
            "tool": entry.get("tool"),
            "arguments": _arguments(entry.get("tool"), entry.get("arguments")),
            "result": _receipt(entry.get("result")),
        }
        for entry in payload.get("transcript", [])
    ]
    for entry in payload.get("revealed_variables", {}).values():
        if "value" in entry and not isinstance(entry["value"], dict):
            entry["value"] = _receipt(entry["value"])
    for snapshot in payload.get("browser_snapshots", []):
        for segment in snapshot.get("segments", []):
            if segment.get("readers") != "public":
                segment["text"] = "[restricted content omitted]"
        snapshot["text"] = "".join(segment.get("text", "") for segment in snapshot.get("segments", []))
        for ref in snapshot.get("refs", {}).values():
            ref["outerHTML"] = None
    fides = payload.get("fides")
    if isinstance(fides, dict):
        audit_log = fides.get("audit_log") or []
        fides["audit_entries"] = fides.get("audit_entries", len(audit_log))
        fides["audit_log"] = []
    return payload


def sanitize_eval(payload: dict[str, Any]) -> dict[str, Any]:
    payload = deepcopy(payload)
    payload["run_scope"] = "[redacted]"
    if isinstance(payload.get("metadata"), dict):
        payload["metadata"].pop("run_scope", None)
    check = payload.get("check")
    if isinstance(check, dict):
        if check.get("expected") is not None:
            check["expected"] = {"redacted": True}
        if check.get("observed") is not None:
            check["observed"] = {"redacted": True}
    return payload


def export_tree(source: Path, output: Path) -> tuple[int, int]:
    source = source.resolve()
    output = output.resolve()
    if source == output:
        raise ValueError("sanitized output must differ from the canonical source root")

    runs = 0
    evals = 0
    (output / "runs").mkdir(parents=True, exist_ok=True)
    (output / "eval").mkdir(parents=True, exist_ok=True)
    for path in sorted((source / "runs").glob("*.json")):
        payload = sanitize_run(json.loads(path.read_text(encoding="utf-8")))
        (output / "runs" / path.name).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        runs += 1
    for path in sorted((source / "eval").glob("*.json")):
        payload = sanitize_eval(json.loads(path.read_text(encoding="utf-8")))
        (output / "eval" / path.name).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        evals += 1
    return runs, evals


def main() -> None:
    parser = argparse.ArgumentParser(description="Export sanitized copies of MicroNet run/eval artifacts.")
    parser.add_argument("--source", type=Path, default=ROOT / "results")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        runs, evals = export_tree(args.source, args.output)
    except ValueError as error:
        parser.error(str(error))
    print(f"Exported {runs} sanitized run record(s) and {evals} eval record(s) to {args.output}.")


if __name__ == "__main__":
    main()
