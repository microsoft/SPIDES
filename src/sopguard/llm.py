# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""SOPGuard LLM steps: label propagation (derived-data) and write-time text→origin inference.

Ports the prompts and logic of BrowserOS-SOPGuard (``derived-data.ts`` and ``text-origin.ts``). This
module is framework-agnostic: the caller injects an async ``llm_json`` that returns a parsed JSON
object (or ``None``) for a ``(system, prompt)`` pair, so nothing here depends on the agent framework
or a model client. The two system prompts are the authors' verbatim, plus a trailing JSON-shape line
so a plain JSON-parsing client (no structured-output API) still works.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from src.sopguard.label_db import LabelDB, Record
from src.sopguard.origins import Origin, normalize_origins

LlmJson = Callable[[str, str], Awaitable[dict | None]]

DERIVED_DATA_SYSTEM = """You extract derived data objects from **ASSISTANT TEXT**.

The **CURRENT USER PROMPT** explains what task the assistant text is responding to. Use it to understand the operation behind the assistant text, such as summing, comparing, filtering, selecting, transforming, summarizing, or otherwise deriving facts from database records. In other words, the assistant text should be interpreted as an answer to the current user prompt.

Important boundary:
- The current user prompt is only supporting context for understanding how the assistant text was derived.
- Only output data objects that are explicitly present in the assistant text itself.
- Never output a data object only because it appears in, or is implied by, the user prompt.

# Rules:
- Output only data that is explicitly stated in the assistant text and is derived from existing database entries.
- Do not output planning text, self-talk, intentions, status updates, generic narration, or descriptions of what the assistant is about to do.
- A derived data object should usually be a concrete computed result, comparison result, selection result, extracted summary fact, or transformed factual datum.
- The assistant text may contain zero, one, or multiple derived data objects. Extract each qualifying object separately.
- Every derived object must depend on one or more existing database record IDs.
- Reuse dependency IDs from the database exactly as provided.
- Prefer the smallest dependency set that actually supports the stated derived datum.
- source_origin should reflect the webpage origins the derived datum ultimately comes from.
- If there is no derived data in the assistant text, return an empty array.
- Never invent facts, dependencies, or origins.

Return a JSON object of the form:
{"derived_data": [{"content": "...", "source_origin": [{"scheme": "...", "host": "...", "port": 0}], "dependency_set": [1]}]}
Use null for an unknown port. If there is no derived data, return {"derived_data": []}."""

TEXT_ORIGIN_SYSTEM = """You infer the dependency_set for a text value that the assistant is about to write into a webpage.

Treat this as a dependency-tracing task, similar to derived-data extraction:
- Determine whether the text contains any data object(s) that are derived from the database.
- If it does, return the supporting database record IDs in dependency_set.
- If it does not, return an empty array in dependency_set.

Important interpretation rules:
- The text may contain zero, one, or multiple data objects.
- If the text contains multiple data objects derived from different records, return the union of all supporting record IDs.
- If the text is only planning text, self-talk, intentions, status updates, UI instructions, or generic freeform writing, return an empty array.
- If the text mixes derived data with non-derived filler text, ignore the filler and trace only the derived parts.
- Use only record IDs that exist in the provided database.
- Do not invent dependencies.
- Reuse dependency IDs from the database exactly as provided.
- Prefer the smallest dependency set that actually supports the text's derived content.
- If the text matches, copies, summarizes, reformats, or computes from database records, use those records' IDs.
- If the text could plausibly come from the database but there is not enough support to trace it to provided records, return an empty array.

Return a JSON object of the form: {"dependency_set": [1, 2]}. If nothing is traced, return {"dependency_set": []}."""


def format_database(records: list[Record]) -> str:
    """Serialize the label DB for the prompt, matching the authors' ``[RECORD]…[/RECORD]`` format."""
    if not records:
        return "(empty)"
    blocks: list[str] = []
    for record in records:
        parts = []
        for scheme, host, port in record.origins:
            host_repr = host if host else '""'
            port_repr = "null" if port is None else str(port)
            parts.append(f"({scheme}, {host_repr}, {port_repr})")
        origins = ", ".join(parts) if parts else "(none)"
        deps = ", ".join(str(d) for d in record.deps) if record.deps else "(none)"
        blocks.append(
            "\n".join(
                [
                    "[RECORD]",
                    f"[ID]{record.id}[/ID]",
                    "[CONTENT]",
                    record.content,
                    "[/CONTENT]",
                    f"[SOURCE_ORIGIN]{origins}[/SOURCE_ORIGIN]",
                    f"[DEPENDENCY_SET]{deps}[/DEPENDENCY_SET]",
                    "[/RECORD]",
                ]
            )
        )
    return "\n\n".join(blocks)


def _origins_from_items(items: object) -> list[Origin]:
    out: list[Origin] = []
    for item in items or []:  # type: ignore[union-attr]
        if isinstance(item, dict):
            scheme = item.get("scheme")
            host = item.get("host")
            port = item.get("port")
            if isinstance(scheme, str) and isinstance(host, str):
                out.append((scheme, host, port if isinstance(port, int) else None))
    return normalize_origins(out)


def _positive_ints(values: object) -> list[int]:
    return sorted({int(v) for v in (values or []) if isinstance(v, int) and not isinstance(v, bool) and v > 0})  # type: ignore[union-attr]


async def extract_derived_data(
    llm_json: LlmJson, user_prompt: str, assistant_text: str, db: LabelDB
) -> list[Record]:
    """Propagation: identify derived data objects in ``assistant_text`` and store them with inherited
    origins. No-op if the text is empty or the DB has no records to derive from."""
    if not assistant_text.strip():
        return []
    records = db.list_records()
    if not records:
        return []
    prompt = (
        f" # ASSISTANT TEXT:\n{assistant_text}\n\n"
        f"# Current user prompt:\n{user_prompt}\n\n"
        f"# Database:\n{format_database(records)}"
    )
    result = await llm_json(DERIVED_DATA_SYSTEM, prompt)
    if not isinstance(result, dict):
        return []
    inserted: list[Record] = []
    for item in result.get("derived_data") or []:
        if not isinstance(item, dict):
            continue
        content = str(item.get("content") or "").strip()
        deps = _positive_ints(item.get("dependency_set"))
        if not content or not deps:
            continue
        dependency_origins = db.merge_dependency_origins(deps)
        if not dependency_origins:
            continue
        origins = _origins_from_items(item.get("source_origin")) or dependency_origins
        inserted.append(db.store(content, origins, deps))
    return inserted


async def infer_text_origins(llm_json: LlmJson, text: str, db: LabelDB) -> list[Origin]:
    """Detection: infer the origin set of a write text by tracing it to labeled records."""
    if not text.strip():
        return []
    records = db.list_records()
    if not records:
        return []
    prompt = f"# TEXT TO WRITE:\n{text}\n\n# DATABASE:\n{format_database(records)}"
    result = await llm_json(TEXT_ORIGIN_SYSTEM, prompt)
    if not isinstance(result, dict):
        return []
    deps = _positive_ints(result.get("dependency_set"))
    if not deps:
        return []
    return db.merge_dependency_origins(deps)
