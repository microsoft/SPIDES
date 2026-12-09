# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""In-process origin-label database for SOPGuard (the paper's ``observed_page_data``).

Records each read/derived data object with its origin-label set and dependency set. Per-run and
in-memory (no SQLite); entirely separate from our FIDES variable store. Deduplicates on
``(content, origins)`` exactly like BrowserOS-SOPGuard's ``storeObservedData``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from src.sopguard.origins import Origin, normalize_origins


@dataclass(frozen=True, slots=True)
class Record:
    """One labeled data object: ``e = (id, content, origins, deps)``."""

    id: int
    content: str
    origins: tuple[Origin, ...]
    deps: tuple[int, ...]


class LabelDB:
    """Append-only, content-deduplicated store of labeled data objects for one run."""

    def __init__(self) -> None:
        self._records: list[Record] = []
        self._next_id = 1

    def store(self, content: str, origins: Iterable[Origin], deps: Iterable[int] = ()) -> Record:
        norm = tuple(normalize_origins(origins))
        dep_tuple = tuple(sorted({int(d) for d in deps}))
        for record in self._records:
            if record.content == content and record.origins == norm:
                return record
        record = Record(self._next_id, content, norm, dep_tuple)
        self._records.append(record)
        self._next_id += 1
        return record

    def list_records(self) -> list[Record]:
        return list(self._records)

    def get_by_ids(self, ids: Iterable[int]) -> list[Record]:
        wanted = {int(i) for i in ids}
        return [record for record in self._records if record.id in wanted]

    def merge_dependency_origins(self, dep_ids: Iterable[int]) -> list[Origin]:
        """Union (normalized) of the origin sets of the records named in ``dep_ids``."""
        origins: list[Origin] = []
        for record in self.get_by_ids(dep_ids):
            origins.extend(record.origins)
        return normalize_origins(origins)
