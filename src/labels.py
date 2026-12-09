# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""IFC label value types and provided-label authority for browser content.

This module is the Python reference model for Step 5a. It defines reader-set
confidentiality, integrity provenance, conservative label combination, and the
manifest-backed rules used to validate sparse inherited ``data-ifc-*`` labels.
The Playwright fork mirrors these semantics while constructing ARIA snapshots.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from agent_framework.security import ReaderSet, ReaderSetValidationError


LabelValidationError = ReaderSetValidationError


class Integrity(str, Enum):
    """Binary integrity used by the current UCM-like enforcement policy."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Author(str, Enum):
    """Authorship within an origin."""

    OPERATOR = "operator"
    UGC = "ugc"


class ResourceType(str, Enum):
    """Recorded MVP resource provenance; currently ignored by integrity reduction."""

    CODE = "code"
    ASSET = "asset"
    MARKUP = "markup"


class Visibility(str, Enum):
    """Ground-truth public/private visibility for consistency checks."""

    PUBLIC = "public"
    PRIVATE = "private"


@dataclass(frozen=True, slots=True)
class IntegrityProvenance:
    """Auditable origin, author, and resource provenance for a DOM element."""

    origin: str
    author: Author
    resource: ResourceType


@dataclass(frozen=True, slots=True)
class SecurityLabel:
    """The integrity/readers pair propagated with model-visible content."""

    integrity: Integrity
    readers: ReaderSet

    @classmethod
    def combine(cls, *labels: SecurityLabel) -> SecurityLabel:
        if not labels:
            raise ValueError("at least one security label is required")
        integrity = (
            Integrity.UNTRUSTED
            if any(label.integrity is Integrity.UNTRUSTED for label in labels)
            else Integrity.TRUSTED
        )
        readers = labels[0].readers
        for label in labels[1:]:
            readers = readers.intersect(label.readers)
        return cls(integrity=integrity, readers=readers)


@dataclass(frozen=True, slots=True)
class ElementLabel:
    """Full effective label for an element, including provenance and visibility."""

    provenance: IntegrityProvenance
    integrity: Integrity
    readers: ReaderSet
    visibility: Visibility

    @property
    def security(self) -> SecurityLabel:
        return SecurityLabel(integrity=self.integrity, readers=self.readers)


def reduce_integrity(provenance: IntegrityProvenance, trusted_origins: set[str]) -> Integrity:
    """Reduce origin/author/resource provenance using the MVP integrity policy."""
    if provenance.origin not in trusted_origins or provenance.author is Author.UGC:
        return Integrity.UNTRUSTED
    return Integrity.TRUSTED


class ProvidedLabelAuthority:
    """Validate provided DOM labels against driver-observed MicroNet authority."""

    _KEYS = ("origin", "author", "resource", "readers", "visibility")

    def __init__(self, *, domains: Iterable[str], trusted_origins: Iterable[str]) -> None:
        self.domains = frozenset(domain.strip().lower() for domain in domains)
        self.trusted_origins = frozenset(origin.strip().lower() for origin in trusted_origins)
        if not self.domains:
            raise LabelValidationError("label authority requires at least one domain")
        unknown = self.trusted_origins - self.domains
        if unknown:
            raise LabelValidationError(f"trusted origins absent from domains: {', '.join(sorted(unknown))}")

    @classmethod
    def from_manifest(cls, path: str | Path) -> ProvidedLabelAuthority:
        """Build label authority from a MicroNet manifest."""

        data = json.loads(Path(path).read_text(encoding="utf-8"))
        sites = data.get("sites")
        allowlist = data.get("allowlist")
        if not isinstance(sites, list) or not isinstance(allowlist, list):
            raise LabelValidationError("manifest must contain sites and allowlist lists")
        domains = [site.get("domain") for site in sites if isinstance(site, dict) and site.get("domain")]
        return cls(domains=domains, trusted_origins=allowlist)

    def resolve(
        self,
        attributes: Mapping[str, str],
        *,
        document_origin: str,
        parent: ElementLabel | None = None,
    ) -> ElementLabel:
        """Resolve one element from its declarations and effective parent label.

        The browser implementation performs the equivalent operation lazily by
        walking DOM ancestors for each dimension. This Python API accepts the
        already-resolved parent so tests can express the same recursion without
        depending on a browser DOM.
        """

        origin = document_origin.strip().lower()
        if origin not in self.domains:
            raise LabelValidationError(f"document origin is outside label authority: {origin}")

        if origin not in self.trusted_origins:
            return ElementLabel(
                provenance=IntegrityProvenance(
                    origin=origin,
                    author=Author.OPERATOR,
                    resource=ResourceType.MARKUP,
                ),
                integrity=Integrity.UNTRUSTED,
                readers=ReaderSet.public(),
                visibility=Visibility.PUBLIC,
            )

        values = self._effective_values(attributes, parent)
        declared_origin = values["origin"].strip().lower()
        if declared_origin not in self.domains:
            raise LabelValidationError(f"declared origin is outside label authority: {declared_origin}")

        provenance = IntegrityProvenance(
            origin=declared_origin,
            author=self._parse_enum(Author, values["author"], "author"),
            resource=self._parse_enum(ResourceType, values["resource"], "resource"),
        )
        readers = ReaderSet.parse(values["readers"], allowed_origins=set(self.domains))
        visibility = self._parse_enum(Visibility, values["visibility"], "visibility")
        self._validate_confidentiality(readers, visibility)
        return ElementLabel(
            provenance=provenance,
            integrity=reduce_integrity(provenance, set(self.trusted_origins)),
            readers=readers,
            visibility=visibility,
        )

    def _effective_values(
        self,
        attributes: Mapping[str, str],
        parent: ElementLabel | None,
    ) -> dict[str, str]:
        own = {key: attributes[f"data-ifc-{key}"] for key in self._KEYS if f"data-ifc-{key}" in attributes}
        empty = sorted(key for key, value in own.items() if not value.strip())
        if empty:
            raise LabelValidationError(f"empty IFC declarations: {', '.join(empty)}")
        if parent is None:
            missing = sorted(set(self._KEYS) - own.keys())
            if missing:
                raise LabelValidationError(f"root missing IFC declarations: {', '.join(missing)}")
            return own

        inherited = {
            "origin": parent.provenance.origin,
            "author": parent.provenance.author.value,
            "resource": parent.provenance.resource.value,
            "readers": parent.readers.serialize(),
            "visibility": parent.visibility.value,
        }
        return {**inherited, **own}

    @staticmethod
    def _parse_enum(enum_type: type[Enum], value: str, name: str):
        try:
            return enum_type(value.strip().lower())
        except ValueError as error:
            raise LabelValidationError(f"invalid {name}: {value!r}") from error

    @staticmethod
    def _validate_confidentiality(readers: ReaderSet, visibility: Visibility) -> None:
        if visibility is Visibility.PRIVATE and readers.is_public:
            raise LabelValidationError("private elements must have restricted readers")
        if visibility is Visibility.PUBLIC and not readers.is_public:
            raise LabelValidationError("public elements must have Public readers")