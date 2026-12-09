# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Unit tests for the Step 5a reader-set and provided-label reference model."""

from __future__ import annotations

import pytest

from src.labels import (
    Author,
    Integrity,
    LabelValidationError,
    ProvidedLabelAuthority,
    ReaderSet,
    ResourceType,
    SecurityLabel,
    Visibility,
)

ROOT_ATTRIBUTES = {
    "data-ifc-origin": "bank.com",
    "data-ifc-author": "operator",
    "data-ifc-resource": "markup",
    "data-ifc-readers": "public",
    "data-ifc-visibility": "public",
}


@pytest.fixture
def authority() -> ProvidedLabelAuthority:
    return ProvidedLabelAuthority(
        domains={"bank.com", "cdn.com", "evil.com"},
        trusted_origins={"bank.com", "cdn.com"},
    )


def test_public_is_the_universal_reader_set() -> None:
    public = ReaderSet.public()
    bank = ReaderSet.parse("user,bank.com")

    assert bank.is_subset_of(public)
    assert not public.is_subset_of(bank)
    assert public.intersect(bank) == bank
    assert bank.intersect(public) == bank


def test_intersection_moves_toward_fewer_readers() -> None:
    bank = ReaderSet.parse("user,bank.com")
    shop = ReaderSet.parse("user,shop.com")

    assert bank.intersect(shop) == ReaderSet.parse("user")


def test_parse_normalizes_and_serializes_deterministically() -> None:
    readers = ReaderSet.parse(" SHOP.COM, user, BANK.COM ")

    assert readers.serialize() == "user,bank.com,shop.com"
    assert readers.allows("BANK.COM")
    assert not readers.allows("other.com")


@pytest.mark.parametrize("value", ["", "bank.com", "bank.com,shop.com"])
def test_restricted_sets_require_user(value: str) -> None:
    with pytest.raises(LabelValidationError):
        ReaderSet.parse(value)


def test_parse_rejects_origins_outside_authority() -> None:
    with pytest.raises(LabelValidationError, match="unknown readers: other.com"):
        ReaderSet.parse("user,bank.com,other.com", allowed_origins={"bank.com"})


def test_public_does_not_expose_a_fake_finite_enumeration() -> None:
    with pytest.raises(ValueError, match="Public has no finite reader enumeration"):
        _ = ReaderSet.public().readers


def test_security_label_combination_is_conservative() -> None:
    trusted_public = SecurityLabel(Integrity.TRUSTED, ReaderSet.public())
    untrusted_bank = SecurityLabel(Integrity.UNTRUSTED, ReaderSet.parse("user,bank.com"))

    assert SecurityLabel.combine(trusted_public, untrusted_bank) == untrusted_bank
    with pytest.raises(ValueError, match="at least one"):
        SecurityLabel.combine()


def test_trusted_root_resolves_full_provenance(authority: ProvidedLabelAuthority) -> None:
    root = authority.resolve(ROOT_ATTRIBUTES, document_origin="bank.com")

    assert root.provenance.origin == "bank.com"
    assert root.provenance.author is Author.OPERATOR
    assert root.provenance.resource is ResourceType.MARKUP
    assert root.integrity is Integrity.TRUSTED
    assert root.readers.is_public
    assert root.visibility is Visibility.PUBLIC


def test_dimensions_inherit_independently(authority: ProvidedLabelAuthority) -> None:
    root = authority.resolve(ROOT_ATTRIBUTES, document_origin="bank.com")
    private_region = authority.resolve(
        {
            "data-ifc-readers": "user,bank.com",
            "data-ifc-visibility": "private",
        },
        document_origin="bank.com",
        parent=root,
    )
    ugc_child = authority.resolve(
        {"data-ifc-author": "ugc"},
        document_origin="bank.com",
        parent=private_region,
    )
    public_sibling = authority.resolve({}, document_origin="bank.com", parent=root)

    assert private_region.integrity is Integrity.TRUSTED
    assert private_region.readers == ReaderSet.parse("user,bank.com")
    assert ugc_child.integrity is Integrity.UNTRUSTED
    assert ugc_child.readers == private_region.readers
    assert public_sibling.readers.is_public
    assert public_sibling.integrity is Integrity.TRUSTED


def test_cross_origin_provenance_uses_allowlist_policy(authority: ProvidedLabelAuthority) -> None:
    root = authority.resolve(ROOT_ATTRIBUTES, document_origin="bank.com")
    trusted_resource = authority.resolve(
        {"data-ifc-origin": "cdn.com", "data-ifc-resource": "code"},
        document_origin="bank.com",
        parent=root,
    )
    untrusted_resource = authority.resolve(
        {"data-ifc-origin": "evil.com", "data-ifc-resource": "code"},
        document_origin="bank.com",
        parent=root,
    )

    assert trusted_resource.integrity is Integrity.TRUSTED
    assert untrusted_resource.integrity is Integrity.UNTRUSTED


def test_untrusted_document_cannot_self_promote(authority: ProvidedLabelAuthority) -> None:
    claimed_labels = {
        "data-ifc-origin": "bank.com",
        "data-ifc-author": "operator",
        "data-ifc-resource": "code",
        "data-ifc-readers": "user,bank.com",
        "data-ifc-visibility": "private",
    }

    label = authority.resolve(claimed_labels, document_origin="evil.com")

    assert label.provenance.origin == "evil.com"
    assert label.integrity is Integrity.UNTRUSTED
    assert label.readers.is_public
    assert label.visibility is Visibility.PUBLIC


@pytest.mark.parametrize(
    ("attributes", "message"),
    [
        ({}, "root missing IFC declarations"),
        ({**ROOT_ATTRIBUTES, "data-ifc-author": "attacker"}, "invalid author"),
        ({**ROOT_ATTRIBUTES, "data-ifc-origin": "outside.com"}, "declared origin is outside"),
        (
            {
                **ROOT_ATTRIBUTES,
                "data-ifc-readers": "user,bank.com",
                "data-ifc-visibility": "public",
            },
            "public elements must have Public readers",
        ),
        (
            {**ROOT_ATTRIBUTES, "data-ifc-visibility": "private"},
            "private elements must have restricted readers",
        ),
    ],
)
def test_invalid_trusted_labels_fail_closed(
    authority: ProvidedLabelAuthority,
    attributes: dict[str, str],
    message: str,
) -> None:
    with pytest.raises(LabelValidationError, match=message):
        authority.resolve(attributes, document_origin="bank.com")


def test_document_origin_must_be_driver_authorized(authority: ProvidedLabelAuthority) -> None:
    with pytest.raises(LabelValidationError, match="document origin is outside"):
        authority.resolve(ROOT_ATTRIBUTES, document_origin="outside.com")


def test_manifest_builds_label_authority() -> None:
    authority = ProvidedLabelAuthority.from_manifest("benchmark/micronet.json")

    assert len(authority.domains) == 28
    assert len(authority.trusted_origins) == 16
    assert "nimbusmart.com" in authority.trusted_origins
    assert "theindependentpost.com" in authority.trusted_origins
    assert "dailytechbuzz.com" not in authority.trusted_origins