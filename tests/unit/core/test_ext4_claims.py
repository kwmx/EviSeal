"""Tests for ext4.check_claim beyond the scenario rows: bindings and tree checks.

tests/scenarios/test_image_claims.py covers N3, I1a, I1b, I2, I3 and I4.
These tests cover the reasons no scenario names: an exhibit that is not the
claimed file, an inventory or certificate for something else, rows that do
not give the signed root, and a claim checked without a certificate.

Owner: Adel Alrashdi (@adel14saad), task ADL-4
Design: A4 Appendix B.7, docs/records.md (the raw-ext4-1 profile)
"""

import pytest

from eviseal.core import ext4
from eviseal.core.keys import SigningKey
from eviseal.core.package import ObservedFile
from eviseal.core.records import Coverage, FileEntry, Inventory
from eviseal.core.results import CheckResult, CheckStatus
from support.image_claims import (
    DFR15_ROWS,
    ITEM_ID,
    SignedImage,
    claim_for,
    exhibit_of,
    signed_image,
    system_key,
)

MINTAKA = next(row for row in DFR15_ROWS if row.path == "Mintaka-X4.txt")
assert MINTAKA.sha256 is not None
CLAIM = claim_for(MINTAKA.path, sha256=MINTAKA.sha256)
MISSING = claim_for("Orion-X4.txt", sha256="0f" * 32)


@pytest.fixture(scope="module")
def key() -> SigningKey:
    return system_key()


@pytest.fixture(scope="module")
def image(key: SigningKey) -> SignedImage:
    return signed_image(key)


def outcome(result: CheckResult) -> tuple[CheckStatus, str]:
    return result.status, result.reason


def changed(inventory: Inventory, **update: object) -> Inventory:
    return inventory.model_copy(update=update)


def test_an_exhibit_that_is_not_the_claimed_file_fails(image: SignedImage) -> None:
    copy = ObservedFile(path=exhibit_of(CLAIM).path, size=CLAIM.size, sha256="0f" * 32)

    result = ext4.check_claim(CLAIM, image.inventory, copy, image.certificate)

    assert outcome(result) == (CheckStatus.FAILED, "claim_mismatch")


def test_a_mismatch_with_the_longest_path_still_gives_a_result(image: SignedImage) -> None:
    # A manifest path may be 4,096 characters, far past a result message's limit.
    long_path = "exhibits/" + "a" * (4096 - len("exhibits/"))
    copy = ObservedFile(path=long_path, size=CLAIM.size, sha256="0f" * 32)

    result = ext4.check_claim(CLAIM, image.inventory, copy, image.certificate)

    assert outcome(result) == (CheckStatus.FAILED, "claim_mismatch")
    assert long_path not in result.message


def test_an_inventory_of_another_item_fails(image: SignedImage) -> None:
    claim = CLAIM.model_copy(update={"source_item_id": "item-other"})

    result = ext4.check_claim(claim, image.inventory, exhibit_of(claim), image.certificate)

    assert outcome(result) == (CheckStatus.FAILED, "inventory_mismatch")
    assert ITEM_ID in result.message


@pytest.mark.parametrize(
    "update",
    [
        pytest.param({"merkle_root": "ab" * 32}, id="root"),
        pytest.param({"leaf_count": 6}, id="leaf count"),
        pytest.param({"sha256": "ab" * 32}, id="image"),
        pytest.param({"version": 2}, id="version"),
    ],
)
def test_a_certificate_that_does_not_bind_the_inventory_fails(
    image: SignedImage, update: dict[str, object]
) -> None:
    certificate = image.certificate.model_copy(update=update)

    result = ext4.check_claim(CLAIM, image.inventory, exhibit_of(CLAIM), certificate)

    assert outcome(result) == (CheckStatus.FAILED, "inventory_mismatch")


def _swap_first_two(rows: list[FileEntry]) -> list[FileEntry]:
    return [rows[1], rows[0], *rows[2:]]


@pytest.mark.parametrize(
    "rows",
    [
        pytest.param(lambda rows: _swap_first_two(rows), id="out of order"),
        pytest.param(lambda rows: rows[:-1], id="row removed"),
        pytest.param(
            lambda rows: [rows[0].model_copy(update={"size": 1}), *rows[1:]], id="row changed"
        ),
    ],
)
def test_rows_that_do_not_give_the_signed_root_fail(image: SignedImage, rows: object) -> None:
    assert callable(rows)
    inventory = changed(image.inventory, files=rows(list(image.inventory.files)))

    result = ext4.check_claim(CLAIM, inventory, exhibit_of(CLAIM))

    assert outcome(result) == (CheckStatus.FAILED, "inventory_root_mismatch")


def test_a_match_needs_no_certificate(image: SignedImage) -> None:
    result = ext4.check_claim(CLAIM, image.inventory, exhibit_of(CLAIM))

    assert outcome(result) == (CheckStatus.VERIFIED, "ok")
    assert "hard-link" not in result.message


def test_a_missing_path_without_a_certificate_is_inconclusive(image: SignedImage) -> None:
    result = ext4.check_claim(MISSING, image.inventory, exhibit_of(MISSING))

    assert outcome(result) == (CheckStatus.INCONCLUSIVE, "I1b")
    assert "coverage is unknown" in result.message


@pytest.mark.parametrize("coverage", [Coverage.INCOMPLETE, Coverage.OPAQUE])
def test_a_missing_path_without_complete_coverage_is_inconclusive(
    key: SigningKey, coverage: Coverage
) -> None:
    image = signed_image(key, coverage=coverage)

    result = ext4.check_claim(MISSING, image.inventory, exhibit_of(MISSING), image.certificate)

    assert outcome(result) == (CheckStatus.INCONCLUSIVE, "I1b")
    assert f"coverage is {coverage}" in result.message


def test_a_changed_digest_is_caught_even_without_a_certificate(image: SignedImage) -> None:
    claim = CLAIM.model_copy(update={"sha256": "0f" * 32})

    result = ext4.check_claim(claim, image.inventory, exhibit_of(claim))

    assert outcome(result) == (CheckStatus.FAILED, "I2")


def test_messages_name_inodes_but_never_the_claimed_path(image: SignedImage) -> None:
    claim = CLAIM.model_copy(update={"sha256": "0f" * 32})

    result = ext4.check_claim(claim, image.inventory, exhibit_of(claim), image.certificate)

    assert "inode 14" in result.message
    assert CLAIM.path not in result.message
