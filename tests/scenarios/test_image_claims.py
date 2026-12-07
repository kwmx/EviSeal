"""Image claim scenarios at the level of the check that owns them (A4 Appendix B).

Each test claims that an exhibit was extracted from the NIST CFReDS DFR-15
partition and runs ext4.check_claim against its signed inventory and the
intake certificate that binds it. The result must have the scenario's status
and reason, and that status must match the outcome scenarios.csv expects:
Verified for Accept, Inconclusive for Hold, Failed for Reject.

Owner: Adel Alrashdi (@adel14saad), task ADL-4
Design: A4 Appendix B.7, docs/testing.md, evaluation/expected/scenarios.csv
"""

import time
from pathlib import Path

import pytest

from eviseal.core import ext4
from eviseal.core.keys import SigningKey
from eviseal.core.records import Coverage, ExtractionClaim
from eviseal.core.results import CheckResult, CheckStatus
from support.image_claims import (
    DFR15_ROOT,
    DFR15_ROWS,
    SignedImage,
    claim_for,
    exhibit_of,
    signed_image,
    system_key,
)
from support.scenarios import expected_outcome

DFR15_IMAGE = Path(__file__).resolve().parents[2] / "fixtures" / "generated" / "dfr-15-ext.dd"
STATUS_FOR: dict[str, CheckStatus] = {
    "Accept": CheckStatus.VERIFIED,
    "Hold": CheckStatus.INCONCLUSIVE,
    "Reject": CheckStatus.FAILED,
}
ROWS = {row.path: row for row in DFR15_ROWS}
MINTAKA = ROWS["Mintaka-X4.txt"]
CANOPUS_LINK = ROWS["Canopus-hard-link-X4.txt"]
OTHER_DIGEST = "0f" * 32


@pytest.fixture(scope="module")
def key() -> SigningKey:
    return system_key()


@pytest.fixture(scope="module")
def image(key: SigningKey) -> SignedImage:
    return signed_image(key)


def check(claim: ExtractionClaim, image: SignedImage) -> CheckResult:
    return ext4.check_claim(claim, image.inventory, exhibit_of(claim), image.certificate)


def assert_scenario(result: CheckResult, scenario: str, reason: str) -> None:
    assert result.check == ext4.CLAIM_CHECK
    assert (result.status, result.reason) == (STATUS_FOR[expected_outcome(scenario)], reason)


@pytest.mark.scenario("N3")
def test_n3_a_matching_extraction_is_verified(image: SignedImage) -> None:
    assert MINTAKA.sha256 is not None
    claim = claim_for(MINTAKA.path, sha256=MINTAKA.sha256)

    assert_scenario(check(claim, image), "N3", "ok")


@pytest.mark.scenario("I4")
def test_i4_a_hard_link_path_is_verified(image: SignedImage) -> None:
    assert CANOPUS_LINK.sha256 is not None
    claim = claim_for(CANOPUS_LINK.path, sha256=CANOPUS_LINK.sha256)

    result = check(claim, image)

    assert_scenario(result, "I4", "ok")
    assert "one of 2 hard-link paths to inode 12" in result.message


@pytest.mark.scenario("I1a")
def test_i1a_a_path_a_complete_inventory_does_not_list_is_rejected(image: SignedImage) -> None:
    claim = claim_for("Orion-X4.txt", sha256=OTHER_DIGEST)

    assert_scenario(check(claim, image), "I1a", "I1a")


@pytest.mark.scenario("I1b")
def test_i1b_a_path_an_incomplete_inventory_does_not_list_is_held(key: SigningKey) -> None:
    image = signed_image(key, coverage=Coverage.INCOMPLETE)
    claim = claim_for("Orion-X4.txt", sha256=OTHER_DIGEST)

    assert_scenario(check(claim, image), "I1b", "I1b")


@pytest.mark.scenario("I1b")
@pytest.mark.parametrize(
    "path",
    [
        pytest.param("$OrphanFiles/OrphanFile-17", id="virtual entry"),
        pytest.param("Lyra-dir-X4/../Mintaka-X4.txt", id="dot-dot"),
        pytest.param("/Mintaka-X4.txt", id="leading slash"),
    ],
)
def test_i1b_a_path_outside_the_profile_is_held(image: SignedImage, path: str) -> None:
    claim = claim_for(path, sha256=OTHER_DIGEST)

    assert_scenario(check(claim, image), "I1b", "I1b")


@pytest.mark.scenario("I1b")
def test_i1b_a_symbolic_link_is_never_followed(image: SignedImage) -> None:
    claim = claim_for("Mintaka-symbolic-link-X4.txt", sha256=OTHER_DIGEST)

    assert_scenario(check(claim, image), "I1b", "I1b")


@pytest.mark.scenario("I1b")
def test_i1b_an_unsupported_profile_is_held(key: SigningKey) -> None:
    image = signed_image(key, profile="raw-ext4-2")
    assert MINTAKA.sha256 is not None
    claim = claim_for(MINTAKA.path, sha256=MINTAKA.sha256)

    assert_scenario(check(claim, image), "I1b", "I1b")


@pytest.mark.scenario("I2")
def test_i2_a_digest_that_differs_from_the_row_is_rejected(image: SignedImage) -> None:
    claim = claim_for(MINTAKA.path, sha256=OTHER_DIGEST)

    assert_scenario(check(claim, image), "I2", "I2")


@pytest.mark.scenario("I3")
def test_i3_matching_bytes_at_another_path_are_rejected(image: SignedImage) -> None:
    assert MINTAKA.sha256 is not None
    claim = claim_for("Lyra-dir-X4/Mintaka-X4.txt", sha256=MINTAKA.sha256)

    assert_scenario(check(claim, image), "I3", "I3")


@pytest.mark.slow
@pytest.mark.needs_sleuthkit
def test_the_written_rows_match_a_fresh_dfr15_listing() -> None:
    if not DFR15_IMAGE.is_file():
        pytest.skip("Build dfr-15-ext.dd first (fixtures/README.md).")

    started = time.monotonic()
    listing = ext4.enumerate_files(DFR15_IMAGE, ext4.RAW_EXT4_PROFILE)

    assert time.monotonic() - started <= 10
    assert listing.complete, listing.problems
    assert tuple(listing.entries) == DFR15_ROWS
    assert ext4.root(listing.entries) == DFR15_ROOT
