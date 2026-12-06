"""Tests for package.check_members, the receiver's check of the ZIP member list.

Each test starts from the N1 ZIP as measured by the archive screen and its signed
manifest, changes one thing and checks the status and reason. Scenario-level
tests for T1, T2, C3 and P8 are in tests/scenarios/test_integrity_checks.py.

Owner: Saeed Alzahrani (@salza93), task SAE-3
Design: A4 Appendix B.7 (member list, count and root), docs/records.md (ZIP layout)
"""

from dataclasses import replace

import pytest

from eviseal.cli.screen import DEFAULT_ZIP_LIMITS, screen_zip
from eviseal.core import package
from eviseal.core.package import MANIFEST_PATH, MEMBERS_CHECK, ObservedFile, check_members
from eviseal.core.records import Manifest, PackageMember
from eviseal.core.results import CheckResult, CheckStatus
from support.transfers import ITEM_ID, VERSION, N1Transfer, build_n1

OTHER_DIGEST = "cd" * 32


@pytest.fixture(scope="module")
def n1(tmp_path_factory: pytest.TempPathFactory) -> N1Transfer:
    return build_n1(tmp_path_factory.mktemp("n1"))


@pytest.fixture(scope="module")
def observed(n1: N1Transfer, tmp_path_factory: pytest.TempPathFactory) -> list[ObservedFile]:
    frozen = tmp_path_factory.mktemp("screen") / "frozen.zip"
    screened = screen_zip(n1.zip_path, frozen, DEFAULT_ZIP_LIMITS)
    assert screened.result.status == CheckStatus.VERIFIED
    return list(screened.observed)


def manifest_of(n1: N1Transfer) -> Manifest:
    return n1.package.manifest


def with_rows(manifest: Manifest, rows: list[PackageMember]) -> Manifest:
    """Return ``manifest`` listing ``rows``, with a count and root that match them."""
    return manifest.model_copy(
        update={
            "members": rows,
            "member_count": len(rows),
            "package_root": package.root(package.order(rows)),
        }
    )


def exhibit_index(observed: list[ObservedFile]) -> int:
    exhibit = package.exhibit_path(ITEM_ID, VERSION)
    return next(i for i, member in enumerate(observed) if member.path == exhibit)


def assert_result(result: CheckResult, status: CheckStatus, reason: str) -> None:
    assert result.check == MEMBERS_CHECK
    assert (result.status, result.reason) == (status, reason)


def test_n1_members_match_the_manifest(n1: N1Transfer, observed: list[ObservedFile]) -> None:
    # observe also returns manifest.json, which is not in the package tree.
    assert MANIFEST_PATH in {member.path for member in observed}
    result = check_members(observed, manifest_of(n1))
    assert_result(result, CheckStatus.VERIFIED, "ok")
    assert "All 4 listed members" in result.message


def test_member_order_in_the_zip_does_not_matter(
    n1: N1Transfer, observed: list[ObservedFile]
) -> None:
    result = check_members(list(reversed(observed)), manifest_of(n1))
    assert_result(result, CheckStatus.VERIFIED, "ok")


# ---------------------------------------------------------------------------
# The manifest's own list, count and root
# ---------------------------------------------------------------------------


def test_a_wrong_signed_count_fails(n1: N1Transfer, observed: list[ObservedFile]) -> None:
    manifest = manifest_of(n1).model_copy(update={"member_count": 5})
    assert_result(check_members(observed, manifest), CheckStatus.FAILED, "member_count")


def test_a_wrong_signed_root_fails(n1: N1Transfer, observed: list[ObservedFile]) -> None:
    manifest = manifest_of(n1).model_copy(update={"package_root": OTHER_DIGEST})
    assert_result(check_members(observed, manifest), CheckStatus.FAILED, "package_root")


def test_a_row_listed_twice_fails(n1: N1Transfer, observed: list[ObservedFile]) -> None:
    rows = list(manifest_of(n1).members)
    manifest = with_rows(manifest_of(n1), [*rows, rows[0]])
    result = check_members(observed, manifest)
    assert_result(result, CheckStatus.FAILED, "duplicate_row")
    assert "twice" in result.message


# ---------------------------------------------------------------------------
# Received members against the rows
# ---------------------------------------------------------------------------


def test_a_missing_member_is_t2(n1: N1Transfer, observed: list[ObservedFile]) -> None:
    missing = [member for member in observed if member.path != package.CUSTODY_LOG_PATH]
    result = check_members(missing, manifest_of(n1))
    assert_result(result, CheckStatus.FAILED, "T2")
    assert package.CUSTODY_LOG_PATH in result.message


@pytest.mark.parametrize(
    "change", [{"sha256": OTHER_DIGEST}, {"size": 1023}], ids=["digest", "size"]
)
def test_a_changed_member_is_t1(
    n1: N1Transfer, observed: list[ObservedFile], change: dict[str, object]
) -> None:
    members = list(observed)
    index = exhibit_index(members)
    members[index] = replace(members[index], **change)  # type: ignore[arg-type]
    result = check_members(members, manifest_of(n1))
    assert_result(result, CheckStatus.FAILED, "T1")
    assert f"exhibit {ITEM_ID} v{VERSION}" in result.message


def test_an_unlisted_member_is_named_by_position_only(
    n1: N1Transfer, observed: list[ObservedFile]
) -> None:
    extra = ObservedFile(path="exhibits/planted", size=1, sha256=OTHER_DIGEST)
    result = check_members([*observed, extra], manifest_of(n1))
    assert_result(result, CheckStatus.FAILED, "unlisted_member")
    assert "planted" not in result.message
    assert f"member {len(observed) + 1}" in result.message


def test_a_member_received_twice_is_unlisted(n1: N1Transfer, observed: list[ObservedFile]) -> None:
    index = exhibit_index(observed)
    result = check_members([*observed, observed[index]], manifest_of(n1))
    assert_result(result, CheckStatus.FAILED, "unlisted_member")


def test_a_failure_message_stays_within_the_result_limit(
    n1: N1Transfer, observed: list[ObservedFile]
) -> None:
    # A record row's path is quoted, so a very long one is shortened.
    long_row = PackageMember(
        path="records/" + "a" * 4000,
        size=1,
        sha256=OTHER_DIGEST,
        item_id=None,
        version=None,
        request_id=None,
        approval_id=None,
        approved_investigator=None,
        claim=None,
    )
    manifest = with_rows(manifest_of(n1), [*manifest_of(n1).members, long_row])
    result = check_members(observed, manifest)
    assert_result(result, CheckStatus.FAILED, "T2")
    assert len(result.message) <= 500
