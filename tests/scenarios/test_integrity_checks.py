"""Integrity scenarios at the level of the check that owns them (A4 Appendix B).

Each test builds N1, applies the scenario's one change and runs the owning
check from docs/records.md ("Checks in a report"): package_members for T1,
T2 and P8, custody_chain for T7, C2 and P5. The check must fail with the
scenario's reason, and the catalogue must expect Reject for it. C3 passes
package_members and fails at the manifest signature.

The full decision for each scenario is tested once eviseal verify exists
(SAE-3 part 2). Members are measured by the archive screen, which must pass
each changed ZIP so the scenario reaches the check that owns it.

Owner: Saeed Alzahrani (@salza93), tasks SAE-3 and SAE-7
Design: A4 Appendix B, docs/testing.md, evaluation/expected/scenarios.csv
"""

import zipfile
from pathlib import Path

import pytest

from eviseal.cli.screen import DEFAULT_ZIP_LIMITS, screen_zip
from eviseal.core import codec, package
from eviseal.core.custody import CHAIN_CHECK, check_chain
from eviseal.core.package import MEMBERS_CHECK, ObservedFile, check_members
from eviseal.core.records import Manifest
from eviseal.core.results import CheckResult, CheckStatus
from support.scenarios import expected_outcome
from support.transfers import ITEM_ID, VERSION, N1Transfer, build_n1

EXHIBIT = package.exhibit_path(ITEM_ID, VERSION)


@pytest.fixture
def n1(tmp_path: Path) -> N1Transfer:
    return build_n1(tmp_path)


def rewrite_zip(
    source: Path, target: Path, *, replace: dict[str, bytes] | None = None, drop: str = ""
) -> None:
    """Copy ``source`` to ``target``, replacing or dropping members by name."""
    replace = replace or {}
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(target, "w") as new:
        for info in old.infolist():
            if info.filename == drop:
                continue
            new.writestr(info, replace.get(info.filename, old.read(info)))


def screened_members(zip_path: Path, tmp_path: Path) -> list[ObservedFile]:
    """Screen ``zip_path``, check that it passed, and return its members."""
    screened = screen_zip(zip_path, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert (screened.result.status, screened.result.reason) == (CheckStatus.VERIFIED, "ok")
    return list(screened.observed)


def flip_first_bit(data: bytes) -> bytes:
    return bytes([data[0] ^ 1]) + data[1:]


def assert_owned_failure(result: CheckResult, check: str, reason: str, scenario: str) -> None:
    assert result.check == check
    assert (result.status, result.reason) == (CheckStatus.FAILED, reason)
    assert expected_outcome(scenario) == "Reject"


def changed_exhibit_zip(n1: N1Transfer, tmp_path: Path) -> Path:
    target = tmp_path / "changed.zip"
    with zipfile.ZipFile(n1.zip_path) as archive:
        exhibit = archive.read(EXHIBIT)
    rewrite_zip(n1.zip_path, target, replace={EXHIBIT: flip_first_bit(exhibit)})
    return target


@pytest.mark.scenario("T1")
def test_t1_one_changed_bit_in_an_exhibit_fails_package_members(
    n1: N1Transfer, tmp_path: Path
) -> None:
    result = check_members(
        screened_members(changed_exhibit_zip(n1, tmp_path), tmp_path), n1.package.manifest
    )
    assert_owned_failure(result, MEMBERS_CHECK, "T1", "T1")


@pytest.mark.scenario("T2")
def test_t2_a_missing_listed_member_fails_package_members(n1: N1Transfer, tmp_path: Path) -> None:
    target = tmp_path / "missing.zip"
    rewrite_zip(n1.zip_path, target, drop=EXHIBIT)
    result = check_members(screened_members(target, tmp_path), n1.package.manifest)
    assert_owned_failure(result, MEMBERS_CHECK, "T2", "T2")


@pytest.mark.scenario("C3")
def test_c3_recomputed_rows_pass_package_members_but_not_the_signature(
    n1: N1Transfer, tmp_path: Path
) -> None:
    target = changed_exhibit_zip(n1, tmp_path)
    observed = {member.path: member for member in screened_members(target, tmp_path)}
    old = n1.package.manifest
    rows = [
        row.model_copy(update={"sha256": observed[row.path].sha256}) if row.path == EXHIBIT else row
        for row in old.members
    ]
    # The attacker rewrites the rows and root and keeps the old signature.
    rewritten = Manifest.model_validate(
        old.model_copy(
            update={"members": rows, "package_root": package.root(package.order(rows))}
        ).model_dump(by_alias=True)
    )
    members_result = check_members(list(observed.values()), rewritten)
    assert (members_result.status, members_result.reason) == (CheckStatus.VERIFIED, "ok")
    signature_result = codec.verify_with_ring(rewritten, n1.trusted_keys)
    assert (signature_result.status, signature_result.reason) == (CheckStatus.FAILED, "T3")
    assert expected_outcome("C3") == "Reject"


@pytest.mark.scenario("P8")
def test_p8_the_exhibit_mismatch_fails_package_members(n1: N1Transfer, tmp_path: Path) -> None:
    # P8 is an exhibit mismatch with no trusted checkpoint. package_members
    # reports the mismatch as T1; history's Inconclusive part comes with SAE-4.
    result = check_members(
        screened_members(changed_exhibit_zip(n1, tmp_path), tmp_path), n1.package.manifest
    )
    assert_owned_failure(result, MEMBERS_CHECK, "T1", "P8")


@pytest.mark.scenario("P6")
@pytest.mark.skip(
    reason="Not run: P6 has no agreed trigger yet. Every member of a fully read ZIP gets "
    "an ObservedFile row, and an unreadable member is S1, S3 or exit 2 (open question #30)."
)
def test_p6_unavailable_external_bytes_hold() -> None:
    raise AssertionError("P6 is not defined yet.")


@pytest.mark.scenario("T7")
def test_t7_a_removed_last_entry_fails_custody_chain(n1: N1Transfer) -> None:
    result = check_chain(n1.custody_log[:-1], n1.package.manifest.log_excerpt, n1.trusted_keys)
    assert_owned_failure(result, CHAIN_CHECK, "T7", "T7")


@pytest.mark.scenario("C2")
def test_c2_an_altered_entry_fails_custody_chain(n1: N1Transfer) -> None:
    log = list(n1.custody_log)
    log[1] = log[1].model_copy(update={"actor": "someone.else"})
    result = check_chain(log, n1.package.manifest.log_excerpt, n1.trusted_keys)
    assert_owned_failure(result, CHAIN_CHECK, "C2", "C2")


@pytest.mark.scenario("P5")
def test_p5_an_unsigned_intake_event_fails_custody_chain(n1: N1Transfer) -> None:
    # Entry 1 of the N1 log is the intake event.
    log = list(n1.custody_log)
    log[0] = log[0].model_copy(update={"signature": None})
    result = check_chain(log, n1.package.manifest.log_excerpt, n1.trusted_keys)
    assert_owned_failure(result, CHAIN_CHECK, "P5", "P5")


def test_scenario_inputs_leave_the_n1_zip_unchanged(n1: N1Transfer, tmp_path: Path) -> None:
    before = n1.zip_path.read_bytes()
    changed_exhibit_zip(n1, tmp_path)
    assert n1.zip_path.read_bytes() == before
