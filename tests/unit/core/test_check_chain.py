"""Tests for custody.check_chain, the receiver's check of the case log in a ZIP.

Each test starts from the N1 log and its signed tip, changes one thing and
checks the status and reason. Scenario-level tests for C2, T7 and P5 are in
tests/scenarios/test_integrity_checks.py.

Owner: Saeed Alzahrani (@salza93), task SAE-3
Design: A4 section 3.2, docs/records.md (custody chain, checks in a report)
"""

from collections.abc import Callable
from types import MappingProxyType

import pytest

from eviseal.core import codec
from eviseal.core.custody import CHAIN_CHECK, check_chain, entry_hash
from eviseal.core.keys import KeyRing, KeyRole
from eviseal.core.records import CustodyEntry, LogExcerpt
from eviseal.core.results import CheckResult, CheckStatus
from support.transfers import N1Transfer, build_n1

OTHER_DIGEST = "cd" * 32


@pytest.fixture(scope="module")
def n1(tmp_path_factory: pytest.TempPathFactory) -> N1Transfer:
    return build_n1(tmp_path_factory.mktemp("n1"))


def tip_of(n1: N1Transfer) -> LogExcerpt:
    return n1.package.manifest.log_excerpt


def changed(entry: CustodyEntry, **update: object) -> CustodyEntry:
    """Return ``entry`` with fields changed and its old signature kept."""
    return entry.model_copy(update=update)


def resigned(n1: N1Transfer, entry: CustodyEntry, **update: object) -> CustodyEntry:
    """Return ``entry`` with fields changed and signed again by the system key."""
    return codec.sign(entry.model_copy(update=update), n1.system_key)


def assert_result(result: CheckResult, status: CheckStatus, reason: str) -> None:
    assert result.check == CHAIN_CHECK
    assert (result.status, result.reason) == (status, reason)


def test_the_n1_log_verifies_to_its_signed_tip(n1: N1Transfer) -> None:
    result = check_chain(n1.custody_log, tip_of(n1), n1.trusted_keys)
    assert_result(result, CheckStatus.VERIFIED, "ok")
    assert "entry 1 to entry 4" in result.message


# ---------------------------------------------------------------------------
# Removed, added or altered entries
# ---------------------------------------------------------------------------


def test_an_empty_log_is_t7(n1: N1Transfer) -> None:
    assert_result(check_chain([], tip_of(n1), n1.trusted_keys), CheckStatus.FAILED, "T7")


def test_a_removed_last_entry_is_t7(n1: N1Transfer) -> None:
    result = check_chain(n1.custody_log[:-1], tip_of(n1), n1.trusted_keys)
    assert_result(result, CheckStatus.FAILED, "T7")
    assert "ends at entry 3" in result.message


def test_an_altered_entry_is_c2(n1: N1Transfer) -> None:
    log = list(n1.custody_log)
    log[1] = changed(log[1], actor="someone.else")
    result = check_chain(log, tip_of(n1), n1.trusted_keys)
    assert_result(result, CheckStatus.FAILED, "C2")
    assert "signature on entry 2" in result.message


def test_an_unsigned_entry_is_p5(n1: N1Transfer) -> None:
    log = list(n1.custody_log)
    log[0] = changed(log[0], signature=None)
    assert_result(check_chain(log, tip_of(n1), n1.trusted_keys), CheckStatus.FAILED, "P5")


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda log: [log[0], log[2], log[1], log[3]], "Entry 2 of the custody log is numbered 3"),
        (lambda log: [log[0], *log[2:]], "Entry 2 of the custody log is numbered 3"),
    ],
    ids=["reordered", "gap"],
)
def test_a_reordered_or_missing_middle_entry_is_c2(
    n1: N1Transfer,
    mutate: Callable[[list[CustodyEntry]], list[CustodyEntry]],
    message: str,
) -> None:
    log = mutate(list(n1.custody_log))
    result = check_chain(log, tip_of(n1), n1.trusted_keys)
    assert_result(result, CheckStatus.FAILED, "C2")
    assert message in result.message


def test_a_renumbered_entry_signed_again_is_still_c2(n1: N1Transfer) -> None:
    # Even with a valid signature, entry 2 must be numbered 2.
    log = list(n1.custody_log)
    log[1] = resigned(n1, log[1], entry_number=7)
    assert_result(check_chain(log, tip_of(n1), n1.trusted_keys), CheckStatus.FAILED, "C2")


def test_a_broken_link_is_c2(n1: N1Transfer) -> None:
    log = list(n1.custody_log)
    log[2] = resigned(n1, log[2], previous_entry_hash=OTHER_DIGEST)
    result = check_chain(log, tip_of(n1), n1.trusted_keys)
    assert_result(result, CheckStatus.FAILED, "C2")
    assert "Entry 3 does not link" in result.message


def test_an_entry_from_another_case_is_c2(n1: N1Transfer) -> None:
    log = list(n1.custody_log)
    log[1] = resigned(n1, log[1], case_id="case-002")
    result = check_chain(log, tip_of(n1), n1.trusted_keys)
    assert_result(result, CheckStatus.FAILED, "C2")
    assert "another case" in result.message


def test_entries_after_the_signed_tip_are_c2(n1: N1Transfer) -> None:
    log = n1.custody_log
    tip = LogExcerpt(last_entry=3, last_entry_hash=entry_hash(log[2]))
    result = check_chain(log, tip, n1.trusted_keys)
    assert_result(result, CheckStatus.FAILED, "C2")
    assert "past entry 3" in result.message


def test_a_different_entry_at_the_tip_is_c2(n1: N1Transfer) -> None:
    tip = LogExcerpt(last_entry=4, last_entry_hash=OTHER_DIGEST)
    result = check_chain(n1.custody_log, tip, n1.trusted_keys)
    assert_result(result, CheckStatus.FAILED, "C2")
    assert "not the entry the manifest signs" in result.message


# ---------------------------------------------------------------------------
# Signer keys
# ---------------------------------------------------------------------------


def ring_with(n1: N1Transfer, system_roles: frozenset[KeyRole] | None) -> KeyRing:
    """N1's key ring with the system key trusted for ``system_roles``, or left out."""
    ring = dict(n1.trusted_keys)
    if system_roles is None:
        del ring[n1.system_key.key_id]
    else:
        ring[n1.system_key.key_id] = n1.system_key.verification_key(system_roles)
    return MappingProxyType(ring)


def test_a_signer_missing_from_the_ring_is_untrusted_signer(n1: N1Transfer) -> None:
    result = check_chain(n1.custody_log, tip_of(n1), ring_with(n1, None))
    assert_result(result, CheckStatus.INCONCLUSIVE, "untrusted_signer")
    assert n1.system_key.key_id in result.message


def test_a_signer_trusted_for_another_role_is_wrong_signer_role(n1: N1Transfer) -> None:
    ring = ring_with(n1, frozenset({KeyRole.CHECKPOINT}))
    result = check_chain(n1.custody_log, tip_of(n1), ring)
    assert_result(result, CheckStatus.FAILED, "wrong_signer_role")


def test_a_proven_failure_outranks_an_untrusted_signer(n1: N1Transfer) -> None:
    # Without the key, signatures cannot be checked, but a removed last entry
    # is still proven against the signed tip.
    result = check_chain(n1.custody_log[:-1], tip_of(n1), ring_with(n1, None))
    assert_result(result, CheckStatus.FAILED, "T7")
