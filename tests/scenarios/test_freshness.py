"""Freshness scenarios at the history check (A4 Appendix B).

Each test builds N1, sets up the receiver store and the checkpoint the
scenario describes, and runs check_history. The check must give the reason
and status the scenario's expected outcome needs: Inconclusive for Hold,
Failed for Reject and Verified for Accept. F4, F5, P2a and P3 start from a
restart: an earlier run commits a trusted checkpoint, and the store is
reopened before the check reads it.

The full decision for each scenario is tested once eviseal verify exists
(SAE-3 part 2).

Owner: Saeed Alzahrani (@salza93), task SAE-4
Design: A4 view 06 and Appendix B, docs/testing.md, evaluation/expected/scenarios.csv
"""

from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from eviseal.cli.history import HISTORY_CHECK, CheckpointTrust, HistoryResult, check_history
from eviseal.cli.store import ReceiverStore
from eviseal.core import codec, custody
from eviseal.core.clock import parse_timestamp
from eviseal.core.custody import CustodyEvent
from eviseal.core.keys import KeyRole
from eviseal.core.records import Checkpoint, CustodyAction, CustodyEntry, CustodyResult
from eviseal.core.results import CheckStatus, Decision
from support.scenarios import expected_outcome
from support.stores import commit_run, reopen
from support.transfers import CASE_ID, INVESTIGATOR, SENDER, N1Transfer, build_n1, seeded_key

MAX_AGE: Final = 86_400
STATUS_FOR: Final = {
    "Hold": CheckStatus.INCONCLUSIVE,
    "Reject": CheckStatus.FAILED,
    "Accept": CheckStatus.VERIFIED,
}


@pytest.fixture
def n1(tmp_path: Path) -> N1Transfer:
    return build_n1(tmp_path)


@pytest.fixture
def store(tmp_path: Path) -> Iterator[ReceiverStore]:
    opened = ReceiverStore.open(tmp_path / "store")
    yield opened
    opened.close()


def issued(n1: N1Transfer) -> datetime:
    return parse_timestamp(n1.checkpoint.issue_time)


def history(
    n1: N1Transfer,
    store: ReceiverStore,
    supplied: Checkpoint | bytes | None,
    *,
    now: datetime | None = None,
) -> HistoryResult:
    data = codec.canonicalize(supplied) if isinstance(supplied, Checkpoint) else supplied
    return check_history(
        data,
        case_id=CASE_ID,
        log=n1.custody_log,
        state=store.case_state(CASE_ID),
        keys=n1.trusted_keys,
        # The expected issuer is the sender the manifest authenticates (#41).
        trust=CheckpointTrust(
            frozenset({n1.checkpoint_key.key_id}), n1.package.manifest.sender, MAX_AGE
        ),
        now=now or issued(n1) + timedelta(minutes=5),
    )


def assert_scenario(result: HistoryResult, reason: str, scenario: str) -> None:
    row = result.result
    assert row.check == HISTORY_CHECK
    assert (row.status, row.reason) == (STATUS_FOR[expected_outcome(scenario)], reason), row.message


def later_log(n1: N1Transfer, *, replace_tip: bool = False) -> list[CustodyEntry]:
    """N1's log with one more entry, or with its last entry replaced (a fork)."""
    base = n1.custody_log[:-1] if replace_tip else n1.custody_log
    event = CustodyEvent(
        case_id=CASE_ID,
        time="2026-12-08T09:35:00Z",
        actor=INVESTIGATOR,
        action=CustodyAction.EXPORT,
        result=CustodyResult.SUCCESS,
    )
    return [*base, custody.append(base, event, n1.system_key)]


def checkpoint_over(n1: N1Transfer, log: list[CustodyEntry]) -> Checkpoint:
    return custody.checkpoint(
        log, n1.checkpoint_key, issuer=SENDER, issue_time=n1.checkpoint.issue_time
    )


def trust_earlier(
    store: ReceiverStore, checkpoint: Checkpoint, decision: Decision = Decision.HOLD
) -> ReceiverStore:
    """Commit an earlier run that trusted ``checkpoint``, then restart."""
    commit_run(store, b"earlier archive", decision, trusted=checkpoint)
    return reopen(store)


@pytest.mark.scenario("N2")
def test_n2_the_log_reaches_the_checkpoint(n1: N1Transfer, store: ReceiverStore) -> None:
    result = history(n1, store, n1.checkpoint)
    assert_scenario(result, "ok", "N2")
    assert result.trusted == n1.checkpoint


@pytest.mark.scenario("F0")
def test_f0_no_checkpoint_on_first_contact(n1: N1Transfer, store: ReceiverStore) -> None:
    assert_scenario(history(n1, store, None), "F0", "F0")


@pytest.mark.scenario("P8")
def test_p8_history_is_inconclusive_with_no_trusted_checkpoint(
    n1: N1Transfer, store: ReceiverStore
) -> None:
    # P8's Reject comes from package_members (T1, in test_integrity_checks.py).
    # Its history part is the missing checkpoint.
    result = history(n1, store, None).result
    assert (result.status, result.reason) == (CheckStatus.INCONCLUSIVE, "F0")


@pytest.mark.scenario("F1")
def test_f1_the_only_checkpoint_is_too_old(n1: N1Transfer, store: ReceiverStore) -> None:
    too_late = issued(n1) + timedelta(seconds=MAX_AGE + 1)
    assert_scenario(history(n1, store, n1.checkpoint, now=too_late), "F1", "F1")


@pytest.mark.scenario("F2")
def test_f2_the_only_checkpoint_is_unsigned(n1: N1Transfer, store: ReceiverStore) -> None:
    unsigned = n1.checkpoint.model_copy(update={"signature": None})
    assert_scenario(history(n1, store, unsigned), "F2", "F2")


@pytest.mark.scenario("F2")
def test_f2_the_only_checkpoint_has_an_unpinned_key(n1: N1Transfer, store: ReceiverStore) -> None:
    other = seeded_key("checkpoint-unpinned", KeyRole.CHECKPOINT)
    unpinned = custody.checkpoint(
        n1.custody_log, other, issuer=SENDER, issue_time=n1.checkpoint.issue_time
    )
    assert_scenario(history(n1, store, unpinned), "F2", "F2")


@pytest.mark.scenario("F3")
def test_f3_the_package_log_tip_is_offered(n1: N1Transfer, store: ReceiverStore) -> None:
    # The manifest's own tip, signed with the system key pair.
    package_tip = custody.checkpoint(
        n1.custody_log,
        seeded_key(n1.system_key.key_id, KeyRole.CHECKPOINT),
        issuer=SENDER,
        issue_time=n1.checkpoint.issue_time,
    )
    assert_scenario(history(n1, store, package_tip), "F3", "F3")


@pytest.mark.scenario("P3")
def test_p3_no_checkpoint_and_the_saved_copy_is_too_old(
    n1: N1Transfer, store: ReceiverStore
) -> None:
    store = trust_earlier(store, n1.checkpoint)
    too_late = issued(n1) + timedelta(seconds=MAX_AGE + 1)
    try:
        assert_scenario(history(n1, store, None, now=too_late), "P3", "P3")
    finally:
        store.close()


@pytest.mark.scenario("F4")
def test_f4_after_a_restart_the_checkpoint_is_older(n1: N1Transfer, store: ReceiverStore) -> None:
    store = trust_earlier(store, checkpoint_over(n1, later_log(n1)))
    try:
        result = history(n1, store, n1.checkpoint)
        assert_scenario(result, "F4", "F4")
        assert result.trusted == n1.checkpoint
    finally:
        store.close()


@pytest.mark.scenario("F5")
def test_f5_after_a_restart_the_checkpoint_conflicts_with_a_saved_hash(
    n1: N1Transfer, store: ReceiverStore
) -> None:
    store = trust_earlier(store, checkpoint_over(n1, later_log(n1, replace_tip=True)))
    try:
        result = history(n1, store, n1.checkpoint)
        assert_scenario(result, "F5", "F5")
        assert result.trusted is None
    finally:
        store.close()


@pytest.mark.scenario("P1")
def test_p1_the_checkpoint_lies_beyond_the_log(n1: N1Transfer, store: ReceiverStore) -> None:
    beyond = checkpoint_over(n1, later_log(n1))
    result = history(n1, store, beyond)
    assert_scenario(result, "P1", "P1")
    assert result.trusted == beyond


@pytest.mark.scenario("P2a")
def test_p2a_an_older_export_misses_the_accepted_checkpoint(
    n1: N1Transfer, store: ReceiverStore
) -> None:
    newer = checkpoint_over(n1, later_log(n1))
    store = trust_earlier(store, newer, Decision.ACCEPT)
    try:
        assert_scenario(history(n1, store, newer), "P2a", "P2a")
    finally:
        store.close()


@pytest.mark.scenario("P2b")
@pytest.mark.skip(
    reason="A checkpoint holds only an entry number and hash, and nothing in the pilot format "
    "proves that a later export superseded this one."
)
def test_p2b_an_authenticated_reference_proves_supersession() -> None:
    raise AssertionError("P2b is Not run for the pilot (#41).")
