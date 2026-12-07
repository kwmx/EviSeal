"""Tests for the history check in eviseal.cli.history.

Each test builds a small custody log, a checkpoint over part of it and the
receiver state as the store would return it. The freshness scenarios against
N1 and a reopened store are in tests/scenarios/test_freshness.py.

Owner: Saeed Alzahrani (@salza93), task SAE-4
Design: A4 view 06, docs/records.md (custody, checks in a report)
"""

from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from eviseal.cli.history import (
    HISTORY_CHECK,
    MAX_CHECKPOINT_BYTES,
    CheckpointTrust,
    HistoryResult,
    check_history,
)
from eviseal.cli.store import ReceiverState
from eviseal.core import codec, custody
from eviseal.core.clock import parse_timestamp
from eviseal.core.custody import CustodyEvent
from eviseal.core.keys import KeyRole
from eviseal.core.records import Checkpoint, CustodyAction, CustodyEntry, CustodyResult
from eviseal.core.results import CheckStatus
from support.transfers import seeded_key

CASE_ID: Final = "case-001"
ISSUER: Final = "eviseal-central"
MAX_AGE: Final = 86_400
ISSUED: Final = "2026-12-08T10:00:00Z"
NOW: Final = parse_timestamp(ISSUED) + timedelta(hours=1)

SYSTEM_KEY: Final = seeded_key("system-test", KeyRole.SYSTEM)
CHECKPOINT_KEY: Final = seeded_key("checkpoint-test", KeyRole.CHECKPOINT)
KEYS: Final = {
    SYSTEM_KEY.key_id: SYSTEM_KEY.verification_key(),
    CHECKPOINT_KEY.key_id: CHECKPOINT_KEY.verification_key(),
}
TRUST: Final = CheckpointTrust(frozenset({CHECKPOINT_KEY.key_id}), ISSUER, MAX_AGE)


def build_log(length: int, *, fork_at: int | None = None) -> list[CustodyEntry]:
    """A log of ``length`` entries. From ``fork_at`` on, the entries differ."""
    log: list[CustodyEntry] = []
    for number in range(1, length + 1):
        minute = number + (30 if fork_at is not None and number >= fork_at else 0)
        event = CustodyEvent(
            case_id=CASE_ID,
            time=f"2026-12-08T09:{minute:02d}:00Z",
            actor="officer.one",
            action=CustodyAction.INTAKE,
            result=CustodyResult.SUCCESS,
            item_id="item-001",
            version=1,
        )
        log.append(custody.append(log, event, SYSTEM_KEY))
    return log


LOG: Final = build_log(6)


def checkpoint_at(
    number: int, *, log: list[CustodyEntry] = LOG, issuer: str = ISSUER, issue_time: str = ISSUED
) -> Checkpoint:
    return custody.checkpoint(log[:number], CHECKPOINT_KEY, issuer=issuer, issue_time=issue_time)


def state(
    *,
    highest: Checkpoint | None = None,
    accepted: Checkpoint | None = None,
    saved: Mapping[int, str] | None = None,
) -> ReceiverState:
    hashes = dict(saved or {})
    for trusted in (highest, accepted):
        if trusted is not None:
            hashes.setdefault(trusted.entry_number, trusted.entry_hash)
    return ReceiverState(
        CASE_ID, revision=1, highest_trusted=highest, last_accepted=accepted, saved_hashes=hashes
    )


def run(
    supplied: Checkpoint | bytes | Path | None,
    *,
    log: list[CustodyEntry] = LOG,
    saved_state: ReceiverState | None = None,
    now: datetime = NOW,
) -> HistoryResult:
    data = codec.canonicalize(supplied) if isinstance(supplied, Checkpoint) else supplied
    return check_history(
        data,
        case_id=CASE_ID,
        log=log,
        state=saved_state or ReceiverState(CASE_ID),
        keys=KEYS,
        trust=TRUST,
        now=now,
    )


def assert_inconclusive(history: HistoryResult, reason: str) -> str:
    result = history.result
    assert result.check == HISTORY_CHECK
    assert (result.status, result.reason) == (CheckStatus.INCONCLUSIVE, reason), result.message
    return result.message


# ---------------------------------------------------------------------------
# A checkpoint file given by its path
# ---------------------------------------------------------------------------


def test_a_checkpoint_file_is_read_from_its_path(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    path.write_bytes(codec.canonicalize(checkpoint_at(6)))
    history = run(path)
    assert history.result.status == CheckStatus.VERIFIED
    assert history.trusted == checkpoint_at(6)


def test_a_checkpoint_file_that_cannot_be_read_is_f2(tmp_path: Path) -> None:
    message = assert_inconclusive(run(tmp_path / "missing.json"), "F2")
    assert "cannot be read" in message


def test_a_checkpoint_file_over_the_cap_is_f2(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    path.write_bytes(b" " * (MAX_CHECKPOINT_BYTES + 1))
    message = assert_inconclusive(run(path), "F2")
    assert f"{MAX_CHECKPOINT_BYTES:,}-byte limit" in message


def test_a_fork_outranks_a_checkpoint_file_that_cannot_be_read(tmp_path: Path) -> None:
    other = state(saved={2: "00" * 32})
    result = run(tmp_path / "missing.json", saved_state=other).result
    assert (result.status, result.reason) == (CheckStatus.FAILED, "F5")


# ---------------------------------------------------------------------------
# N2: the verified log reaches the checkpoint
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("number", [6, 4, 1])
def test_a_checkpoint_the_log_reaches_is_verified_and_trusted(number: int) -> None:
    checkpoint = checkpoint_at(number)
    history = run(checkpoint)
    assert history.result.status == CheckStatus.VERIFIED
    assert history.trusted == checkpoint
    assert history.checkpoint_sha256 == codec.record_digest(checkpoint)


# ---------------------------------------------------------------------------
# F0 and P3: no checkpoint supplied
# ---------------------------------------------------------------------------


def test_no_checkpoint_and_none_saved_is_f0() -> None:
    history = run(None)
    assert "none is saved for case case-001" in assert_inconclusive(history, "F0")
    assert (history.trusted, history.checkpoint_sha256) == (None, None)


def test_no_checkpoint_uses_a_fresh_saved_one_without_saving_it_again() -> None:
    saved = checkpoint_at(6)
    history = run(None, saved_state=state(highest=saved))
    assert history.result.status == CheckStatus.VERIFIED
    assert history.trusted is None
    assert history.checkpoint_sha256 == codec.record_digest(saved)


def test_no_checkpoint_and_a_saved_one_over_the_maximum_age_is_p3() -> None:
    saved = checkpoint_at(6)
    later = parse_timestamp(ISSUED) + timedelta(seconds=MAX_AGE + 1)
    history = run(None, saved_state=state(highest=saved), now=later)
    assert "over the maximum of 86400" in assert_inconclusive(history, "P3")


# ---------------------------------------------------------------------------
# F2, F3 and F1: a checkpoint the receiver cannot use
# ---------------------------------------------------------------------------


def resigned(checkpoint: Checkpoint, **changes: object) -> Checkpoint:
    return codec.sign(checkpoint.model_copy(update=changes), CHECKPOINT_KEY)


@pytest.mark.parametrize(
    ("supplied", "message"),
    [
        pytest.param(b"not a checkpoint", "is not a valid checkpoint", id="malformed"),
        pytest.param(
            codec.canonicalize(checkpoint_at(6).model_copy(update={"signature": None})),
            "has no signature",
            id="unsigned",
        ),
        pytest.param(
            custody.checkpoint(
                LOG,
                seeded_key("checkpoint-other", KeyRole.CHECKPOINT),
                issuer=ISSUER,
                issue_time=ISSUED,
            ),
            "checkpoint-other, which is not a pinned checkpoint key",
            id="untrusted-key",
        ),
        pytest.param(
            checkpoint_at(6).model_copy(update={"entry_number": 5}),
            "signature does not verify",
            id="bad-signature",
        ),
        pytest.param(
            resigned(checkpoint_at(6), case_id="case-002"),
            "is for case case-002, not case case-001",
            id="wrong-case",
        ),
        pytest.param(
            checkpoint_at(6, issuer="someone-else"),
            "issued by someone-else, not by eviseal-central",
            id="wrong-issuer",
        ),
    ],
)
def test_each_unusable_checkpoint_is_f2_with_its_own_message(
    supplied: Checkpoint | bytes, message: str
) -> None:
    history = run(supplied)
    assert message in assert_inconclusive(history, "F2")
    assert (history.trusted, history.checkpoint_sha256) == (None, None)


def test_a_checkpoint_signed_by_the_system_key_is_f3() -> None:
    # The same key pair as SYSTEM_KEY, so the receiver trusts the signature,
    # but only for package records.
    package_tip = custody.checkpoint(
        LOG,
        seeded_key(SYSTEM_KEY.key_id, KeyRole.CHECKPOINT),
        issuer=ISSUER,
        issue_time=ISSUED,
    )
    history = run(package_tip)
    assert "not a checkpoint key" in assert_inconclusive(history, "F3")
    assert history.trusted is None


@pytest.mark.parametrize(
    ("age", "usable"),
    [(-1, False), (0, True), (MAX_AGE, True), (MAX_AGE + 1, False)],
)
def test_the_age_is_in_bounds_from_zero_to_the_maximum(age: int, usable: bool) -> None:
    history = run(checkpoint_at(6), now=parse_timestamp(ISSUED) + timedelta(seconds=age))
    if usable:
        assert history.result.status == CheckStatus.VERIFIED
    else:
        assert_inconclusive(history, "F1")
        assert history.trusted is None


def test_part_of_a_second_in_the_future_is_out_of_bounds() -> None:
    history = run(checkpoint_at(6), now=parse_timestamp(ISSUED) - timedelta(milliseconds=500))
    assert "1 seconds in the future" in assert_inconclusive(history, "F1")


# ---------------------------------------------------------------------------
# F5: two authenticated hashes differ for the same entry
# ---------------------------------------------------------------------------

FORKED: Final = build_log(6, fork_at=4)


@pytest.mark.parametrize(
    ("supplied", "saved", "log", "message"),
    [
        pytest.param(
            checkpoint_at(5),
            {5: checkpoint_at(5, log=FORKED).entry_hash},
            LOG[:4],
            "hash for entry 5 differs from the saved one",
            id="checkpoint-and-saved",
        ),
        pytest.param(
            checkpoint_at(5, log=FORKED),
            {},
            LOG,
            "log entry 5 differs from the checkpoint",
            id="checkpoint-and-log",
        ),
    ],
)
def test_a_checkpoint_that_proves_a_fork_is_f5_and_saves_nothing(
    supplied: Checkpoint, saved: dict[int, str], log: list[CustodyEntry], message: str
) -> None:
    history = run(supplied, log=log, saved_state=state(saved=saved))
    result = history.result
    assert (result.status, result.reason) == (CheckStatus.FAILED, "F5")
    assert message in result.message
    assert history.trusted is None
    assert history.checkpoint_sha256 == codec.record_digest(supplied)


def test_a_log_that_contradicts_a_saved_hash_is_f5_before_the_checkpoint_is_read() -> None:
    history = run(
        checkpoint_at(6), saved_state=state(saved={4: checkpoint_at(4, log=FORKED).entry_hash})
    )
    result = history.result
    assert (result.status, result.reason) == (CheckStatus.FAILED, "F5")
    assert "log entry 4 differs from the saved checkpoint" in result.message
    assert (history.trusted, history.checkpoint_sha256) == (None, None)


def test_a_fork_outranks_an_older_checkpoint() -> None:
    # Entry 5 is behind the trusted entry 6 (F4), and it also differs from the log (F5).
    history = run(checkpoint_at(5, log=FORKED), saved_state=state(highest=checkpoint_at(6)))
    assert (history.result.status, history.result.reason) == (CheckStatus.FAILED, "F5")


def test_a_log_that_contradicts_the_saved_hash_is_f5_with_no_checkpoint() -> None:
    # The saved checkpoint has aged out (P3 on its own), but the log disagrees
    # with a hash the receiver already trusts.
    saved = checkpoint_at(5, log=FORKED)
    aged_out = parse_timestamp(ISSUED) + timedelta(seconds=MAX_AGE + 1)
    history = run(None, saved_state=state(highest=saved), now=aged_out)
    assert (history.result.status, history.result.reason) == (CheckStatus.FAILED, "F5")
    assert history.trusted is None


def test_a_log_that_contradicts_the_saved_hash_is_f5_with_a_bad_checkpoint() -> None:
    bad_signature = checkpoint_at(6).model_copy(update={"entry_number": 5})
    saved = {4: checkpoint_at(4, log=FORKED).entry_hash}
    history = run(bad_signature, saved_state=state(saved=saved))
    assert (history.result.status, history.result.reason) == (CheckStatus.FAILED, "F5")
    assert history.trusted is None


@pytest.mark.parametrize(
    "seconds", [pytest.param(MAX_AGE + 1, id="too-old"), pytest.param(-1, id="dated-ahead")]
)
def test_a_signed_checkpoint_out_of_its_age_still_proves_a_fork(seconds: int) -> None:
    forked = checkpoint_at(5, log=FORKED)
    history = run(forked, now=parse_timestamp(ISSUED) + timedelta(seconds=seconds))
    assert (history.result.status, history.result.reason) == (CheckStatus.FAILED, "F5")
    assert history.trusted is None
    assert history.checkpoint_sha256 == codec.record_digest(forked)


# ---------------------------------------------------------------------------
# F4, P1 and P2a: a backwards checkpoint, or a log that ends before it
# ---------------------------------------------------------------------------


def test_a_checkpoint_behind_the_highest_trusted_is_f4_and_still_saved() -> None:
    older = checkpoint_at(4)
    history = run(older, saved_state=state(highest=checkpoint_at(6)))
    assert "behind entry 6" in assert_inconclusive(history, "F4")
    assert history.trusted == older


def test_a_checkpoint_past_the_log_is_p1_and_still_saved() -> None:
    newer = checkpoint_at(6)
    history = run(newer, log=LOG[:4])
    assert "past the ZIP's log, which ends at entry 4" in assert_inconclusive(history, "P1")
    assert history.trusted == newer


def test_a_log_that_ends_before_an_accepted_checkpoint_is_p2a() -> None:
    accepted = checkpoint_at(5)
    history = run(
        checkpoint_at(6), log=LOG[:4], saved_state=state(highest=accepted, accepted=accepted)
    )
    assert "accepted checkpoint at entry 5" in assert_inconclusive(history, "P2a")


def test_a_log_that_ends_after_the_accepted_checkpoint_is_p1() -> None:
    accepted = checkpoint_at(3)
    history = run(
        checkpoint_at(6), log=LOG[:4], saved_state=state(highest=accepted, accepted=accepted)
    )
    assert_inconclusive(history, "P1")


def test_a_state_for_another_case_is_refused() -> None:
    with pytest.raises(ValueError, match="case-002"):
        check_history(
            None,
            case_id=CASE_ID,
            log=LOG,
            state=ReceiverState("case-002"),
            keys=KEYS,
            trust=TRUST,
            now=NOW,
        )
