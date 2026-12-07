"""Tests for the receiver store: restarts, transfer reservations, checkpoints, commits.

Each test commits small runs through commit_run: an archive of plain bytes, a
finished report and a receipt signed with a test receiver key. Reopening the
store stands in for a restart, which X1, X2, F4 and F5 all start from. The
end-to-end X1 and X2 scenarios are in tests/scenarios/test_verify.py.

Owner: Saeed Alzahrani (@salza93), task SAE-6
Design: A4 views 03 and 05, docs/architecture.md (receiver store)
"""

import dataclasses
import json
import os
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest

from eviseal.cli.store import (
    ARCHIVES_FOLDER,
    DATABASE_NAME,
    INCOMING_FOLDER,
    RECEIPT_FILE,
    REPORT_FILE,
    Attempt,
    CommitRefusedError,
    ReceiverStore,
)
from eviseal.core import codec
from eviseal.core.errors import ConflictError, StorageError
from eviseal.core.keys import KeyRole
from eviseal.core.records import Checkpoint
from eviseal.core.results import Decision
from support.stores import CASE_ID, SENDER, TRANSFER_ID, commit_run, prepare_run, reopen
from support.transfers import seeded_key

CHECKPOINT_KEY: Final = seeded_key("checkpoint-test", KeyRole.CHECKPOINT)
HASH_A: Final = "aa" * 32
HASH_B: Final = "bb" * 32


@pytest.fixture
def store(tmp_path: Path) -> Iterator[ReceiverStore]:
    opened = ReceiverStore.open(tmp_path / "store")
    yield opened
    opened.close()


def checkpoint(entry_number: int, entry_hash: str = HASH_A, case_id: str = CASE_ID) -> Checkpoint:
    unsigned = Checkpoint(
        signer_key_id=CHECKPOINT_KEY.key_id,
        case_id=case_id,
        issuer=SENDER,
        issue_time="2026-12-07T09:00:00Z",
        entry_number=entry_number,
        entry_hash=entry_hash,
    )
    return codec.sign(unsigned, CHECKPOINT_KEY)


def files_in(store: ReceiverStore, folder: str) -> list[str]:
    return sorted(path.name for path in (store.root / folder).iterdir())


def audit_details(store: ReceiverStore) -> list[dict[str, object]]:
    with sqlite3.connect(store.root / DATABASE_NAME) as connection:
        rows = connection.execute("SELECT details FROM audit ORDER BY sequence").fetchall()
    connection.close()
    return [json.loads(details) for (details,) in rows]


# ---------------------------------------------------------------------------
# Layout and restarts
# ---------------------------------------------------------------------------


def test_open_creates_the_folders_and_database(store: ReceiverStore) -> None:
    for name in (DATABASE_NAME, INCOMING_FOLDER, ARCHIVES_FOLDER):
        assert (store.root / name).exists()


def test_a_commit_survives_a_restart(store: ReceiverStore) -> None:
    commit = commit_run(store)
    store = reopen(store)
    record = store.find_transfer(SENDER, TRANSFER_ID)
    assert record is not None
    assert record.attempt_id == commit.attempt.attempt_id
    assert record.archive_path.read_bytes() == b"archive one"
    assert store.attempt_ids() == [commit.attempt.attempt_id]
    store.close()


def test_the_archive_moves_out_of_incoming_and_becomes_read_only(store: ReceiverStore) -> None:
    commit = commit_run(store)
    assert not commit.attempt.frozen_path.exists()
    archive = store.root / ARCHIVES_FOLDER / f"{commit.attempt.attempt_id}.zip"
    assert archive.exists()
    assert not os.access(archive, os.W_OK)


def test_report_and_receipt_are_kept_byte_for_byte(store: ReceiverStore) -> None:
    commit = commit_run(store)
    record = store.find_transfer(SENDER, TRANSFER_ID)
    assert record is not None
    assert codec.canonicalize(record.report) == codec.canonicalize(commit.report)
    assert codec.canonicalize(record.receipt) == codec.canonicalize(commit.receipt)
    assert record.decision == Decision.ACCEPT


def test_an_unknown_schema_version_is_refused(store: ReceiverStore) -> None:
    store.close()
    with sqlite3.connect(store.root / DATABASE_NAME) as connection:
        connection.execute("PRAGMA user_version = 99")
    connection.close()
    with pytest.raises(StorageError, match="schema version 99"):
        ReceiverStore.open(store.root)


def test_discard_removes_the_frozen_zip(store: ReceiverStore) -> None:
    attempt = store.new_attempt()
    attempt.frozen_path.write_bytes(b"partial")
    store.discard(attempt)
    assert files_in(store, INCOMING_FOLDER) == []


# ---------------------------------------------------------------------------
# Transfer reservations, X1 and X2
# ---------------------------------------------------------------------------


def test_unauthenticated_ids_reserve_nothing(store: ReceiverStore) -> None:
    commit = commit_run(store, authenticated=False)
    assert store.find_transfer(SENDER, TRANSFER_ID) is None
    assert store.attempt_ids() == [commit.attempt.attempt_id]


def test_x1_the_same_archive_after_a_restart_finds_the_saved_result(
    store: ReceiverStore,
) -> None:
    commit_run(store, b"archive one")
    store = reopen(store)
    record = store.find_transfer(SENDER, TRANSFER_ID)
    assert record is not None
    assert record.same_archive(codec.digest_bytes(b"archive one"))
    store.close()


def test_x2_another_archive_after_a_restart_is_a_conflict(store: ReceiverStore) -> None:
    commit_run(store, b"archive one")
    store = reopen(store)
    record = store.find_transfer(SENDER, TRANSFER_ID)
    assert record is not None
    assert not record.same_archive(codec.digest_bytes(b"archive two"))
    store.close()


def test_an_x2_conflict_commits_its_reject_and_the_pair_keeps_its_first_result(
    store: ReceiverStore,
) -> None:
    first = commit_run(store, b"archive one")
    store = reopen(store)
    holder = store.find_transfer(SENDER, TRANSFER_ID)
    assert holder is not None
    conflict = commit_run(store, b"archive two", Decision.REJECT, conflicts_with=holder.attempt_id)
    assert store.attempt_ids() == [first.attempt.attempt_id, conflict.attempt.attempt_id]
    record = store.find_transfer(SENDER, TRANSFER_ID)
    assert record is not None
    assert record.attempt_id == first.attempt.attempt_id
    assert record.same_archive(codec.digest_bytes(b"archive one"))
    audit = audit_details(store)[-1]
    assert (audit["reserved_transfer"], audit["conflicts_with"]) == (False, holder.attempt_id)
    assert audit["transfer_id"] == TRANSFER_ID
    store.close()


@pytest.mark.parametrize("holds", [False, True], ids=["pair-free", "another-holder"])
def test_an_x2_conflict_with_a_run_that_does_not_hold_the_pair_is_a_bug(
    store: ReceiverStore, holds: bool
) -> None:
    if holds:
        commit_run(store, b"archive one")
    conflict = prepare_run(store, b"archive two", Decision.REJECT, conflicts_with="not-the-holder")
    with pytest.raises(ValueError, match="not its X2 conflict"):
        store.commit(conflict)
    assert conflict.attempt.attempt_id not in store.attempt_ids()
    assert conflict.attempt.frozen_path.read_bytes() == b"archive two"


@pytest.mark.parametrize("decision", [Decision.HOLD, Decision.REJECT])
def test_any_authenticated_commit_reserves_the_transfer(
    store: ReceiverStore, decision: Decision
) -> None:
    commit_run(store, decision=decision)
    record = store.find_transfer(SENDER, TRANSFER_ID)
    assert record is not None and record.decision == decision


def test_a_second_reservation_is_refused_and_changes_nothing(store: ReceiverStore) -> None:
    first = commit_run(store, b"archive one")
    second = prepare_run(store, b"archive two")
    with pytest.raises(CommitRefusedError):
        store.commit(second)
    assert store.attempt_ids() == [first.attempt.attempt_id]
    assert second.attempt.frozen_path.read_bytes() == b"archive two"
    assert files_in(store, ARCHIVES_FOLDER) == [f"{first.attempt.attempt_id}.zip"]


def test_two_open_stores_cannot_both_reserve_a_transfer(store: ReceiverStore) -> None:
    other = ReceiverStore.open(store.root)
    mine = prepare_run(store, b"archive one")
    theirs = prepare_run(other, b"archive two")
    assert store.find_transfer(SENDER, TRANSFER_ID) is None
    assert other.find_transfer(SENDER, TRANSFER_ID) is None
    store.commit(mine)
    with pytest.raises(CommitRefusedError):
        other.commit(theirs)
    other.close()


def test_a_new_transfer_id_is_a_new_reservation(store: ReceiverStore) -> None:
    commit_run(store, b"archive one", Decision.REJECT)
    commit_run(store, b"archive one", transfer_id="transfer-002")
    assert store.find_transfer(SENDER, "transfer-002") is not None


def test_earlier_attempts_are_kept_and_cannot_be_deleted(store: ReceiverStore) -> None:
    commits = [commit_run(store, f"run {n}".encode(), authenticated=False) for n in range(3)]
    assert store.attempt_ids() == [commit.attempt.attempt_id for commit in commits]
    assert len(files_in(store, ARCHIVES_FOLDER)) == 3
    with (
        sqlite3.connect(store.root / DATABASE_NAME) as connection,
        pytest.raises(sqlite3.IntegrityError, match="append-only"),
    ):
        connection.execute("DELETE FROM attempts")
    connection.close()


# ---------------------------------------------------------------------------
# Checkpoints
# ---------------------------------------------------------------------------


def test_a_new_case_has_an_empty_state(store: ReceiverStore) -> None:
    state = store.case_state(CASE_ID)
    assert (state.revision, state.highest_trusted, state.last_accepted) == (0, None, None)
    assert state.saved_hash(1) is None


def test_a_trusted_advance_is_saved_after_a_hold(store: ReceiverStore) -> None:
    commit_run(store, decision=Decision.HOLD, trusted=checkpoint(4))
    store = reopen(store)
    state = store.case_state(CASE_ID)
    assert state.highest_trusted == checkpoint(4)
    assert state.last_accepted is None
    assert state.saved_hash(4) == HASH_A
    assert state.revision == 1
    store.close()


def test_only_an_accept_moves_the_last_accepted_checkpoint(store: ReceiverStore) -> None:
    commit_run(store, decision=Decision.REJECT, trusted=checkpoint(4), authenticated=False)
    commit_run(store, b"archive two", trusted=checkpoint(5, HASH_B))
    state = store.case_state(CASE_ID)
    assert state.last_accepted == checkpoint(5, HASH_B)
    assert state.highest_trusted == checkpoint(5, HASH_B)


def test_checkpoints_never_move_backwards(store: ReceiverStore) -> None:
    commit_run(store, trusted=checkpoint(5), authenticated=False)
    commit_run(store, b"archive two", trusted=checkpoint(4, HASH_B), authenticated=False)
    state = store.case_state(CASE_ID)
    assert state.highest_trusted == checkpoint(5)
    assert state.last_accepted == checkpoint(5)
    assert dict(state.saved_hashes) == {4: HASH_B, 5: HASH_A}


def test_a_stale_revision_is_refused(store: ReceiverStore) -> None:
    stale = prepare_run(store, trusted=checkpoint(4), authenticated=False)
    commit_run(store, b"archive two", trusted=checkpoint(5), authenticated=False)
    with pytest.raises(CommitRefusedError, match="changed the saved checkpoints"):
        store.commit(stale)
    assert store.case_state(CASE_ID).saved_hash(4) is None


def test_a_conflicting_saved_hash_is_refused(store: ReceiverStore) -> None:
    commit_run(store, trusted=checkpoint(4, HASH_A), authenticated=False)
    with pytest.raises(CommitRefusedError, match="different checkpoint"):
        commit_run(store, b"archive two", trusted=checkpoint(4, HASH_B), authenticated=False)
    assert store.case_state(CASE_ID).saved_hash(4) == HASH_A


# ---------------------------------------------------------------------------
# A failed commit
# ---------------------------------------------------------------------------


def test_a_failed_commit_changes_nothing(
    store: ReceiverStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    commit = prepare_run(store, trusted=checkpoint(4))

    def fail() -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store, "_finish_transaction", fail)
    with pytest.raises(StorageError, match="commit failed"):
        store.commit(commit)
    monkeypatch.undo()
    assert store.attempt_ids() == []
    assert store.find_transfer(SENDER, TRANSFER_ID) is None
    assert store.case_state(CASE_ID).revision == 0
    assert files_in(store, ARCHIVES_FOLDER) == []
    assert commit.attempt.frozen_path.read_bytes() == b"archive one"
    store.commit(commit)  # the same run can still commit afterwards
    assert store.find_transfer(SENDER, TRANSFER_ID) is not None


def test_an_integrity_error_that_is_not_a_taken_transfer_keeps_its_cause(
    store: ReceiverStore,
) -> None:
    # A reused attempt ID breaks the attempts table's key, not a reservation.
    first = commit_run(store, authenticated=False)
    second = prepare_run(store, b"archive two", authenticated=False)
    reused = dataclasses.replace(
        second, attempt=dataclasses.replace(second.attempt, attempt_id=first.attempt.attempt_id)
    )
    with pytest.raises(
        StorageError, match=r"UNIQUE constraint failed: attempts\.attempt_id"
    ) as err:
        store.commit(reused)
    assert not isinstance(err.value, CommitRefusedError)
    assert store.attempt_ids() == [first.attempt.attempt_id]
    assert second.attempt.frozen_path.read_bytes() == b"archive two"


def test_a_missing_frozen_zip_is_a_storage_error(store: ReceiverStore) -> None:
    commit = prepare_run(store)
    store.discard(commit.attempt)
    with pytest.raises(StorageError, match="missing"):
        store.commit(commit)


def test_a_frozen_zip_of_another_size_is_a_storage_error(store: ReceiverStore) -> None:
    commit = prepare_run(store)
    commit.attempt.frozen_path.write_bytes(b"longer than the archive")
    with pytest.raises(StorageError, match="size"):
        store.commit(commit)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"sender": None}, id="transfer-without-sender"),
        pytest.param({"state_revision": None}, id="checkpoint-without-revision"),
        pytest.param({"conflicts_with": "holder"}, id="x2-conflict-not-a-reject"),
    ],
)
def test_a_commit_that_does_not_hold_together_is_a_bug(
    store: ReceiverStore, change: dict[str, object]
) -> None:
    commit = prepare_run(store, trusted=checkpoint(4))
    broken = dataclasses.replace(commit, **change)
    with pytest.raises(ValueError):
        store.commit(broken)


def test_publish_writes_the_committed_report_and_receipt_once(store: ReceiverStore) -> None:
    commit = commit_run(store)
    folder = store.publish(commit)
    assert folder == store.published_folder(commit.attempt.attempt_id)
    assert (folder / REPORT_FILE).read_bytes() == codec.canonicalize(commit.report)
    assert (folder / RECEIPT_FILE).read_bytes() == codec.canonicalize(commit.receipt)
    with pytest.raises(ConflictError):
        store.publish(commit)


def test_republish_writes_a_missing_file_from_the_saved_run_and_keeps_the_other(
    store: ReceiverStore,
) -> None:
    commit = commit_run(store)
    record = store.find_transfer(SENDER, TRANSFER_ID)
    assert record is not None
    folder = store.republish(record)  # publish never ran
    assert (folder / REPORT_FILE).read_bytes() == codec.canonicalize(commit.report)
    assert (folder / RECEIPT_FILE).read_bytes() == codec.canonicalize(commit.receipt)
    (folder / RECEIPT_FILE).unlink()
    (folder / REPORT_FILE).write_bytes(b"never overwritten")
    assert store.republish(record) == folder
    assert (folder / RECEIPT_FILE).read_bytes() == codec.canonicalize(commit.receipt)
    assert (folder / REPORT_FILE).read_bytes() == b"never overwritten"


def test_an_attempt_path_is_inside_incoming(store: ReceiverStore) -> None:
    attempt = store.new_attempt()
    assert isinstance(attempt, Attempt)
    assert attempt.frozen_path.parent == store.root / INCOMING_FOLDER
    assert not attempt.frozen_path.exists()
