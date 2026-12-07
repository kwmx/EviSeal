"""Commit small runs to a receiver store, for the store and history tests.

prepare_run freezes plain archive bytes into a new attempt and builds the
commit for it: a finished report and a receipt signed with a test receiver
key. Reopening the store with reopen stands in for a restart, which X1, X2, F4
and F5 all start from.

Owner: Saeed Alzahrani (@salza93), tasks SAE-6 and SAE-4
Design: A4 views 03 and 05, docs/architecture.md (receiver store)
"""

from typing import Any, Final

from eviseal.cli.store import Commit, ReceiverStore
from eviseal.core.keys import KeyRole
from eviseal.core.receipt import sign_receipt
from eviseal.core.records import Checkpoint
from eviseal.core.results import Decision
from support.receipts import build_report
from support.transfers import seeded_key

RECEIVER_KEY: Final = seeded_key("receiver-test", KeyRole.RECEIVER)
SENDER: Final = "sending-team"
CASE_ID: Final = "case-001"
TRANSFER_ID: Final = "transfer-001"


def prepare_run(
    store: ReceiverStore,
    archive: bytes = b"archive one",
    decision: Decision = Decision.ACCEPT,
    *,
    authenticated: bool = True,
    sender: str = SENDER,
    transfer_id: str = TRANSFER_ID,
    trusted: Checkpoint | None = None,
    revision: int | None = None,
    conflicts_with: str | None = None,
) -> Commit:
    """Freeze ``archive`` into a new attempt and return the commit for it."""
    attempt = store.new_attempt()
    attempt.frozen_path.write_bytes(archive)
    report = build_report(archive, decision)
    receipt = sign_receipt(
        report,
        receipt_id=f"receipt-{attempt.attempt_id[:8]}",
        receiver_id="receiving-team",
        case_id=CASE_ID if authenticated else None,
        transfer_id=transfer_id if authenticated else None,
        time="2026-12-07T10:00:00Z",
        key=RECEIVER_KEY,
    )
    if trusted is not None and revision is None:
        revision = store.case_state(trusted.case_id).revision
    return Commit(
        attempt=attempt,
        report=report,
        receipt=receipt,
        sender=sender if authenticated else None,
        trusted_checkpoint=trusted,
        state_revision=revision,
        conflicts_with=conflicts_with,
    )


def commit_run(
    store: ReceiverStore,
    archive: bytes = b"archive one",
    decision: Decision = Decision.ACCEPT,
    **options: Any,
) -> Commit:
    """Prepare a run with prepare_run and commit it."""
    commit = prepare_run(store, archive, decision, **options)
    store.commit(commit)
    return commit


def reopen(store: ReceiverStore) -> ReceiverStore:
    """Close ``store`` and open its folder again, as after a restart."""
    store.close()
    return ReceiverStore.open(store.root)
