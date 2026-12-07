"""Durable receiver store: transfers, checkpoints, attempts and audit.

eviseal verify opens one store per receiving team with --store <dir>. The store
keeps what must survive a restart (A4 views 03 and 05, sections A.3 and A.4):

    ReceiverState      per case: the highest trusted checkpoint, the last
                       accepted checkpoint, and the entry hash of every trusted
                       checkpoint by sequence, so the history check can prove
                       a conflict (F5) or a step backwards (F4).
    TransferRecord     the committed run that reserved an authenticated
                       sender and transfer ID. The verifier looks it up after
                       the manifest signature verifies: the same archive hash
                       gives the saved result (X1), another hash is a
                       conflict (X2).
    attempts, audit    every committed run, kept for good.

Layout under the store folder:

    receiver.sqlite3          state, transfers, attempts and audit, with each
                              report and receipt as canonical JSON bytes
    incoming/<attempt>.zip    the frozen ZIP while a run is in progress
    archives/<attempt>.zip    the frozen ZIP of a committed run, read-only
    published/<attempt>/      report.json and receipt.json of a committed run,
                              written by publish only after the commit, or
                              by republish on X1 if publish never finished

The store uses the standard library's sqlite3, because the CLI may not import
SQLAlchemy. One commit writes the attempt, the transfer reservation, the case
state and the audit entry in one transaction, rechecks the state the run read,
and moves the frozen ZIP into archives/ before the transaction ends. If the
commit fails, nothing changes and the CLI publishes nothing (exit 1).

Any commit with an authenticated sender and transfer ID reserves that pair,
whatever the decision. A transfer that was rejected must be sent again under a
new transfer ID. Unauthenticated IDs never reserve a transfer. An X2 conflict
commits its Reject as Commit.conflicts_with, without reserving the pair again,
so the pair keeps its first result (#38).

The store takes no policy values and does not import the policy or the screen.
The screen writes the frozen ZIP to Attempt.frozen_path.

Owner: Saeed Alzahrani (@salza93), task SAE-6
Design: A4 views 03 and 05, sections A.3 and A.4, docs/architecture.md (receiver store)
"""

import hmac
import json
import logging
import sqlite3
import stat
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final, Self

from eviseal.core import codec
from eviseal.core.errors import ConflictError, RecordFormatError, StorageError
from eviseal.core.files import write_new_file
from eviseal.core.records import Checkpoint, Receipt, VerificationReport
from eviseal.core.results import Decision

logger = logging.getLogger(__name__)

DATABASE_NAME: Final = "receiver.sqlite3"
INCOMING_FOLDER: Final = "incoming"
ARCHIVES_FOLDER: Final = "archives"
PUBLISHED_FOLDER: Final = "published"
REPORT_FILE: Final = "report.json"
RECEIPT_FILE: Final = "receipt.json"
SCHEMA_VERSION: Final = 1
# Seconds a run waits for another run's commit to finish before giving up.
LOCK_TIMEOUT_SECONDS: Final = 30.0

# Attempts and audit entries are append-only: the triggers refuse any change
# or deletion, so an earlier attempt is never lost or rewritten.
_SCHEMA: Final = """
CREATE TABLE attempts (
    attempt_id     TEXT PRIMARY KEY,
    committed_at   TEXT NOT NULL,
    archive_path   TEXT NOT NULL,
    archive_sha256 TEXT NOT NULL,
    archive_length INTEGER NOT NULL,
    decision       TEXT NOT NULL,
    case_id        TEXT,
    sender         TEXT,
    transfer_id    TEXT,
    report         BLOB NOT NULL,
    receipt        BLOB NOT NULL
);
CREATE TABLE transfers (
    sender      TEXT NOT NULL,
    transfer_id TEXT NOT NULL,
    attempt_id  TEXT NOT NULL UNIQUE REFERENCES attempts (attempt_id),
    PRIMARY KEY (sender, transfer_id)
);
CREATE TABLE case_state (
    case_id         TEXT PRIMARY KEY,
    revision        INTEGER NOT NULL,
    highest_trusted BLOB,
    last_accepted   BLOB
);
CREATE TABLE trusted_hashes (
    case_id      TEXT NOT NULL,
    entry_number INTEGER NOT NULL,
    entry_hash   TEXT NOT NULL,
    PRIMARY KEY (case_id, entry_number)
);
CREATE TABLE audit (
    sequence   INTEGER PRIMARY KEY AUTOINCREMENT,
    time       TEXT NOT NULL,
    attempt_id TEXT NOT NULL REFERENCES attempts (attempt_id),
    event      TEXT NOT NULL,
    details    TEXT NOT NULL
);
CREATE TRIGGER attempts_no_update BEFORE UPDATE ON attempts
    BEGIN SELECT RAISE(ABORT, 'attempts are append-only'); END;
CREATE TRIGGER attempts_no_delete BEFORE DELETE ON attempts
    BEGIN SELECT RAISE(ABORT, 'attempts are append-only'); END;
CREATE TRIGGER transfers_no_update BEFORE UPDATE ON transfers
    BEGIN SELECT RAISE(ABORT, 'transfer reservations are permanent'); END;
CREATE TRIGGER transfers_no_delete BEFORE DELETE ON transfers
    BEGIN SELECT RAISE(ABORT, 'transfer reservations are permanent'); END;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
"""


class CommitRefusedError(StorageError):
    """The store changed since the run read it, so the run's result is stale.

    Another run reserved the same transfer, or moved the case's checkpoints.
    The CLI exits 1 and publishes nothing; running verify again gives a result
    based on the current state.
    """


@dataclass(frozen=True)
class ReceiverState:
    """What the receiver knows about one case, as read at the start of a run.

    Attributes:
        case_id: The case.
        revision: Grows with every commit that changes the case. A commit
            passes back the revision it read, and is refused if it changed.
        highest_trusted: The trusted checkpoint with the highest entry number.
        last_accepted: The trusted checkpoint of the latest committed Accept.
        saved_hashes: Entry hash of every trusted checkpoint, by entry number.
    """

    case_id: str
    revision: int = 0
    highest_trusted: Checkpoint | None = None
    last_accepted: Checkpoint | None = None
    saved_hashes: Mapping[int, str] = field(default_factory=lambda: MappingProxyType({}))

    def saved_hash(self, entry_number: int) -> str | None:
        """Return the saved entry hash for ``entry_number`` in this case, if any."""
        return self.saved_hashes.get(entry_number)


@dataclass(frozen=True)
class TransferRecord:
    """The committed run that reserved an authenticated sender and transfer ID.

    Attributes:
        sender: Authenticated sender.
        transfer_id: Authenticated transfer ID.
        case_id: Authenticated case.
        attempt_id: The run that reserved the pair.
        archive_path: Its frozen ZIP, under archives/.
        report: Its report, exactly as committed.
        receipt: Its receipt, exactly as committed.
    """

    sender: str
    transfer_id: str
    case_id: str
    attempt_id: str
    archive_path: Path
    report: VerificationReport
    receipt: Receipt

    @property
    def decision(self) -> Decision:
        """The decision the reserving run committed."""
        return self.receipt.decision

    def same_archive(self, archive_sha256: str) -> bool:
        """Return True if ``archive_sha256`` is the archive this run committed (X1)."""
        return hmac.compare_digest(self.receipt.archive_sha256, archive_sha256)


@dataclass(frozen=True)
class Attempt:
    """One verify run's place in the store.

    Attributes:
        attempt_id: Random ID naming the run's files and rows.
        frozen_path: Where the screen writes the frozen ZIP. It must not exist.
    """

    attempt_id: str
    frozen_path: Path


@dataclass(frozen=True)
class Commit:
    """Everything one verify run commits.

    Attributes:
        attempt: The run, whose frozen ZIP is at attempt.frozen_path.
        report: The finished report, with report_sha256 filled in.
        receipt: The signed receipt for ``report``. Its case_id and
            transfer_id are authenticated values or None.
        sender: The authenticated sender, or None. Given exactly when the
            receipt's transfer_id is.
        trusted_checkpoint: A checkpoint the history check trusted in this run,
            or None. Its hash is saved and it may raise the highest trusted
            checkpoint even after Hold or Reject. Only an Accept also makes it
            the last accepted checkpoint. Leave out a checkpoint the history
            check found in conflict (F5): its hash differs from a saved one, so
            the commit would refuse it and the run would end with exit 1
            instead of a Reject receipt. HistoryResult.trusted is never set
            after F5.
        state_revision: The revision of the checkpoint's case the run read.
            Required with ``trusted_checkpoint``.
        conflicts_with: For an X2 conflict, the attempt ID of the run that
            reserved this sender and transfer ID, from find_transfer. The run
            must be an authenticated Reject. Its attempt and audit entry are
            saved without reserving the pair again (#38).
    """

    attempt: Attempt
    report: VerificationReport
    receipt: Receipt
    sender: str | None = None
    trusted_checkpoint: Checkpoint | None = None
    state_revision: int | None = None
    conflicts_with: str | None = None


class ReceiverStore:
    """The receiver's durable state in one folder. Open it with ReceiverStore.open."""

    def __init__(self, root: Path, connection: sqlite3.Connection) -> None:
        """Use ReceiverStore.open; this only keeps the open connection."""
        self.root = root
        self._connection = connection

    @classmethod
    def open(cls, root: Path) -> Self:
        """Open the store in ``root``, creating its folders and tables on first use.

        Raises:
            StorageError: If the folder or database cannot be opened, or the
                database belongs to another schema version.
        """
        try:
            for folder in (root, root / INCOMING_FOLDER, root / ARCHIVES_FOLDER):
                folder.mkdir(exist_ok=True)
            connection = sqlite3.connect(
                root / DATABASE_NAME, timeout=LOCK_TIMEOUT_SECONDS, isolation_level=None
            )
        except (OSError, sqlite3.Error) as exc:
            raise StorageError(f"The receiver store {root} cannot be opened: {exc}") from exc
        store = cls(root, connection)
        try:
            store._prepare()
        except BaseException:
            connection.close()
            raise
        return store

    def close(self) -> None:
        """Close the database connection."""
        self._connection.close()

    def __enter__(self) -> Self:
        """Return the store, to close it with a with block."""
        return self

    def __exit__(self, *exc_info: object) -> None:
        """Close the store."""
        self.close()

    # -- Reading -------------------------------------------------------------

    def new_attempt(self) -> Attempt:
        """Return a new run's ID and the path its frozen ZIP goes to."""
        attempt_id = uuid.uuid4().hex
        return Attempt(attempt_id, self.root / INCOMING_FOLDER / f"{attempt_id}.zip")

    def case_state(self, case_id: str) -> ReceiverState:
        """Return what the store knows about ``case_id``; an empty state if nothing.

        Raises:
            StorageError: If the database cannot be read.
        """
        with self._reading():
            row = self._connection.execute(
                "SELECT revision, highest_trusted, last_accepted FROM case_state WHERE case_id = ?",
                (case_id,),
            ).fetchone()
            hashes = self._connection.execute(
                "SELECT entry_number, entry_hash FROM trusted_hashes WHERE case_id = ?",
                (case_id,),
            ).fetchall()
        if row is None:
            return ReceiverState(case_id)
        revision, highest, accepted = row
        return ReceiverState(
            case_id=case_id,
            revision=revision,
            highest_trusted=_load(highest, Checkpoint),
            last_accepted=_load(accepted, Checkpoint),
            saved_hashes=MappingProxyType(dict(hashes)),
        )

    def find_transfer(self, sender: str, transfer_id: str) -> TransferRecord | None:
        """Return the run that reserved this authenticated pair, or None.

        Call this only with a sender and transfer ID from a manifest whose
        signature verified.

        Raises:
            StorageError: If the database cannot be read.
        """
        with self._reading():
            row = self._connection.execute(
                "SELECT a.attempt_id, a.case_id, a.archive_path, a.report, a.receipt"
                " FROM transfers t JOIN attempts a ON a.attempt_id = t.attempt_id"
                " WHERE t.sender = ? AND t.transfer_id = ?",
                (sender, transfer_id),
            ).fetchone()
        if row is None:
            return None
        attempt_id, case_id, archive_path, report, receipt = row
        return TransferRecord(
            sender=sender,
            transfer_id=transfer_id,
            case_id=case_id,
            attempt_id=attempt_id,
            archive_path=self.root / archive_path,
            report=_load_required(report, VerificationReport),
            receipt=_load_required(receipt, Receipt),
        )

    def attempt_ids(self) -> list[str]:
        """Return the IDs of every committed run, oldest first."""
        with self._reading():
            rows = self._connection.execute(
                "SELECT attempt_id FROM attempts ORDER BY rowid"
            ).fetchall()
        return [attempt_id for (attempt_id,) in rows]

    # -- Writing -------------------------------------------------------------

    def discard(self, attempt: Attempt) -> None:
        """Remove a run's frozen ZIP when the run ends without a commit (exit 1 or 2)."""
        attempt.frozen_path.unlink(missing_ok=True)

    def commit(self, commit: Commit) -> None:
        """Commit one run's archive, report, receipt and audit entry together.

        Inside one transaction the store rechecks that the transfer is still
        free and the checkpoint's case has not moved since the run read it,
        writes every row, and moves the frozen ZIP into archives/. If anything
        fails the transaction rolls back, the ZIP goes back to incoming/, and
        the store is as it was.

        Raises:
            CommitRefusedError: If another run reserved the transfer or changed
                the case since this run read it.
            StorageError: If the frozen ZIP is missing or the database or file
                system fails.
            ValueError: If the commit does not hold together, or names an X2
                conflict with a run that does not hold its transfer. Both are
                bugs in the caller.
        """
        _check_commit(commit)
        attempt = commit.attempt
        archive_name = f"{ARCHIVES_FOLDER}/{attempt.attempt_id}.zip"
        archive = self.root / archive_name
        try:
            size = attempt.frozen_path.stat().st_size
        except OSError as exc:
            raise StorageError(f"The frozen ZIP {attempt.frozen_path} is missing.") from exc
        if size != commit.receipt.archive_length:
            raise StorageError("The frozen ZIP is not the size the receipt names.")

        moved = False
        try:
            self._execute("BEGIN IMMEDIATE")
            reserved = self._reserve_transfer(commit)
            state_changes = self._save_checkpoint(commit)
            self._insert_attempt(commit, archive_name)
            if reserved:
                self._execute(
                    "INSERT INTO transfers (sender, transfer_id, attempt_id) VALUES (?, ?, ?)",
                    (commit.sender, commit.receipt.transfer_id, attempt.attempt_id),
                )
            self._insert_audit(commit, reserved=reserved, state_changes=state_changes)
            attempt.frozen_path.replace(archive)
            moved = True
            self._finish_transaction()
        except BaseException as exc:
            self._roll_back()
            if moved:
                _move_back(archive, attempt.frozen_path)
            # A taken transfer is caught by _reserve_transfer under BEGIN
            # IMMEDIATE, so an IntegrityError here has another cause, such as a
            # reused attempt ID or a trigger. Report it as it is.
            if isinstance(exc, (sqlite3.Error, OSError)):
                raise StorageError(f"The receiver store commit failed: {exc}") from exc
            raise
        _make_read_only(archive)
        logger.info("Committed attempt %s (%s).", attempt.attempt_id, commit.receipt.decision)

    def published_folder(self, attempt_id: str) -> Path:
        """Return where a committed run's report and receipt are published."""
        return self.root / PUBLISHED_FOLDER / attempt_id

    def publish(self, commit: Commit) -> Path:
        """Write a committed run's report and receipt as canonical JSON; return the folder.

        Call this only after commit succeeds, so nothing is published for a run
        the store does not hold. Files are never overwritten.

        Raises:
            ConflictError: If the run was already published.
            StorageError: If the folder or a file cannot be written.
        """
        folder = self._published_folder_made(commit.attempt.attempt_id)
        write_new_file(folder / REPORT_FILE, codec.canonicalize(commit.report))
        write_new_file(folder / RECEIPT_FILE, codec.canonicalize(commit.receipt))
        return folder

    def republish(self, record: TransferRecord) -> Path:
        """Write a reserving run's missing report or receipt; return the folder (X1).

        If publish failed after that run's commit, the folder or one of its
        files is missing. This writes them from the committed record, so X1
        always points to the saved result. A file that is there is never
        overwritten.

        Raises:
            StorageError: If the folder or a file cannot be written.
        """
        folder = self._published_folder_made(record.attempt_id)
        for name, saved in ((REPORT_FILE, record.report), (RECEIPT_FILE, record.receipt)):
            try:
                write_new_file(folder / name, codec.canonicalize(saved))
            except ConflictError:
                continue  # already published
        return folder

    def _published_folder_made(self, attempt_id: str) -> Path:
        """Return a run's published folder, creating it if needed."""
        folder = self.published_folder(attempt_id)
        try:
            folder.mkdir(parents=True)
        except FileExistsError:
            pass
        except OSError as exc:
            raise StorageError(f"The folder {folder} cannot be created: {exc.strerror}.") from exc
        return folder

    # -- Steps of a commit ----------------------------------------------------

    def _reserve_transfer(self, commit: Commit) -> bool:
        """Return True if the commit reserves its transfer; refuse a taken one.

        An X2 conflict reserves nothing: the pair stays with the run that holds it.
        """
        if commit.sender is None or commit.receipt.transfer_id is None:
            return False
        taken = self._connection.execute(
            "SELECT attempt_id FROM transfers WHERE sender = ? AND transfer_id = ?",
            (commit.sender, commit.receipt.transfer_id),
        ).fetchone()
        holder = None if taken is None else taken[0]
        if commit.conflicts_with is not None:
            # Reservations are permanent, so the holder find_transfer returned
            # is still the holder.
            if holder != commit.conflicts_with:
                raise ValueError(
                    f"Attempt {commit.conflicts_with} does not hold this transfer,"
                    " so this run is not its X2 conflict."
                )
            return False
        if holder is not None:
            raise CommitRefusedError(
                "Another run reserved this transfer while this run was verifying it."
            )
        return True

    def _save_checkpoint(self, commit: Commit) -> list[str]:
        """Save the trusted checkpoint and move the case's state; return what changed."""
        checkpoint = commit.trusted_checkpoint
        if checkpoint is None:
            return []
        case_id = checkpoint.case_id
        row = self._connection.execute(
            "SELECT revision, highest_trusted, last_accepted FROM case_state WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        revision, highest_bytes, accepted_bytes = row if row is not None else (0, None, None)
        if revision != commit.state_revision:
            raise CommitRefusedError(
                f"Another run changed the saved checkpoints of case {case_id} during this run."
            )
        saved = self._connection.execute(
            "SELECT entry_hash FROM trusted_hashes WHERE case_id = ? AND entry_number = ?",
            (case_id, checkpoint.entry_number),
        ).fetchone()
        changes = []
        if saved is None:
            self._execute(
                "INSERT INTO trusted_hashes (case_id, entry_number, entry_hash) VALUES (?, ?, ?)",
                (case_id, checkpoint.entry_number, checkpoint.entry_hash),
            )
            changes.append("saved_hash")
        elif not hmac.compare_digest(saved[0], checkpoint.entry_hash):
            # The history check reports this as F5 before any commit. Reaching
            # it here means the saved hash arrived during this run.
            raise CommitRefusedError(
                f"A different checkpoint for case {case_id} entry {checkpoint.entry_number}"
                " was saved during this run."
            )
        highest = _load(highest_bytes, Checkpoint)
        if highest is None or checkpoint.entry_number > highest.entry_number:
            highest_bytes = codec.canonicalize(checkpoint)
            changes.append("highest_trusted")
        accepted = _load(accepted_bytes, Checkpoint)
        if commit.receipt.decision == Decision.ACCEPT and (
            accepted is None or checkpoint.entry_number > accepted.entry_number
        ):
            accepted_bytes = codec.canonicalize(checkpoint)
            changes.append("last_accepted")
        if changes:
            self._execute(
                "INSERT INTO case_state (case_id, revision, highest_trusted, last_accepted)"
                " VALUES (?, ?, ?, ?) ON CONFLICT (case_id) DO UPDATE SET"
                " revision = excluded.revision, highest_trusted = excluded.highest_trusted,"
                " last_accepted = excluded.last_accepted",
                (case_id, revision + 1, highest_bytes, accepted_bytes),
            )
        return changes

    def _insert_attempt(self, commit: Commit, archive_name: str) -> None:
        receipt = commit.receipt
        self._execute(
            "INSERT INTO attempts (attempt_id, committed_at, archive_path, archive_sha256,"
            " archive_length, decision, case_id, sender, transfer_id, report, receipt)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                commit.attempt.attempt_id,
                receipt.time,
                archive_name,
                receipt.archive_sha256,
                receipt.archive_length,
                receipt.decision.value,
                receipt.case_id,
                commit.sender,
                receipt.transfer_id,
                codec.canonicalize(commit.report),
                codec.canonicalize(receipt),
            ),
        )

    def _insert_audit(self, commit: Commit, *, reserved: bool, state_changes: list[str]) -> None:
        receipt = commit.receipt
        details = {
            "archive_sha256": receipt.archive_sha256,
            "case_id": receipt.case_id,
            "conflicts_with": commit.conflicts_with,
            "decision": receipt.decision.value,
            "receipt_id": receipt.receipt_id,
            "reserved_transfer": reserved,
            "sender": commit.sender,
            "state_changes": state_changes,
            "transfer_id": receipt.transfer_id,
        }
        self._execute(
            "INSERT INTO audit (time, attempt_id, event, details) VALUES (?, ?, ?, ?)",
            (receipt.time, commit.attempt.attempt_id, "verified", json.dumps(details)),
        )

    # -- Database plumbing ----------------------------------------------------

    def _prepare(self) -> None:
        """Set durable settings, then create the schema or check its version."""
        try:
            self._execute("PRAGMA synchronous = FULL")
            self._execute("PRAGMA foreign_keys = ON")
            self._execute("BEGIN IMMEDIATE")
            version = self._connection.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for statement in _statements(_SCHEMA):
                    self._execute(statement)
                self._execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                version = SCHEMA_VERSION
            self._finish_transaction()
        except sqlite3.Error as exc:
            self._roll_back()
            raise StorageError(f"The receiver store {self.root} cannot be opened: {exc}") from exc
        if version != SCHEMA_VERSION:
            raise StorageError(
                f"The receiver store {self.root} uses schema version {version}; this verifier"
                f" reads version {SCHEMA_VERSION}."
            )

    def _execute(self, sql: str, parameters: tuple[object, ...] = ()) -> None:
        self._connection.execute(sql, parameters)

    def _finish_transaction(self) -> None:
        """End the open transaction. Tests replace this to simulate a failed commit."""
        self._execute("COMMIT")

    def _roll_back(self) -> None:
        if self._connection.in_transaction:
            self._connection.execute("ROLLBACK")

    @contextmanager
    def _reading(self) -> Iterator[None]:
        try:
            yield
        except sqlite3.Error as exc:
            raise StorageError(f"The receiver store {self.root} cannot be read: {exc}") from exc


def _check_commit(commit: Commit) -> None:
    """Refuse a commit whose parts do not belong together."""
    report, receipt = commit.report, commit.receipt
    if report.report_sha256 is None or receipt.report_sha256 != report.report_sha256:
        raise ValueError("The receipt does not sign this report.")
    if (receipt.archive_sha256, receipt.archive_length) != (
        report.archive_sha256,
        report.archive_length,
    ):
        raise ValueError("The receipt and the report name different archives.")
    if (commit.sender is None) != (receipt.transfer_id is None) or (
        receipt.transfer_id is not None and receipt.case_id is None
    ):
        raise ValueError("An authenticated transfer needs its sender, case and transfer ID.")
    if (commit.trusted_checkpoint is None) != (commit.state_revision is None):
        raise ValueError("A trusted checkpoint needs the state revision the run read.")
    if commit.conflicts_with is not None and (
        receipt.transfer_id is None or receipt.decision != Decision.REJECT
    ):
        raise ValueError("An X2 conflict is an authenticated Reject.")


def _load[T: Checkpoint](data: bytes | None, model: type[T]) -> T | None:
    return None if data is None else _load_required(data, model)


def _load_required[T: VerificationReport | Receipt | Checkpoint](data: bytes, model: type[T]) -> T:
    try:
        return codec.parse_record(data, model)
    except RecordFormatError as exc:
        raise StorageError(f"The receiver store holds an unreadable {model.__name__}.") from exc


def _statements(script: str) -> list[str]:
    """Split the schema into statements; triggers hold their own semicolons."""
    statements, current = [], []
    for line in script.strip().splitlines():
        current.append(line)
        text = "\n".join(current).strip()
        if text.endswith(";") and (not text.startswith("CREATE TRIGGER") or text.endswith("END;")):
            statements.append(text)
            current = []
    return statements


def _move_back(archive: Path, frozen_path: Path) -> None:
    try:
        archive.replace(frozen_path)
    except OSError:
        logger.exception("Could not move %s back after a failed commit.", archive)


def _make_read_only(path: Path) -> None:
    try:
        path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        logger.warning("Could not make %s read-only.", path)
