"""Storing and reading each case's custody log.

Every service that changes something on a case logs it here, in the same unit
of work as the change, so the log and the data never disagree. A refused action
is logged with ``record_denial`` in its own unit of work, which commits even
though the request then fails (service rule 3 in eviseal.server.services).

How an append stays in order:
    ``record`` locks the case row (SELECT ... FOR UPDATE on PostgreSQL and
    MySQL), reads the current tip, links and signs the new entry with the
    system key through eviseal.core.custody.append, and stores it. The
    primary key on (case, entry number) is the backstop: if two appends still
    collide, the second fails with ConflictError and its whole unit of work
    rolls back. SQLite allows one writer at a time, which serializes appends
    in tests and local runs.

Reading the log back checks each stored row three ways before it is used: its
signed bytes match its recorded hash, its case and entry number columns match
the case and number inside the signed entry, and the log's numbers run 1, 2, 3
with no gaps. A row edited, renumbered, moved or deleted directly in the
database therefore stops appends and exports with StorageError. Removing the
newest rows cannot be seen this way; the separately published checkpoints are
what catch that (A4 view 06). Checking every link and signature is
custody.check_chain's job (task SAE-3).

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: A4 section 3.2, views 07 and 08, docs/records.md (custody chain)
"""

from collections.abc import Mapping

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from eviseal.core import codec, custody
from eviseal.core.clock import format_timestamp, parse_timestamp
from eviseal.core.custody import CustodyEvent
from eviseal.core.errors import ConflictError, NotFoundError, RecordFormatError, StorageError
from eviseal.core.keys import KeyRole
from eviseal.core.records import CustodyAction, CustodyEntry, CustodyResult, JsonScalar
from eviseal.server.config import Settings
from eviseal.server.db.models.cases import Case
from eviseal.server.db.models.custody import CustodyRecord
from eviseal.server.db.session import Database
from eviseal.server.services.context import RequestContext
from eviseal.server.signing import server_key


def new_event(
    ctx: RequestContext,
    *,
    case_id: str,
    action: CustodyAction,
    result: CustodyResult,
    item_id: str | None = None,
    version: int | None = None,
    request_id: str | None = None,
    details: Mapping[str, JsonScalar] | None = None,
) -> CustodyEvent:
    """Build an event for the current actor at the current time."""
    return CustodyEvent(
        case_id=case_id,
        time=format_timestamp(ctx.clock.now()),
        actor=ctx.actor.username,
        action=action,
        result=result,
        item_id=item_id,
        version=version,
        request_id=request_id,
        details=dict(details or {}),
    )


def record(session: Session, settings: Settings, event: CustodyEvent) -> CustodyEntry:
    """Append ``event`` to its case's log inside the caller's unit of work.

    Raises:
        NotFoundError: If the case does not exist.
        ConflictError: If another append took the same entry number first.
        SigningError, KeyMaterialError: If the system key cannot sign.
    """
    # populate_existing makes the locking SELECT run even when the caller has
    # already loaded this case; without it the lock would be skipped silently.
    if session.get(Case, event.case_id, with_for_update=True, populate_existing=True) is None:
        raise NotFoundError(f"Case {event.case_id} does not exist.")
    tip = log_tip(session, event.case_id)
    entry = custody.append([tip] if tip else [], event, server_key(settings, KeyRole.SYSTEM))
    session.add(_to_row(entry))
    try:
        session.flush()
    except IntegrityError as exc:
        raise ConflictError(
            f"Another change to case {event.case_id} was logged at the same moment. Try again."
        ) from exc
    return entry


def record_denial(db: Database, settings: Settings, event: CustodyEvent) -> CustodyEntry:
    """Log a refused action in its own unit of work, which commits at once.

    Call this before the request's own unit of work writes anything, and in
    particular before it logs anything on the same case. SQLite allows one
    writer at a time, and on PostgreSQL and MySQL an earlier append holds the
    case's row lock until that unit of work ends, so either would block this
    call.

    Raises:
        ValueError: If the event's result is not DENIED.
        NotFoundError: If the case does not exist.
    """
    if event.result is not CustodyResult.DENIED:
        raise ValueError("record_denial logs only events whose result is DENIED.")
    with db.scope() as session:
        return record(session, settings, event)


def log_tip(session: Session, case_id: str) -> CustodyEntry | None:
    """Return the last entry of a case's log, or None if the log is empty.

    Raises:
        StorageError: If the stored tip fails a check (see the module docstring),
            or rows below it are missing.
    """
    row = session.scalars(
        select(CustodyRecord)
        .where(CustodyRecord.case_id == case_id)
        .order_by(CustodyRecord.entry_number.desc())
        .limit(1)
    ).first()
    if row is None:
        return None
    tip = _from_row(row)
    # With entries numbered from 1 and no gaps, the count equals the tip's number.
    count = session.scalar(
        select(func.count()).select_from(CustodyRecord).where(CustodyRecord.case_id == case_id)
    )
    if count != tip.entry_number:
        raise StorageError(
            f"The custody log of case {case_id} has {count} rows but its tip is entry "
            f"{tip.entry_number}; entries are missing."
        )
    return tip


def case_log(session: Session, case_id: str) -> list[CustodyEntry]:
    """Return a case's full log from entry 1, in order.

    Raises:
        StorageError: If any stored row fails a check (see the module docstring).
    """
    rows = session.scalars(
        select(CustodyRecord)
        .where(CustodyRecord.case_id == case_id)
        .order_by(CustodyRecord.entry_number)
    )
    entries = [_from_row(row) for row in rows]
    for expected, entry in enumerate(entries, start=1):
        if entry.entry_number != expected:
            raise StorageError(
                f"The custody log of case {case_id} jumps from entry {expected - 1} to entry "
                f"{entry.entry_number}; entries are missing."
            )
    return entries


def logged_entry(session: Session, case_id: str, entry_number: int) -> CustodyEntry:
    """Return one stored entry of a case's log, after the same row checks.

    Raises:
        NotFoundError: If the case's log has no entry with that number.
        StorageError: If the stored row fails a check (see the module docstring).
    """
    row = session.get(CustodyRecord, (case_id, entry_number))
    if row is None:
        raise NotFoundError(f"The custody log of case {case_id} has no entry {entry_number}.")
    return _from_row(row)


def _to_row(entry: CustodyEntry) -> CustodyRecord:
    """Store a signed entry with its exact canonical bytes and search columns."""
    return CustodyRecord(
        case_id=entry.case_id,
        entry_number=entry.entry_number,
        entry_hash=custody.entry_hash(entry),
        record_json=codec.canonicalize(entry).decode("utf-8"),
        recorded_at=parse_timestamp(entry.time),
        actor=entry.actor,
        action=entry.action.value,
        result=entry.result.value,
        item_id=entry.item_id,
        version=entry.version,
        request_id=entry.request_id,
    )


def _from_row(row: CustodyRecord) -> CustodyEntry:
    """Parse a stored entry and confirm the row still agrees with it.

    The case and number columns decide which log a row belongs to and where it
    sits, but they are not signed. They must match the signed entry.
    """
    try:
        entry = codec.parse_record(row.record_json.encode("utf-8"), CustodyEntry)
    except RecordFormatError as exc:
        # Stored bytes the server wrote itself; unreadable means the row was altered.
        raise StorageError(
            f"Custody entry {row.entry_number} of case {row.case_id} cannot be read."
        ) from exc
    if custody.entry_hash(entry) != row.entry_hash:
        raise StorageError(
            f"Custody entry {row.entry_number} of case {row.case_id} does not match its hash."
        )
    if (entry.case_id, entry.entry_number) != (row.case_id, row.entry_number):
        raise StorageError(
            f"The custody row stored as entry {row.entry_number} of case {row.case_id} holds "
            f"entry {entry.entry_number} of case {entry.case_id}."
        )
    return entry
