"""Storing and reading each case's custody log.

Every service that changes something on a case logs it here, in the same unit
of work as the change, so the log and the data never disagree. A refused action
is logged with ``record_denial`` in its own unit of work, which commits even
though the request then fails (service rule 3 in eviseal.server.services).

How an append stays in order:
    ``record`` locks the case row (SELECT ... FOR UPDATE on PostgreSQL), reads
    the current tip, links and signs the new entry with the system key through
    eviseal.core.custody.append, and stores it. The primary key on (case,
    entry number) is the backstop: if two appends still collide, the second
    fails with ConflictError and its whole unit of work rolls back. SQLite
    allows one writer at a time, which serializes appends in tests and local
    runs.

Reading the log back checks each stored entry against its recorded hash, so a
row edited directly in the database is caught before it is exported.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: A4 section 3.2, views 07 and 08, docs/records.md (custody chain)
"""

from collections.abc import Mapping

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from eviseal.core import codec, custody
from eviseal.core.clock import format_timestamp, parse_timestamp
from eviseal.core.custody import CustodyEvent
from eviseal.core.errors import ConflictError, NotFoundError, StorageError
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
    writer at a time, and on PostgreSQL an earlier append holds the case's row
    lock until that unit of work ends, so either would block this call.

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
        StorageError: If the stored entry does not match its recorded hash.
    """
    row = session.scalars(
        select(CustodyRecord)
        .where(CustodyRecord.case_id == case_id)
        .order_by(CustodyRecord.entry_number.desc())
        .limit(1)
    ).first()
    return None if row is None else _from_row(row)


def case_log(session: Session, case_id: str) -> list[CustodyEntry]:
    """Return a case's full log from entry 1, in order.

    Raises:
        StorageError: If any stored entry does not match its recorded hash.
    """
    rows = session.scalars(
        select(CustodyRecord)
        .where(CustodyRecord.case_id == case_id)
        .order_by(CustodyRecord.entry_number)
    )
    return [_from_row(row) for row in rows]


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
    """Parse a stored entry and confirm it still matches its recorded hash."""
    entry = codec.parse_record(row.record_json.encode("utf-8"), CustodyEntry)
    if custody.entry_hash(entry) != row.entry_hash:
        raise StorageError(
            f"Custody entry {row.entry_number} of case {row.case_id} does not match its hash."
        )
    return entry
