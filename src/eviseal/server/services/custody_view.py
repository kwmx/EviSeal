"""What case members may read of the custody log, and checkpoints on request.

The frontend's custody log and evidence item screens show a case's signed log,
its entry hashes and the latest checkpoint. A team lead can also issue a fresh
checkpoint from that screen. These functions add the access rules on top of
custody_log (storage and read-back checks) and checkpoints (signing):

    Anyone assigned to the case, in any role, may read its log. An
    administrator without a role on the case may not: admin rights cover users
    and cases, never evidence or its history (docs/security.md).
    Only a leader on the case may issue a checkpoint. The
    ``eviseal-server checkpoints issue`` admin command stays available to the
    operator.
    A refusal gives the same reply whether or not the case exists, so it
    reveals nothing about other cases.

Reading the log runs custody_log's stored-row checks on every entry, so a row
edited, moved, renumbered or deleted in the database fails the request with
StorageError instead of showing a doctored log. The reply also carries the
result of custody.check_chain over the whole log (every signature and link),
which the frontend shows as the chain status. It reuses the receiver's check
rather than a second copy of it.

Refusals go to the server log only: reading the log and issuing a checkpoint
have no custody action of their own in the frozen action list.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: A4 section 3.2 and view 06, docs/records.md (custody chain)
"""

import logging
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from eviseal.core import codec, custody
from eviseal.core.errors import (
    AuthorizationError,
    InvalidRequestError,
    RecordFormatError,
    StorageError,
)
from eviseal.core.keys import KeyRole
from eviseal.core.records import (
    IDENTIFIER_RULE,
    Checkpoint,
    CustodyEntry,
    LogExcerpt,
    Role,
    is_identifier,
)
from eviseal.core.results import CheckResult
from eviseal.server.config import Settings
from eviseal.server.db.models.custody import CheckpointRecord
from eviseal.server.db.session import Database
from eviseal.server.services import checkpoints
from eviseal.server.services.cases import roles_on_case
from eviseal.server.services.context import RequestContext
from eviseal.server.services.custody_log import case_log
from eviseal.server.signing import server_key

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LoggedEntry:
    """One signed custody entry and its hash, the value the next entry links to."""

    entry: CustodyEntry
    entry_hash: str


@dataclass(frozen=True)
class CaseLogView:
    """A case's custody log as a case member sees it."""

    case_id: str
    entries: list[LoggedEntry]
    latest_checkpoint: Checkpoint | None
    chain_check: CheckResult | None


def read_case_log(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    case_id: str,
    *,
    item_id: str | None = None,
) -> CaseLogView:
    """Return a case's log from entry 1, or only one item's entries, for a case member.

    The reply also carries ``chain_check``: custody.check_chain run over the
    whole stored log, every signature and link from entry 1 to the newest
    entry, even when only one item's entries are shown.

    Raises:
        InvalidRequestError: If the case or item ID breaks the identifier rule.
        AuthorizationError: If the caller holds no role on the case, or it does
            not exist.
        StorageError: If a stored entry fails its read-back checks.
    """
    _check_identifier(case_id, "Case")
    if item_id is not None:
        _check_identifier(item_id, "Item")
    with db.scope() as session:
        if not roles_on_case(session, ctx.actor.username, case_id):
            logger.warning(
                "Refused: %s tried to read the custody log of case %s without a role on it.",
                ctx.actor.username,
                case_id,
            )
            raise AuthorizationError(f"You are not assigned to case {case_id}.")
        entries = case_log(session, case_id)
        latest = _latest_checkpoint(session, case_id)
    shown = [entry for entry in entries if item_id is None or entry.item_id == item_id]
    return CaseLogView(
        case_id=case_id,
        entries=[LoggedEntry(entry, custody.entry_hash(entry)) for entry in shown],
        latest_checkpoint=latest,
        chain_check=_chain_check(entries, settings),
    )


def issue_checkpoint_as_leader(
    db: Database, settings: Settings, ctx: RequestContext, case_id: str
) -> Checkpoint:
    """Sign a checkpoint for the case's current tip, if the caller leads the case.

    Raises:
        InvalidRequestError: If the case ID is malformed, or the log is empty.
        AuthorizationError: If the caller is not a leader on the case, or it
            does not exist.
        SigningError, KeyMaterialError: If the checkpoint key cannot sign.
    """
    _check_identifier(case_id, "Case")
    with db.scope() as session:
        # Checked in the same unit of work that signs, so a role removed in
        # between cannot slip through.
        if Role.LEADER not in roles_on_case(session, ctx.actor.username, case_id):
            logger.warning(
                "Refused: %s tried to issue a checkpoint for case %s without the leader role.",
                ctx.actor.username,
                case_id,
            )
            raise AuthorizationError(
                f"Only a team lead assigned to case {case_id} can issue its checkpoint."
            )
        signed = checkpoints.issue_checkpoint_in(session, settings, ctx.clock, case_id)
    logger.info(
        "Checkpoint for case %s at entry %d issued by %s.",
        case_id,
        signed.entry_number,
        ctx.actor.username,
    )
    return signed


def _chain_check(entries: list[CustodyEntry], settings: Settings) -> CheckResult | None:
    """Check every signature and link of the stored log, or return None if it is empty.

    The tip is the newest stored entry, so this proves the log is intact up to
    it. Removing the newest entries cannot be seen this way; a published
    checkpoint catches that (A4 view 06). The server's own system key is the
    only trusted key, so an entry signed by any other key, such as one from
    before a key change, is reported as untrusted_signer.
    """
    if not entries:
        return None
    tip = entries[-1]
    key = server_key(settings, KeyRole.SYSTEM).verification_key()
    return custody.check_chain(
        entries,
        LogExcerpt(last_entry=tip.entry_number, last_entry_hash=custody.entry_hash(tip)),
        {key.key_id: key},
    )


def _latest_checkpoint(session: Session, case_id: str) -> Checkpoint | None:
    """Return the newest checkpoint the server issued for a case, or None."""
    row = session.scalars(
        select(CheckpointRecord)
        .where(CheckpointRecord.case_id == case_id)
        .order_by(CheckpointRecord.checkpoint_id.desc())
        .limit(1)
    ).first()
    if row is None:
        return None
    try:
        return codec.parse_record(row.record_json.encode("utf-8"), Checkpoint)
    except RecordFormatError as exc:
        # The server wrote this row itself; unreadable means it was altered.
        raise StorageError(f"A stored checkpoint of case {case_id} cannot be read.") from exc


def _check_identifier(value: str, label: str) -> None:
    """Refuse an ID that could never name a case or item."""
    if not is_identifier(value):
        raise InvalidRequestError(f"{label} IDs use {IDENTIFIER_RULE}.")
