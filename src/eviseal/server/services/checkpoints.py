"""Issuing signed case checkpoints.

A checkpoint is the server's signed statement of a case log's tip: the case,
the entry number, that entry's hash, the issuer and the time. It reaches the
receiving team through a channel separate from the ZIP, so the receiver can
tell whether an export is current (A4 section 3.2 and view 06). It is signed
with the checkpoint key, never the system key.

``issue_checkpoint`` does not decide who may publish. The export service (task
FAI-8) calls it during an authorized export and writes the result to the
separate checkpoint folder; the ``eviseal-server checkpoints issue`` admin
command calls it for the operator; custody_view lets a case's team lead issue
one from the frontend, checking the role in the same unit of work through
``issue_checkpoint_in``. Every issued checkpoint is kept in the
database as a record of what the server signed.

Owner: Faisal Alhisan (@kwmx), tasks FAI-2 and FAI-8
Design: A4 section 3.2, views 06 and 08
"""

from sqlalchemy.orm import Session

from eviseal.core import codec, custody
from eviseal.core.clock import Clock, format_timestamp
from eviseal.core.errors import InvalidRequestError, NotFoundError
from eviseal.core.keys import KeyRole
from eviseal.core.records import Checkpoint
from eviseal.server.config import Settings
from eviseal.server.db.models.cases import Case
from eviseal.server.db.models.custody import CheckpointRecord
from eviseal.server.db.session import Database
from eviseal.server.services.custody_log import log_tip
from eviseal.server.signing import server_key


def issue_checkpoint(db: Database, settings: Settings, clock: Clock, case_id: str) -> Checkpoint:
    """Sign and keep a checkpoint for the current tip of a case's log.

    Raises:
        NotFoundError: If the case does not exist.
        InvalidRequestError: If the case has no custody entries yet.
        SigningError, KeyMaterialError: If the checkpoint key cannot sign.
    """
    with db.scope() as session:
        return issue_checkpoint_in(session, settings, clock, case_id)


def issue_checkpoint_in(
    session: Session, settings: Settings, clock: Clock, case_id: str
) -> Checkpoint:
    """Sign and keep a checkpoint inside the caller's unit of work.

    For services that check the caller's role in the same unit of work first.

    Raises:
        NotFoundError: If the case does not exist.
        InvalidRequestError: If the case has no custody entries yet.
        SigningError, KeyMaterialError: If the checkpoint key cannot sign.
    """
    if session.get(Case, case_id) is None:
        raise NotFoundError(f"Case {case_id} does not exist.")
    tip = log_tip(session, case_id)
    if tip is None:
        raise InvalidRequestError(
            f"Case {case_id} has no custody entries yet, so there is nothing to vouch for."
        )
    now = clock.now()
    signed = custody.checkpoint(
        [tip],
        server_key(settings, KeyRole.CHECKPOINT),
        issuer=settings.server_id,
        issue_time=format_timestamp(now),
    )
    session.add(
        CheckpointRecord(
            case_id=case_id,
            entry_number=signed.entry_number,
            entry_hash=signed.entry_hash,
            issued_at=now,
            record_json=codec.canonicalize(signed).decode("utf-8"),
        )
    )
    return signed
