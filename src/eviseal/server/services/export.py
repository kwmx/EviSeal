"""Formal export: authorize, freeze the log, build the ZIP and release it.

The export actor picks item versions, each with its export grant, and names a
recipient (A4 views 04 and 08). Inside one unit of work, with the case row
locked first as in every service that logs to the custody chain, the server:

1. Checks the actor is an investigator or team lead on the case and an export
   actor for it (approval.check_actor against the live roster).
2. Checks the recipient is named for the case and may receive the full case
   log, which every export ZIP carries from entry 1.
3. Checks every item's grant with approvals.verify_grant and the export action:
   the actor's own grant, not revoked, signed, still approved by a team lead
   on the case, matching its signed request entry, for exactly that item and
   version. An access or download grant never covers an export (A3).
4. Appends the export event, which freezes the log: the manifest signs the
   log through that entry.
5. Builds the ZIP with the package builder into the evidence store's exports
   folder, from the stored originals, their signed intake certificates, the
   grants and the full log.
6. Checks every grant again, then places a copy of the ZIP in the recipient's
   subfolder of the handoff folder. The pilot simulates the folder's access
   restriction with owner-only permissions.
7. Signs a checkpoint at the export entry and publishes it in the checkpoint
   folder, apart from the handoff folder, so the receiver gets it through a
   separate channel (A4 view 06).

Any refusal is logged as a denied export entry, in its own unit of work, with
``details["denial_reason"]``, and no ZIP bytes are released: every file the
export wrote is deleted, and the export entry rolls back with the unit of
work. The same happens when anything else fails part way.

Who may export: the pilot has no export role. The export actors are the case's
investigators and team leads (approvals.case_roster), and each exported item
needs an export grant that names the exporter as its requester.

The case lock is held while the ZIP is built, so a large export holds up other
changes to the same case for that long.

Owner: Faisal Alhisan (@kwmx), task FAI-8
Design: A4 sections 3.3 to 3.5, views 04, 06 and 08, docs/records.md (ZIP layout)
"""

import hmac
import logging
import os
import secrets
import shutil
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from eviseal.contracts.api import MAX_EXPORT_ITEMS
from eviseal.core import approval, codec
from eviseal.core.approval import REQUESTED_ACTION_DETAIL
from eviseal.core.errors import AuthorizationError, ConflictError, InvalidRequestError, StorageError
from eviseal.core.keys import KeyRole
from eviseal.core.records import Approval, Checkpoint, CustodyAction, CustodyResult, GrantAction
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.custody import CheckpointRecord
from eviseal.server.db.models.evidence import EvidenceItemVersion
from eviseal.server.db.models.requests import ApprovalGrant
from eviseal.server.db.models.transfers import CaseRecipient, Transfer, TransferItem
from eviseal.server.db.session import Database
from eviseal.server.services import approvals, checkpoints, custody_log
from eviseal.server.services.approvals import (
    APPROVAL_ID_DETAIL,
    DENIAL_REASON_DETAIL,
    REQUEST_ROLES,
    GrantRefusedError,
)
from eviseal.server.services.cases import roles_on_case
from eviseal.server.services.context import RequestContext
from eviseal.server.services.packaging import ExhibitInput, PackageRequest, build_package
from eviseal.server.services.release import stored_certificate
from eviseal.server.signing import server_key
from eviseal.server.storage.evidence_store import open_evidence_store

logger = logging.getLogger(__name__)

# Custody details on an export entry.
TRANSFER_ID_DETAIL: Final = "transfer_id"
RECIPIENT_DETAIL: Final = "recipient"

# Folders and copies in the handoff and checkpoint folders are for the
# server's own user only, which stands in for the restricted handoff folder.
_DIR_MODE: Final = 0o700
_FILE_MODE: Final = 0o600
_COPY_CHUNK_BYTES: Final = 1024 * 1024


@dataclass(frozen=True)
class ExportItem:
    """One item version to export, and the caller's export grant for it."""

    item_id: str
    version: int
    approval_id: str


@dataclass(frozen=True)
class ExportResult:
    """A released export.

    ``zip_path`` is the ZIP in the evidence store's exports folder and
    ``handoff_path`` its copy in the handoff folder. ``checkpoint`` signs the
    log at ``export_entry`` and was published at ``checkpoint_path``.
    """

    transfer_id: str
    case_id: str
    recipient_id: str
    export_actor: str
    zip_path: Path
    handoff_path: Path
    zip_sha256: str
    zip_length: int
    member_count: int
    export_entry: int
    checkpoint: Checkpoint
    checkpoint_path: Path


@dataclass
class _RefusedError(Exception):
    """A refusal found inside the export's unit of work, logged afterwards."""

    reason: str
    message: str
    case_exists: bool
    item: ExportItem | None = None
    recipient_named: bool = False


@dataclass
class _Written:
    """Files the export has written so far, deleted again if it does not finish."""

    paths: list[Path] = field(default_factory=list)

    def remove_all(self) -> None:
        for path in reversed(self.paths):
            try:
                path.chmod(0o600)
                path.unlink(missing_ok=True)
            except OSError:
                logger.warning("Could not delete %s after a failed export.", path.name)


def export_transfer(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    *,
    case_id: str,
    recipient_id: str,
    items: Sequence[ExportItem],
) -> ExportResult:
    """Export ``items`` to ``recipient_id`` as one signed ZIP and release it.

    Raises:
        InvalidRequestError: If an ID, a version or the item list breaks a rule.
        AuthorizationError: If the caller may not export, the recipient is not
            named for the case or may not receive the full log, or a grant does
            not cover its item (logged when the case exists).
        StorageError: If an original no longer matches its certificate, or a
            file cannot be written. Nothing is released.
        SigningError, KeyMaterialError: If a server key cannot sign.
    """
    _check_request(case_id, recipient_id, items)
    actor = ctx.actor.username
    transfer_id = f"transfer-{secrets.token_hex(8)}"
    written = _Written()
    try:
        try:
            with db.scope() as session:
                result = _export_in(
                    session, settings, ctx, case_id, recipient_id, items, transfer_id, written
                )
        except _RefusedError as refused:
            _log_refusal(db, settings, ctx, case_id, recipient_id, refused)
            raise AuthorizationError(refused.message) from None
    except BaseException:
        written.remove_all()
        raise
    logger.info(
        "%s exported transfer %s of case %s to %s: %d items, %d bytes.",
        actor,
        transfer_id,
        case_id,
        recipient_id,
        len(items),
        result.zip_length,
    )
    return result


def _export_in(
    session: Session,
    settings: Settings,
    ctx: RequestContext,
    case_id: str,
    recipient_id: str,
    items: Sequence[ExportItem],
    transfer_id: str,
    written: _Written,
) -> ExportResult:
    """Run the export inside one unit of work. See the module docstring for the steps."""
    actor = ctx.actor.username
    case_exists = approvals.lock_case(session, case_id)
    roles = roles_on_case(session, actor, case_id)
    if not roles & REQUEST_ROLES:
        raise _RefusedError(
            reason="role" if roles else "not_assigned",
            message=(
                f"Only an investigator or team lead on case {case_id} can export."
                if roles
                else f"You are not assigned to case {case_id}."
            ),
            case_exists=case_exists,
        )
    actor_check = approval.check_actor(actor, approvals.case_roster(session, case_id))
    if actor_check.status != CheckStatus.VERIFIED:
        raise _RefusedError(actor_check.reason, actor_check.message, case_exists=True)
    recipient = session.get(CaseRecipient, (case_id, recipient_id))
    if recipient is None:
        raise _RefusedError(
            "recipient_not_named",
            f"Case {case_id} names no recipient {recipient_id}.",
            case_exists=True,
        )
    if not recipient.full_log_allowed:
        raise _RefusedError(
            "recipient_full_log",
            f"Recipient {recipient_id} may not receive the full case log, which every export "
            "carries.",
            case_exists=True,
            recipient_named=True,
        )
    grants = _verify_grants(session, settings, case_id, actor, items)

    store = open_evidence_store(settings)
    exhibits = [
        ExhibitInput(
            source=store.original_path(case_id, item.item_id, item.version),
            certificate=stored_certificate(session, settings, case_id, item.item_id, item.version),
            approval_id=grant.approval_id,
        )
        for item, grant in zip(items, grants, strict=True)
    ]
    export_entry = custody_log.record(
        session,
        settings,
        custody_log.new_event(
            ctx,
            case_id=case_id,
            action=CustodyAction.EXPORT,
            result=CustodyResult.SUCCESS,
            details={TRANSFER_ID_DETAIL: transfer_id, RECIPIENT_DETAIL: recipient_id},
        ),
    )
    log = custody_log.case_log(session, case_id)
    if log[-1] != export_entry:  # pragma: no cover - the case lock prevents it
        raise StorageError(f"The custody log of case {case_id} moved during the export.")

    zip_path = store.new_export_path(case_id, transfer_id)
    written.paths.append(zip_path)
    built = build_package(
        PackageRequest(
            sender=settings.server_id,
            recipient=recipient_id,
            export_actor=actor,
            case_id=case_id,
            transfer_id=transfer_id,
            policy_version=settings.export_policy_version,
            exhibits=exhibits,
            approvals=grants,
            custody_log=log,
        ),
        server_key(settings, KeyRole.SYSTEM),
        zip_path,
    )

    # Recheck access before any byte leaves the server (A4 view 08, step 5).
    _verify_grants(session, settings, case_id, actor, items)
    handoff_path = _place_in_handoff(settings, recipient_id, transfer_id, zip_path, built.sha256)
    written.paths.append(handoff_path)

    checkpoint = checkpoints.issue_checkpoint_in(session, settings, ctx.clock, case_id)
    checkpoint_path = _publish_checkpoint(settings, checkpoint)
    written.paths.append(checkpoint_path)

    session.flush()
    checkpoint_id = session.scalar(
        select(CheckpointRecord.checkpoint_id)
        .where(CheckpointRecord.case_id == case_id)
        .order_by(CheckpointRecord.checkpoint_id.desc())
        .limit(1)
    )
    if checkpoint_id is None:  # pragma: no cover - issue_checkpoint_in just stored it
        raise StorageError(f"The checkpoint for transfer {transfer_id} was not stored.")
    session.add(
        Transfer(
            transfer_id=transfer_id,
            case_id=case_id,
            recipient_id=recipient_id,
            export_actor=actor,
            exported_at=ctx.clock.now(),
            export_entry=export_entry.entry_number,
            checkpoint_id=checkpoint_id,
            zip_sha256=built.sha256,
            zip_length=built.length,
            member_count=built.manifest.member_count,
            manifest_json=codec.canonicalize(built.manifest).decode("utf-8"),
        )
    )
    session.flush()
    for item, grant in zip(items, grants, strict=True):
        session.add(
            TransferItem(
                transfer_id=transfer_id,
                case_id=case_id,
                item_id=item.item_id,
                version=item.version,
                approval_id=grant.approval_id,
            )
        )
    return ExportResult(
        transfer_id=transfer_id,
        case_id=case_id,
        recipient_id=recipient_id,
        export_actor=actor,
        zip_path=zip_path,
        handoff_path=handoff_path,
        zip_sha256=built.sha256,
        zip_length=built.length,
        member_count=built.manifest.member_count,
        export_entry=export_entry.entry_number,
        checkpoint=checkpoint,
        checkpoint_path=checkpoint_path,
    )


def _verify_grants(
    session: Session, settings: Settings, case_id: str, actor: str, items: Sequence[ExportItem]
) -> list[Approval]:
    """Check every item's export grant, and name the item a refusal is about."""
    grants: list[Approval] = []
    for item in items:
        try:
            grants.append(
                approvals.verify_grant(
                    session,
                    settings,
                    case_id=case_id,
                    approval_id=item.approval_id,
                    actor=actor,
                    item_id=item.item_id,
                    version=item.version,
                    action=GrantAction.EXPORT,
                )
            )
        except GrantRefusedError as refused:
            raise _RefusedError(
                refused.reason, str(refused), case_exists=True, item=item, recipient_named=True
            ) from refused
    return grants


def _place_in_handoff(
    settings: Settings, recipient_id: str, transfer_id: str, zip_path: Path, sha256: str
) -> Path:
    """Copy the finished ZIP into the recipient's handoff folder and confirm the copy.

    Raises:
        ConflictError: If the handoff folder already holds this transfer.
        StorageError: If the copy cannot be written or does not match.
    """
    folder = settings.handoff_dir / recipient_id
    destination = folder / f"{transfer_id}.zip"
    _make_private_dir(folder)
    try:
        with zip_path.open("rb") as source, destination.open("xb") as target:
            shutil.copyfileobj(source, target, _COPY_CHUNK_BYTES)
            target.flush()
            os.fsync(target.fileno())
        destination.chmod(_FILE_MODE)
        with destination.open("rb") as copied:
            digest, _length = codec.digest_stream(copied)
    except FileExistsError as exc:
        raise ConflictError(f"The handoff folder already holds transfer {transfer_id}.") from exc
    except OSError as exc:
        destination.unlink(missing_ok=True)
        raise StorageError(
            f"Could not place transfer {transfer_id} in the handoff folder."
        ) from exc
    if not hmac.compare_digest(digest, sha256):
        destination.unlink(missing_ok=True)
        raise StorageError(f"The handoff copy of transfer {transfer_id} does not match the ZIP.")
    return destination


def _publish_checkpoint(settings: Settings, checkpoint: Checkpoint) -> Path:
    """Write the checkpoint's canonical bytes to the case's checkpoint folder.

    Raises:
        ConflictError: If a checkpoint for this entry was already published.
        StorageError: If the file cannot be written.
    """
    folder = settings.checkpoint_dir / checkpoint.case_id
    destination = folder / f"{checkpoint.case_id}-entry-{checkpoint.entry_number}.json"
    _make_private_dir(folder)
    try:
        with destination.open("xb") as target:
            target.write(codec.canonicalize(checkpoint))
            target.flush()
            os.fsync(target.fileno())
        destination.chmod(_FILE_MODE)
    except FileExistsError as exc:
        raise ConflictError(
            f"A checkpoint for entry {checkpoint.entry_number} of case {checkpoint.case_id} "
            "was already published."
        ) from exc
    except OSError as exc:
        destination.unlink(missing_ok=True)
        raise StorageError("Could not publish the checkpoint.") from exc
    return destination


def _make_private_dir(path: Path) -> None:
    """Create ``path`` and its parents for the server's user only."""
    try:
        path.mkdir(parents=True, exist_ok=True, mode=_DIR_MODE)
    except OSError as exc:
        raise StorageError("Could not create an export folder.") from exc


def _check_request(case_id: str, recipient_id: str, items: Sequence[ExportItem]) -> None:
    """Refuse a malformed export request before anything is read or written."""
    approvals.check_identifier(case_id, "Case")
    approvals.check_identifier(recipient_id, "Recipient")
    # Each item adds three ZIP members (exhibit, certificate, grant), well within
    # the receiver's 1,000-member default.
    if not 1 <= len(items) <= MAX_EXPORT_ITEMS:
        raise InvalidRequestError(f"Export 1 to {MAX_EXPORT_ITEMS} item versions at a time.")
    seen_items: set[tuple[str, int]] = set()
    seen_grants: set[str] = set()
    for item in items:
        approvals.check_identifier(item.item_id, "Item")
        approvals.check_version(item.version)
        approvals.check_identifier(item.approval_id, "Approval")
        if (item.item_id, item.version) in seen_items or item.approval_id in seen_grants:
            raise InvalidRequestError("List each item version and each grant once.")
        seen_items.add((item.item_id, item.version))
        seen_grants.add(item.approval_id)


def _log_refusal(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    case_id: str,
    recipient_id: str,
    refused: _RefusedError,
) -> None:
    """Log a refused export, naming only an item, grant and recipient the case holds."""
    logger.warning(
        "Refused: %s tried to export from case %s to %s (%s).",
        ctx.actor.username,
        case_id,
        recipient_id,
        refused.reason,
    )
    if not refused.case_exists:
        return
    details: dict[str, str] = {
        DENIAL_REASON_DETAIL: refused.reason,
        REQUESTED_ACTION_DETAIL: GrantAction.EXPORT.value,
    }
    item_id: str | None = None
    version: int | None = None
    request_id: str | None = None
    with db.scope() as session:
        if refused.recipient_named:
            details[RECIPIENT_DETAIL] = recipient_id
        item = refused.item
        if item is not None:
            if session.get(EvidenceItemVersion, (case_id, item.item_id, item.version)):
                item_id, version = item.item_id, item.version
            grant = session.get(ApprovalGrant, item.approval_id)
            if grant is not None and grant.case_id == case_id:
                details[APPROVAL_ID_DETAIL] = item.approval_id
                request_id = grant.request_id
    custody_log.record_denial(
        db,
        settings,
        custody_log.new_event(
            ctx,
            case_id=case_id,
            action=CustodyAction.EXPORT,
            result=CustodyResult.DENIED,
            item_id=item_id,
            version=version,
            request_id=request_id,
            details=details,
        ),
    )
