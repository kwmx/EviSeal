"""Release of approved working copies (A4 section 3.3, views 08 and 13).

An investigator or team lead with an approved download grant receives a
separate working copy of one item version. At the moment of release the server
checks again, inside the unit of work that releases:

    the caller is an investigator or team lead on the case;
    the grant exists for the case, is not revoked, carries a valid system
    signature, names the caller as its requester, still has a team lead of
    the case as approver, matches its signed request entry, and covers exactly
    this item, version and the download action (approvals.verify_grant).

The copy is made through the evidence store, which never opens the original
for writing and hashes the copy against the size and SHA-256 in the item's
signed intake certificate. The release is logged as a ``release_copy`` entry
naming the approval and the release ID. A refusal is logged as a denied
``release_copy`` entry, in its own unit of work, with the reason code in
``details["denial_reason"]``. A copy the store could not confirm against the
certificate, because the original changed or the copy could not be written,
is logged as a failed entry with ``details["failure"]`` set to "copy_failed".

A working copy gets no Accept, Hold or Reject decision (A4 view 13); those
belong to a formal export checked by the receiver.

The case row is locked first, as in every service that logs to the custody
chain, and stays locked while the copy is made and hashed. A large item
therefore holds up other changes to the same case for the length of the copy.

Owner: Faisal Alhisan (@kwmx), task FAI-6
Design: A4 section 3.3 and A.5, views 08 and 13, docs/security.md
"""

import logging
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import ValidationError
from sqlalchemy.orm import Session

from eviseal.core import codec
from eviseal.core.approval import REQUESTED_ACTION_DETAIL
from eviseal.core.errors import (
    AuthorizationError,
    RecordFormatError,
    StorageError,
)
from eviseal.core.keys import KeyRole
from eviseal.core.records import (
    CustodyAction,
    CustodyResult,
    GrantAction,
    IntakeCertificate,
)
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import EvidenceItemVersion
from eviseal.server.db.models.requests import ApprovalGrant
from eviseal.server.db.session import Database
from eviseal.server.services import approvals, custody_log
from eviseal.server.services.approvals import (
    APPROVAL_ID_DETAIL,
    DENIAL_REASON_DETAIL,
    REQUEST_ROLES,
    GrantRefusedError,
)
from eviseal.server.services.cases import roles_on_case
from eviseal.server.services.context import RequestContext
from eviseal.server.signing import server_key
from eviseal.server.storage.evidence_store import open_evidence_store

logger = logging.getLogger(__name__)

# The custody detail that names a release, and so its working copy.
RELEASE_ID_DETAIL: Final = "release_id"
# The custody detail that says why a release failed.
FAILURE_DETAIL: Final = "failure"


@dataclass(frozen=True)
class ReleasedCopy:
    """A working copy released to its requester.

    ``path`` is the copy in the evidence store's working area. ``size`` and
    ``sha256`` come from the item's signed intake certificate, and the copy
    was hashed against them before release.
    """

    release_id: str
    case_id: str
    item_id: str
    version: int
    approval_id: str
    path: Path
    size: int
    sha256: str


@dataclass
class _RefusedError(Exception):
    """A refusal found inside the release's unit of work, logged afterwards."""

    reason: str
    message: str
    case_exists: bool


@dataclass
class _CopyFailedError(Exception):
    """The working copy could not be confirmed, logged afterwards."""

    request_id: str
    cause: StorageError


def release_working_copy(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    *,
    case_id: str,
    item_id: str,
    version: int,
    approval_id: str,
) -> ReleasedCopy:
    """Release a working copy of one item version under the caller's download grant.

    Each call makes a new copy and logs a new release, so one grant can be
    used again until it is revoked or lapses.

    Raises:
        InvalidRequestError: If an ID or the version breaks a rule.
        AuthorizationError: If the caller is not an investigator or team lead
            on the case, or the case does not exist (logged when it exists).
        GrantRefusedError: If the grant does not cover this release (logged),
            with the reason from approvals.verify_grant.
        StorageError: If the item's certificate fails its checks, or the copy
            does not match it (logged as failed).
    """
    approvals.check_identifier(case_id, "Case")
    approvals.check_identifier(item_id, "Item")
    approvals.check_identifier(approval_id, "Approval")
    approvals.check_version(version)
    release_id = f"release-{secrets.token_hex(8)}"
    try:
        with db.scope() as session:
            case_exists = approvals.lock_case(session, case_id)
            roles = roles_on_case(session, ctx.actor.username, case_id)
            if not roles & REQUEST_ROLES:
                raise _RefusedError(
                    reason="role" if roles else "not_assigned",
                    message=(
                        f"Only an investigator or team lead on case {case_id} can download "
                        "evidence."
                        if roles
                        else f"You are not assigned to case {case_id}."
                    ),
                    case_exists=case_exists,
                )
            grant = approvals.verify_grant(
                session,
                settings,
                case_id=case_id,
                approval_id=approval_id,
                actor=ctx.actor.username,
                item_id=item_id,
                version=version,
                action=GrantAction.DOWNLOAD,
            )
            certificate = stored_certificate(session, settings, case_id, item_id, version)
            # Logged before the copy is made: if the copy fails, the unit of
            # work rolls the entry back and the failure is logged instead.
            custody_log.record(
                session,
                settings,
                custody_log.new_event(
                    ctx,
                    case_id=case_id,
                    action=CustodyAction.RELEASE_COPY,
                    result=CustodyResult.SUCCESS,
                    item_id=item_id,
                    version=version,
                    request_id=grant.request_id,
                    details={
                        APPROVAL_ID_DETAIL: grant.approval_id,
                        RELEASE_ID_DETAIL: release_id,
                    },
                ),
            )
            try:
                path = open_evidence_store(settings).create_working_copy(
                    case_id,
                    item_id,
                    version,
                    release_id,
                    size=certificate.size,
                    sha256=certificate.sha256,
                )
            except StorageError as exc:
                raise _CopyFailedError(request_id=grant.request_id, cause=exc) from exc
    except _RefusedError as refused:
        _log_refusal(
            db,
            settings,
            ctx,
            case_id,
            item_id,
            version,
            approval_id,
            refused.reason,
            case_exists=refused.case_exists,
        )
        raise AuthorizationError(refused.message) from None
    except GrantRefusedError as refused:
        _log_refusal(
            db,
            settings,
            ctx,
            case_id,
            item_id,
            version,
            approval_id,
            refused.reason,
            case_exists=True,
        )
        raise
    except _CopyFailedError as failed:
        _log_failure(
            db,
            settings,
            ctx,
            case_id,
            item_id,
            version,
            approval_id,
            failed.request_id,
            failed.cause,
        )
        raise failed.cause from None
    logger.info(
        "Released working copy %s of case %s item %s version %s to %s.",
        release_id,
        case_id,
        item_id,
        version,
        ctx.actor.username,
    )
    return ReleasedCopy(
        release_id=release_id,
        case_id=case_id,
        item_id=item_id,
        version=version,
        approval_id=grant.approval_id,
        path=path,
        size=certificate.size,
        sha256=certificate.sha256,
    )


def stored_certificate(
    session: Session, settings: Settings, case_id: str, item_id: str, version: int
) -> IntakeCertificate:
    """Return the item version's signed intake certificate, after checking it.

    The certificate is the authoritative record of what was stored; the copy
    is checked against its size and SHA-256, never against the copy columns.

    Raises:
        StorageError: If the version is missing, or its certificate does not
            parse, fails its signature or names another item.
    """
    row = session.get(EvidenceItemVersion, (case_id, item_id, version))
    if row is None:
        raise StorageError(f"Case {case_id} has no stored item {item_id} version {version}.")
    try:
        certificate = codec.parse_record(row.certificate_json.encode("utf-8"), IntakeCertificate)
    except (RecordFormatError, ValidationError) as exc:
        raise StorageError(
            f"The intake certificate of {item_id} version {version} is malformed."
        ) from exc
    key = server_key(settings, KeyRole.SYSTEM).verification_key()
    if codec.verify(certificate, key).status != CheckStatus.VERIFIED or (
        certificate.case_id,
        certificate.item_id,
        certificate.version,
    ) != (case_id, item_id, version):
        raise StorageError(
            f"The intake certificate of {item_id} version {version} fails its checks."
        )
    return certificate


def _known_item(db: Database, case_id: str, item_id: str, version: int) -> bool:
    """Say whether the case holds this item version, so a log names only real items."""
    with db.scope() as session:
        return session.get(EvidenceItemVersion, (case_id, item_id, version)) is not None


def _known_grant(db: Database, case_id: str, approval_id: str) -> str | None:
    """Return the request ID of the case's grant ``approval_id``, or None."""
    with db.scope() as session:
        row = session.get(ApprovalGrant, approval_id)
        return row.request_id if row is not None and row.case_id == case_id else None


def _log_refusal(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    case_id: str,
    item_id: str,
    version: int,
    approval_id: str,
    reason: str,
    *,
    case_exists: bool,
) -> None:
    """Log a refused release, naming only an item and grant the case holds."""
    logger.warning(
        "Refused: %s tried to download case %s item %s version %s (%s).",
        ctx.actor.username,
        case_id,
        item_id,
        version,
        reason,
    )
    if not case_exists:
        return
    known_item = _known_item(db, case_id, item_id, version)
    request_id = _known_grant(db, case_id, approval_id)
    details: dict[str, str] = {
        DENIAL_REASON_DETAIL: reason,
        REQUESTED_ACTION_DETAIL: GrantAction.DOWNLOAD.value,
    }
    if request_id is not None:
        details[APPROVAL_ID_DETAIL] = approval_id
    custody_log.record_denial(
        db,
        settings,
        custody_log.new_event(
            ctx,
            case_id=case_id,
            action=CustodyAction.RELEASE_COPY,
            result=CustodyResult.DENIED,
            item_id=item_id if known_item else None,
            version=version if known_item else None,
            request_id=request_id,
            details=details,
        ),
    )


def _log_failure(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    case_id: str,
    item_id: str,
    version: int,
    approval_id: str,
    request_id: str,
    cause: StorageError,
) -> None:
    """Log a release whose copy failed, in its own unit of work."""
    logger.error(
        "The working copy of case %s item %s version %s could not be confirmed: %s",
        case_id,
        item_id,
        version,
        cause,
    )
    with db.scope() as session:
        approvals.lock_case(session, case_id)
        custody_log.record(
            session,
            settings,
            custody_log.new_event(
                ctx,
                case_id=case_id,
                action=CustodyAction.RELEASE_COPY,
                result=CustodyResult.FAILED,
                item_id=item_id,
                version=version,
                request_id=request_id,
                details={APPROVAL_ID_DETAIL: approval_id, FAILURE_DETAIL: "copy_failed"},
            ),
        )
