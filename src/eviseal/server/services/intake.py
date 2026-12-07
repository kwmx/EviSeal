"""Evidence intake: register a finished upload as a stored, hashed and certified item.

A seizing officer on the case hands over an upload they finished
(docs/uploads.md). In one unit of work intake:

    locks the case row, as every service that logs to the custody chain does;
    checks the caller is a seizing officer on the case;
    claims the upload (uploads.claim_completed_upload), which checks the
    caller owns it, every byte has arrived and nobody claimed it before;
    hashes every staged byte with codec.digest_stream and refuses the item if
    the length differs from the upload's or a declared SHA-256 differs;
    generates the item ID: "item-" and 12 random lowercase hex digits, so IDs
    never differ only in case and never come from a file name;
    signs the intake certificate with the system key, writes the item rows and
    logs a successful ``intake`` entry;
    and, last, moves the staged file into the evidence store, which makes it
    read-only and hashes the stored copy against the same size and SHA-256.

Before signing, intake indexes the file (eviseal.server.services.indexing).
A raw ext4 image gets a coverage of complete or incomplete, and the
certificate binds its profile, leaf count and Merkle root. Intake then signs
the Inventory, keeps it and logs an ``index`` entry after the ``intake`` one,
in the same unit of work. Anything else, or an image The Sleuth Kit could not
read at all, is ``opaque`` with those three fields null. A parsing problem
never refuses the item: it only makes coverage incomplete.

Refusals and failures are logged in their own unit of work after the main one
rolls back, as in eviseal.server.services.release: a caller without the seizing
officer role gets a denied ``intake`` entry with ``details["denial_reason"]``,
and a hash or length mismatch gets a failed entry with ``details["failure"]``.
Either way the upload is complete and unclaimed again, so the officer can
cancel it.

If the commit fails after the store has placed the original, the database
holds no row for it and the upload's staged file is gone. The original stays
in the store as an orphan: nothing is ever deleted from the originals area.
The error is logged with the storage reference so an administrator can find
it, and the officer uploads the file again. That retry gets a new random item
ID, so it never collides with the orphan.

Owner: Adel Alrashdi (@adel14saad), task ADL-2
Design: A4 sections 3.2 and 3.4, view 08, docs/uploads.md (handing over to intake)
"""

import logging
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from eviseal.core import codec
from eviseal.core.clock import format_timestamp
from eviseal.core.errors import AuthorizationError, InvalidRequestError, NotFoundError
from eviseal.core.keys import KeyRole, SigningKey
from eviseal.core.records import (
    Coverage,
    CustodyAction,
    CustodyResult,
    IntakeCertificate,
    Inventory,
    Role,
)
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import EvidenceItem, EvidenceItemVersion
from eviseal.server.db.session import Database
from eviseal.server.services import approvals, custody_log, indexing, uploads
from eviseal.server.services.approvals import DENIAL_REASON_DETAIL
from eviseal.server.services.cases import roles_on_case
from eviseal.server.services.context import RequestContext
from eviseal.server.services.release import FAILURE_DETAIL, stored_certificate
from eviseal.server.signing import server_key
from eviseal.server.storage.evidence_store import StoredOriginal, open_evidence_store

logger = logging.getLogger(__name__)

# The pilot stores one version per item; later versions wait for Semester 2.
FIRST_VERSION: Final = 1
ITEM_ID_PREFIX: Final = "item-"
# 6 random bytes give 12 hex digits: a clash needs about 16 million items in a case.
ITEM_ID_RANDOM_BYTES: Final = 6
# The officer's statement, in UTF-8 bytes. MySQL's TEXT column holds 64 KiB.
ACQUISITION_DETAILS_MAX_BYTES: Final = 4096
# Roles that may see a case's item list. Seeing an item gives no access to it.
LIST_ROLES: Final = frozenset({Role.SEIZING_OFFICER, Role.INVESTIGATOR, Role.LEADER})
# The custody detail naming the SHA-256 intake measured.
SHA256_DETAIL: Final = "sha256"
COVERAGE_DETAIL: Final = "coverage"


@dataclass(frozen=True)
class ItemVersionView:
    """One stored item version, as the item list and intake show it."""

    case_id: str
    item_id: str
    version: int
    file_name: str
    size: int
    sha256: str
    officer: str
    intake_time: datetime
    coverage: str
    acquisition_details: str | None


@dataclass(frozen=True)
class IntakeResult:
    """A registered item, its signed intake certificate and any inventory."""

    item: ItemVersionView
    certificate: IntakeCertificate
    inventory: Inventory | None = None


@dataclass
class _RefusedError(Exception):
    """The caller may not register evidence on the case. Logged afterwards."""

    reason: str
    message: str
    case_exists: bool


@dataclass
class _MismatchError(Exception):
    """The staged bytes do not match the upload. Logged afterwards."""

    failure: str
    message: str


def register_item(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    *,
    case_id: str,
    upload_id: str,
    acquisition_details: str | None = None,
) -> IntakeResult:
    """Register the caller's finished upload as version 1 of a new item.

    Raises:
        InvalidRequestError: If the case ID or acquisition details break a rule,
            or the staged bytes do not match the upload (logged as failed).
        AuthorizationError: If the caller is not a seizing officer on the case,
            or the case does not exist (logged when it exists).
        NotFoundError: If the caller has no such live upload for this case.
        ConflictError: If the upload is still receiving or already registered.
        StorageError: If the evidence store cannot place or confirm the original.
    """
    approvals.check_identifier(case_id, "Case")
    details = clean_acquisition_details(acquisition_details)
    store = open_evidence_store(settings)
    stored: StoredOriginal | None = None
    try:
        with db.scope() as session:
            case_exists = approvals.lock_case(session, case_id)
            roles = roles_on_case(session, ctx.actor.username, case_id)
            if Role.SEIZING_OFFICER not in roles:
                raise _RefusedError(
                    reason="role" if roles else "not_assigned",
                    message=(
                        f"Only a seizing officer on case {case_id} can register evidence."
                        if roles
                        else f"You are not assigned to case {case_id}."
                    ),
                    case_exists=case_exists,
                )
            upload = uploads.claim_completed_upload(session, ctx, settings, upload_id)
            if upload.case_id != case_id:
                # Same reply as an unknown upload, so nothing about other cases leaks.
                raise NotFoundError(uploads.NOT_FOUND_MESSAGE)
            sha256 = _hash_staged(upload)
            indexed = indexing.index_staged(
                upload.staged_path, settings, size=upload.length, sha256=sha256
            )

            now = ctx.clock.now()
            item_id = new_item_id()
            key = server_key(settings, KeyRole.SYSTEM)
            certificate = codec.sign(
                IntakeCertificate(
                    case_id=case_id,
                    item_id=item_id,
                    version=FIRST_VERSION,
                    file_name=upload.file_name,
                    size=upload.length,
                    sha256=sha256,
                    intake_time=format_timestamp(now),
                    officer=ctx.actor.username,
                    coverage=indexed.coverage,
                    profile=indexed.profile,
                    leaf_count=indexed.leaf_count,
                    merkle_root=indexed.merkle_root,
                    signer_key_id=key.key_id,
                ),
                key,
            )
            session.add(EvidenceItem(case_id=case_id, item_id=item_id, created_at=now))
            session.flush()
            row = EvidenceItemVersion(
                case_id=case_id,
                item_id=item_id,
                version=FIRST_VERSION,
                file_name=upload.file_name,
                size=upload.length,
                sha256=sha256,
                officer=ctx.actor.username,
                intake_time=now,
                coverage=indexed.coverage.value,
                profile=indexed.profile,
                leaf_count=indexed.leaf_count,
                merkle_root=indexed.merkle_root,
                certificate_json=codec.canonicalize(certificate).decode("utf-8"),
                storage_ref=store.original_path(case_id, item_id, FIRST_VERSION)
                .relative_to(store.root)
                .as_posix(),
                acquisition_details=details,
                upload_id=upload.upload_id,
            )
            session.add(row)
            custody_log.record(
                session,
                settings,
                custody_log.new_event(
                    ctx,
                    case_id=case_id,
                    action=CustodyAction.INTAKE,
                    result=CustodyResult.SUCCESS,
                    item_id=item_id,
                    version=FIRST_VERSION,
                    details={SHA256_DETAIL: sha256, COVERAGE_DETAIL: indexed.coverage.value},
                ),
            )
            inventory = _keep_inventory(session, settings, ctx, row, indexed, key)
            view = _view(row)
            # Last, so that anything above failing leaves the staged file alone.
            stored = store.store_original(
                upload.staged_path,
                case_id,
                item_id,
                FIRST_VERSION,
                size=upload.length,
                sha256=sha256,
            )
    except _RefusedError as refused:
        _log_refusal(db, settings, ctx, case_id, refused)
        raise AuthorizationError(refused.message) from None
    except _MismatchError as mismatch:
        _log_mismatch(db, settings, ctx, case_id, mismatch.failure)
        raise InvalidRequestError(mismatch.message) from None
    except BaseException:
        if stored is not None:
            logger.error(
                "Intake stored original %s but could not register it. It is an orphan "
                "in the evidence store; the officer has to upload the file again.",
                stored.storage_ref,
            )
        raise
    logger.info(
        "Registered case %s item %s version %s from upload %s by %s.",
        case_id,
        view.item_id,
        FIRST_VERSION,
        upload_id,
        ctx.actor.username,
    )
    return IntakeResult(item=view, certificate=certificate, inventory=inventory)


@dataclass(frozen=True)
class ItemVersionDetail:
    """One stored item version and the intake certificate signed for it."""

    item: ItemVersionView
    certificate: IntakeCertificate


def list_items(db: Database, ctx: RequestContext, case_id: str) -> list[ItemVersionView]:
    """Return every stored item version of the case, oldest intake first.

    Seizing officers, investigators and team leads on the case may see the
    list. Seeing an item gives no access to its content; downloads need an
    approved grant.

    Raises:
        InvalidRequestError: If the case ID is malformed.
        AuthorizationError: If the caller holds none of those roles on the
            case, or the case does not exist.
    """
    approvals.check_identifier(case_id, "Case")
    with db.scope() as session:
        _check_can_see_items(session, ctx, case_id, "list the items of")
        rows = session.scalars(
            select(EvidenceItemVersion)
            .where(EvidenceItemVersion.case_id == case_id)
            .order_by(
                EvidenceItemVersion.intake_time,
                EvidenceItemVersion.item_id,
                EvidenceItemVersion.version,
            )
        ).all()
        return [_view(row) for row in rows]


def get_item_version(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    case_id: str,
    item_id: str,
    version: int,
) -> ItemVersionDetail:
    """Return one item version and its signed intake certificate.

    The same people who may list the case's items may see this. The
    certificate binds only what intake measured: size, hash, coverage and
    the index's root. It gives no access to the content, and the inventory's
    file list is not part of it.

    The certificate is read through ``release.stored_certificate``, which
    checks the system signature and that it names this case, item and
    version, so a certificate edited in the database never goes out as
    signed.

    Raises:
        InvalidRequestError: If an ID or the version is malformed.
        AuthorizationError: If the caller may not list the case's items.
        NotFoundError: If the case has no such item version.
        StorageError: If the stored certificate is malformed or fails its checks.
    """
    approvals.check_identifier(case_id, "Case")
    approvals.check_identifier(item_id, "Item")
    approvals.check_version(version)
    with db.scope() as session:
        _check_can_see_items(session, ctx, case_id, "open an item of")
        row = session.get(EvidenceItemVersion, (case_id, item_id, version))
        # Looked up first, so a missing version stays a 404 and only a
        # damaged certificate becomes a StorageError.
        if row is None:
            raise NotFoundError(f"Case {case_id} has no item {item_id} version {version}.")
        certificate = stored_certificate(session, settings, case_id, item_id, version)
        return ItemVersionDetail(item=_view(row), certificate=certificate)


def _check_can_see_items(session: Session, ctx: RequestContext, case_id: str, attempt: str) -> None:
    """Refuse, and log, a caller who holds no role on the case that sees its items."""
    roles = roles_on_case(session, ctx.actor.username, case_id)
    if roles & LIST_ROLES:
        return
    logger.warning("Refused: %s tried to %s case %s.", ctx.actor.username, attempt, case_id)
    if not roles:
        raise AuthorizationError(f"You are not assigned to case {case_id}.")
    raise AuthorizationError("An administrator has no access to a case's evidence.")


def new_item_id() -> str:
    """Return a fresh item ID: lowercase, random and never derived from a file name."""
    return ITEM_ID_PREFIX + secrets.token_hex(ITEM_ID_RANDOM_BYTES)


def clean_acquisition_details(value: str | None) -> str | None:
    """Trim the officer's statement, or return None if it is blank.

    The cap is 4 KiB of UTF-8, so text outside ASCII stays within what the
    column holds on every database. The characters are checked as in
    ``approvals.clean_text``.

    Raises:
        InvalidRequestError: If the statement is too long or holds a refused
            character.
    """
    return approvals.clean_text(
        value, "acquisition details", max_bytes=ACQUISITION_DETAILS_MAX_BYTES
    )


def _hash_staged(upload: uploads.CompletedUpload) -> str:
    """Hash every staged byte and compare it with what the upload declared.

    Raises:
        _MismatchError: If the length or a declared SHA-256 differs.
    """
    with upload.staged_path.open("rb") as staged:
        sha256, length = codec.digest_stream(staged)
    if length != upload.length:
        raise _MismatchError(
            failure="length_mismatch",
            message=(
                f"Upload {upload.upload_id} holds {length} bytes, not the {upload.length} it "
                "declared. Nothing was registered and the attempt was logged."
            ),
        )
    if upload.declared_sha256 is not None and upload.declared_sha256 != sha256:
        raise _MismatchError(
            failure="sha256_mismatch",
            message=(
                "The file's SHA-256 is not the one declared with the upload. Nothing was "
                "registered and the attempt was logged."
            ),
        )
    return sha256


def _keep_inventory(
    session: Session,
    settings: Settings,
    ctx: RequestContext,
    row: EvidenceItemVersion,
    indexed: indexing.IndexResult,
    key: SigningKey,
) -> Inventory | None:
    """Sign and keep the inventory of an indexed image, and log the index entry.

    Returns None for an opaque item, which has no inventory.
    """
    if indexed.coverage == Coverage.OPAQUE:
        return None
    inventory = indexing.build_inventory(
        row.case_id, row.item_id, row.version, row.sha256, indexed, key
    )
    indexing.save_inventory(session, inventory, indexed.coverage, row.intake_time)
    custody_log.record(
        session,
        settings,
        custody_log.new_event(
            ctx,
            case_id=row.case_id,
            action=CustodyAction.INDEX,
            result=CustodyResult.SUCCESS,
            item_id=row.item_id,
            version=row.version,
            details={
                indexing.COVERAGE_DETAIL: indexed.coverage.value,
                indexing.LEAF_COUNT_DETAIL: inventory.leaf_count,
                indexing.MERKLE_ROOT_DETAIL: inventory.merkle_root,
            },
        ),
    )
    return inventory


def _view(row: EvidenceItemVersion) -> ItemVersionView:
    """Copy an item version row into its view."""
    return ItemVersionView(
        case_id=row.case_id,
        item_id=row.item_id,
        version=row.version,
        file_name=row.file_name,
        size=row.size,
        sha256=row.sha256,
        officer=row.officer,
        intake_time=row.intake_time,
        coverage=row.coverage,
        acquisition_details=row.acquisition_details,
    )


def _log_refusal(
    db: Database, settings: Settings, ctx: RequestContext, case_id: str, refused: _RefusedError
) -> None:
    """Log a refused intake in its own unit of work, if the case exists."""
    logger.warning(
        "Refused: %s tried to register evidence on case %s (%s).",
        ctx.actor.username,
        case_id,
        refused.reason,
    )
    if not refused.case_exists:
        return
    custody_log.record_denial(
        db,
        settings,
        custody_log.new_event(
            ctx,
            case_id=case_id,
            action=CustodyAction.INTAKE,
            result=CustodyResult.DENIED,
            details={DENIAL_REASON_DETAIL: refused.reason},
        ),
    )


def _log_mismatch(
    db: Database, settings: Settings, ctx: RequestContext, case_id: str, failure: str
) -> None:
    """Log an intake refused for a hash or length mismatch, in its own unit of work."""
    logger.warning("Intake by %s on case %s failed: %s.", ctx.actor.username, case_id, failure)
    with db.scope() as session:
        approvals.lock_case(session, case_id)
        custody_log.record(
            session,
            settings,
            custody_log.new_event(
                ctx,
                case_id=case_id,
                action=CustodyAction.INTAKE,
                result=CustodyResult.FAILED,
                details={FAILURE_DETAIL: failure},
            ),
        )
