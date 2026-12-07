"""Item requests and team lead decisions (+2 item approval, A4 section 3.3).

An investigator or team lead asks for one action on one item version: access,
download or export. Each action needs its own request and its own approval.
The request stays pending until a team lead of the case who did not make it
approves or refuses it. An approval produces an Approval record signed with the
server's system key. Release and export check that grant again, at the moment
they use it, with ``verify_grant``.

Who may do what:
    Request   an investigator or team lead on the case.
    Decide    a team lead on the case who did not make the request. Refusing
              needs a reason; approving takes an optional note.
    Revoke    a team lead on the case withdraws an approved grant, with a
              reason. It is logged as a refuse entry naming the approval
              (docs/records.md, custody chain), and release and export refuse
              the grant from then on.
    List      "mine", your own requests: investigators and team leads.
              "waiting" and "decided", the case's pending and decided
              requests: team leads. A team lead's own pending request is in
              "waiting" too, so the screen can show it without buttons.

Every refused request or decision is logged in the case's custody chain with
result ``denied``, in its own unit of work (service rule 3). Its
``details["denial_reason"]`` is the A4 scenario ID where one applies (A4
self-approval, A5 wrong role, A6 not on the case), otherwise "role". A caller
with no role on the case gets the same reply whether or not the case exists.
Listing has no custody action of its own, so a refused list goes to the server
log only.

The decision checks call eviseal.core.approval against a roster built from the
case database at that moment, so the server and the receiver judge a grant by
the same rules. Every check runs inside the unit of work that makes the change,
so a role removed in between cannot slip through.

The reason, the approval note and the refusal reason are what people typed.
They stay in the database for the requests screen and never enter a signed
record or the custody log, which an export carries to another team.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3, views 07 and 08, docs/records.md (approval checks)
"""

import logging
import secrets
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, cast

from pydantic import ValidationError
from sqlalchemy import CursorResult, select, update
from sqlalchemy.orm import Session

from eviseal.contracts.api import MAX_ITEM_VERSION, REQUEST_NOTE_MAX_LENGTH
from eviseal.core import approval, codec
from eviseal.core.approval import REQUESTED_ACTION_DETAIL, Roster
from eviseal.core.clock import format_timestamp
from eviseal.core.errors import (
    AuthorizationError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    RecordFormatError,
    StorageError,
)
from eviseal.core.keys import KeyRole
from eviseal.core.records import (
    IDENTIFIER_RULE,
    Approval,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    Role,
    is_identifier,
)
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.cases import Case, CaseAssignment
from eviseal.server.db.models.evidence import EvidenceItemVersion
from eviseal.server.db.models.requests import ApprovalGrant, ItemRequest
from eviseal.server.db.session import Database
from eviseal.server.services import custody_log
from eviseal.server.services.cases import roles_on_case
from eviseal.server.services.context import RequestContext
from eviseal.server.signing import server_key

logger = logging.getLogger(__name__)

# Roles that may ask for an item. A seizing officer registers evidence and
# never requests it (UI kit role table).
REQUEST_ROLES: Final = frozenset({Role.INVESTIGATOR, Role.LEADER})

PENDING: Final = "pending"
APPROVED: Final = "approved"
REFUSED: Final = "refused"
REVOKED: Final = "revoked"

# The custody detail that names why an attempt was refused.
DENIAL_REASON_DETAIL: Final = "denial_reason"
# The custody detail that names the grant an approve entry created.
APPROVAL_ID_DETAIL: Final = "approval_id"

# Bidirectional embedding, override and isolate characters. They reorder how
# text is shown, so a note could read differently from what it holds.
_BIDI_CONTROLS: Final = frozenset(
    chr(code) for code in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))
)

# Roster.version for a roster read from the case database at the moment of a
# check. The receiver's roster carries its policy's version instead.
LIVE_ROSTER_VERSION: Final = "live"


class RequestList(StrEnum):
    """The three lists on the requests screen."""

    MINE = "mine"
    WAITING = "waiting"
    DECIDED = "decided"


@dataclass(frozen=True)
class RequestView:
    """A request as the requests screen shows it. Times are UTC record timestamps."""

    request_id: str
    case_id: str
    item_id: str
    version: int
    action: GrantAction
    reason: str
    requester: str
    requested_at: str
    status: str
    decided_by: str | None
    decided_at: str | None
    decision_note: str | None
    approval_id: str | None
    revoked_by: str | None = None
    revoked_at: str | None = None
    revocation_reason: str | None = None


@dataclass(frozen=True)
class Decision:
    """The decided request and, for an approval, the signed grant."""

    request: RequestView
    grant: Approval | None


class GrantRefusedError(AuthorizationError):
    """A grant does not cover a release.

    ``reason`` is the reason code of the check that failed, for the denied
    custody entry the caller logs: the A4 scenario ID where one applies.
    """

    def __init__(self, reason: str, message: str) -> None:
        """Keep the reason code with the message."""
        super().__init__(message)
        self.reason = reason


@dataclass
class _DeniedError(Exception):
    """A refusal found inside a unit of work, logged after that unit rolls back."""

    reason: str
    message: str
    case_exists: bool
    item_id: str | None = None
    version: int | None = None
    request_id: str | None = None
    action: str | None = None


def request_item(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    *,
    case_id: str,
    item_id: str,
    version: int,
    action: str,
    reason: str,
) -> RequestView:
    """Ask for one action on one item version. The request starts pending.

    Raises:
        InvalidRequestError: If an ID, the version, the action or the reason
            breaks a rule.
        AuthorizationError: If the caller is not an investigator or team lead
            on the case, or the case does not exist. Logged when the case exists.
        NotFoundError: If the case has no such item version.
        ConflictError: If the caller already has the same request pending.
    """
    check_identifier(case_id, "Case")
    check_identifier(item_id, "Item")
    check_version(version)
    wanted = _parse_action(action)
    text = _required_note(reason, "reason")
    try:
        with db.scope() as session:
            case_exists = lock_case(session, case_id)
            roles = roles_on_case(session, ctx.actor.username, case_id)
            if not roles & REQUEST_ROLES:
                # The signed log names the item only if the case holds it, so
                # a refused caller cannot write text of their choice into it.
                known = (
                    case_exists
                    and session.get(EvidenceItemVersion, (case_id, item_id, version)) is not None
                )
                raise _DeniedError(
                    reason="role" if roles else "not_assigned",
                    message=(
                        f"Only an investigator or team lead on case {case_id} can request items."
                        if roles
                        else f"You are not assigned to case {case_id}."
                    ),
                    case_exists=case_exists,
                    item_id=item_id if known else None,
                    version=version if known else None,
                    action=wanted.value,
                )
            if session.get(EvidenceItemVersion, (case_id, item_id, version)) is None:
                raise NotFoundError(f"Case {case_id} has no item {item_id} version {version}.")
            if _has_pending(session, ctx.actor.username, case_id, item_id, version, wanted):
                raise ConflictError(
                    f"You already have a pending {wanted} request for item {item_id} "
                    f"version {version}."
                )
            request_id = _new_id("request")
            entry = custody_log.record(
                session,
                settings,
                custody_log.new_event(
                    ctx,
                    case_id=case_id,
                    action=CustodyAction.REQUEST,
                    result=CustodyResult.SUCCESS,
                    item_id=item_id,
                    version=version,
                    request_id=request_id,
                    details={REQUESTED_ACTION_DETAIL: wanted.value},
                ),
            )
            row = ItemRequest(
                request_id=request_id,
                case_id=case_id,
                item_id=item_id,
                version=version,
                requester=ctx.actor.username,
                action=wanted.value,
                reason=text,
                requested_at=ctx.clock.now(),
                request_entry=entry.entry_number,
                status=PENDING,
            )
            session.add(row)
            session.flush()
            view = _view(row, approval_id=None)
    except _DeniedError as denied:
        _log_denial(db, settings, ctx, case_id, CustodyAction.REQUEST, denied)
        raise AuthorizationError(denied.message) from None
    logger.info(
        "%s requested %s of case %s item %s version %s (%s).",
        ctx.actor.username,
        wanted,
        case_id,
        item_id,
        version,
        request_id,
    )
    return view


def decide_request(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    *,
    case_id: str,
    request_id: str,
    approve: bool,
    note: str | None,
) -> Decision:
    """Approve or refuse a pending request as a team lead of the case.

    An approval signs an Approval record with the system key and logs an
    ``approve`` entry naming it; a refusal logs a ``refuse`` entry. Refusing
    needs a reason in ``note``; approving takes an optional note.

    Raises:
        InvalidRequestError: If an ID or the note breaks a rule.
        AuthorizationError: If the caller is not on the case (A6), is not a
            team lead on it (A5), or made the request (A4). Logged when the
            case exists.
        NotFoundError: If the case has no such request.
        ConflictError: If the request was already decided, or an approval is
            asked for a requester who is no longer an investigator or team
            lead on the case.
        SigningError, KeyMaterialError: If the system key cannot sign.
    """
    check_identifier(case_id, "Case")
    check_identifier(request_id, "Request")
    text = _optional_note(note, "note") if approve else _required_note(note, "reason for refusing")
    custody_action = CustodyAction.APPROVE if approve else CustodyAction.REFUSE
    try:
        with db.scope() as session:
            case_exists = lock_case(session, case_id)
            row = session.get(ItemRequest, request_id)
            if row is not None and row.case_id != case_id:
                row = None
            # Roles come before the lookup, so only a team lead learns whether
            # a request ID exists, and every other attempt is logged.
            roles = roles_on_case(session, ctx.actor.username, case_id)
            if not roles:
                raise _denied_decision(
                    "A6", f"You are not assigned to case {case_id}.", case_exists, row
                )
            if Role.LEADER not in roles:
                raise _denied_decision(
                    "A5",
                    f"Only a team lead on case {case_id} can decide its requests.",
                    case_exists,
                    row,
                )
            if row is None:
                raise NotFoundError(f"Case {case_id} has no request {request_id}.")
            candidate = _grant_for(
                row,
                approver=ctx.actor.username,
                ctx=ctx,
                signer_key_id=server_key(settings, KeyRole.SYSTEM).key_id,
            )
            leader = approval.check_leader(candidate, case_roster(session, case_id))
            if leader.status != CheckStatus.VERIFIED:
                message = (
                    "You made this request, so another team lead on the case must decide it."
                    if leader.reason == "A4"
                    else leader.message
                )
                raise _denied_decision(leader.reason, message, case_exists, row)
            if row.status != PENDING:
                raise ConflictError(f"Request {request_id} was already {row.status}.")
            if approve and not roles_on_case(session, row.requester, case_id) & REQUEST_ROLES:
                raise ConflictError(
                    f"{row.requester} is no longer an investigator or team lead on case "
                    f"{case_id}, so request {request_id} can only be refused."
                )
            decision = _record_decision(
                session, settings, ctx, row, candidate, approve=approve, note=text
            )
    except _DeniedError as denied:
        _log_denial(db, settings, ctx, case_id, custody_action, denied)
        raise AuthorizationError(denied.message) from None
    logger.info(
        "%s %s request %s of case %s.",
        ctx.actor.username,
        decision.request.status,
        request_id,
        case_id,
    )
    return decision


def revoke_grant(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    *,
    case_id: str,
    approval_id: str,
    reason: str,
) -> RequestView:
    """Withdraw an approved grant as a team lead of the case.

    The request moves from approved to revoked, and a refuse entry naming the
    approval is logged. Release and export refuse a revoked grant
    (verify_grant). Any team lead on the case may revoke, including the one
    who approved.

    Raises:
        InvalidRequestError: If an ID or the reason breaks a rule.
        AuthorizationError: If the caller is not on the case (A6) or not a
            team lead on it (A5). Logged when the case exists.
        NotFoundError: If the case has no such approval.
        ConflictError: If the grant was already revoked.
    """
    check_identifier(case_id, "Case")
    check_identifier(approval_id, "Approval")
    text = _required_note(reason, "reason for revoking")
    try:
        with db.scope() as session:
            case_exists = lock_case(session, case_id)
            grant_row = session.get(ApprovalGrant, approval_id)
            if grant_row is not None and grant_row.case_id != case_id:
                grant_row = None
            row = session.get(ItemRequest, grant_row.request_id) if grant_row else None
            roles = roles_on_case(session, ctx.actor.username, case_id)
            if not roles:
                raise _denied_decision(
                    "A6", f"You are not assigned to case {case_id}.", case_exists, row
                )
            if Role.LEADER not in roles:
                raise _denied_decision(
                    "A5",
                    f"Only a team lead on case {case_id} can revoke its approvals.",
                    case_exists,
                    row,
                )
            if grant_row is None or row is None:
                raise NotFoundError(f"Case {case_id} has no approval {approval_id}.")
            result = session.execute(
                update(ItemRequest)
                .where(ItemRequest.request_id == row.request_id, ItemRequest.status == APPROVED)
                .values(
                    status=REVOKED,
                    revoked_by=ctx.actor.username,
                    revoked_at=ctx.clock.now(),
                    revocation_reason=text,
                )
                .execution_options(synchronize_session=False)
            )
            if cast(CursorResult[Any], result).rowcount != 1:
                raise ConflictError(f"Approval {approval_id} was already revoked.")
            entry = custody_log.record(
                session,
                settings,
                custody_log.new_event(
                    ctx,
                    case_id=case_id,
                    action=CustodyAction.REFUSE,
                    result=CustodyResult.SUCCESS,
                    item_id=row.item_id,
                    version=row.version,
                    request_id=row.request_id,
                    details={
                        REQUESTED_ACTION_DETAIL: row.action,
                        APPROVAL_ID_DETAIL: approval_id,
                    },
                ),
            )
            session.execute(
                update(ItemRequest)
                .where(ItemRequest.request_id == row.request_id)
                .values(revocation_entry=entry.entry_number)
                .execution_options(synchronize_session=False)
            )
            session.refresh(row)
            view = _view(row, approval_id=approval_id)
    except _DeniedError as denied:
        _log_denial(db, settings, ctx, case_id, CustodyAction.REFUSE, denied)
        raise AuthorizationError(denied.message) from None
    logger.info("%s revoked approval %s of case %s.", ctx.actor.username, approval_id, case_id)
    return view


def list_requests(
    db: Database, ctx: RequestContext, case_id: str, which: RequestList
) -> list[RequestView]:
    """Return one of the three request lists for a case.

    "mine" is the caller's own requests, newest first. "waiting" is the
    case's pending requests, oldest first, including a team lead's own: the
    screen shows those without buttons, since another team lead must decide
    them. "decided" is its decided requests, most recently decided first.

    Raises:
        InvalidRequestError: If the case ID is malformed.
        AuthorizationError: If the caller may not see that list, or the case
            does not exist.
    """
    check_identifier(case_id, "Case")
    allowed = REQUEST_ROLES if which == RequestList.MINE else frozenset({Role.LEADER})
    with db.scope() as session:
        roles = roles_on_case(session, ctx.actor.username, case_id)
        if not roles & allowed:
            logger.warning(
                "Refused: %s tried to list %s requests of case %s.",
                ctx.actor.username,
                which,
                case_id,
            )
            if not roles:
                raise AuthorizationError(f"You are not assigned to case {case_id}.")
            raise AuthorizationError(
                "Only a team lead on the case can see its waiting and decided requests."
                if which != RequestList.MINE
                else f"Only an investigator or team lead on case {case_id} has requests."
            )
        query = (
            select(ItemRequest, ApprovalGrant.approval_id)
            .outerjoin(ApprovalGrant, ApprovalGrant.request_id == ItemRequest.request_id)
            .where(ItemRequest.case_id == case_id)
        )
        if which == RequestList.MINE:
            query = query.where(ItemRequest.requester == ctx.actor.username).order_by(
                ItemRequest.requested_at.desc(), ItemRequest.request_id
            )
        elif which == RequestList.WAITING:
            query = query.where(ItemRequest.status == PENDING).order_by(
                ItemRequest.requested_at, ItemRequest.request_id
            )
        else:
            query = query.where(ItemRequest.status != PENDING).order_by(
                ItemRequest.decided_at.desc(), ItemRequest.request_id
            )
        rows = session.execute(query).all()
        return [_view(row, approval_id=grant_id) for row, grant_id in rows]


def case_roster(session: Session, case_id: str) -> Roster:
    """Return the case's roster as the case database holds it right now.

    Call it inside the unit of work that acts on the check, so the check and
    the action see the same assignments. The export actors are the case's
    investigators and team leads: the pilot has no export role, and an export
    also needs, for every item, an export grant that names the exporter as its
    requester (eviseal.server.services.export).
    """
    rows = session.execute(
        select(CaseAssignment.username, CaseAssignment.role).where(
            CaseAssignment.case_id == case_id
        )
    ).all()
    return Roster(
        case_id=case_id,
        version=LIVE_ROSTER_VERSION,
        leaders=frozenset(name for name, role in rows if role == Role.LEADER),
        investigators=frozenset(name for name, role in rows if role == Role.INVESTIGATOR),
        export_actors=frozenset(name for name, role in rows if Role(role) in REQUEST_ROLES),
    )


def verify_grant(
    session: Session,
    settings: Settings,
    *,
    case_id: str,
    approval_id: str,
    actor: str,
    item_id: str,
    version: int,
    action: GrantAction,
) -> Approval:
    """Check, at the moment of release, that a stored grant covers this release.

    Release (FAI-6) and export (FAI-8) call this inside the unit of work that
    releases. The grant must exist for the case, carry a valid system
    signature, name ``actor`` as its requester while ``actor`` is still an
    investigator or team lead on the case, still have an assigned team lead as
    approver, match the signed request logged in the custody chain, and cover
    exactly this item, version and action. Each action needs its own grant.

    On GrantRefusedError the caller lets its unit of work roll back, logs a denied
    entry with ``exc.reason`` in ``details["denial_reason"]`` through
    custody_log.record_denial, and lets the error reach the caller.

    Raises:
        GrantRefusedError: With reason A2 (no such grant), revoked (a team
            lead withdrew it), A1 (another
            requester), not_assigned or role (the requester is no longer an
            investigator or team lead on the case), A6 or A5 (the approver is
            no longer a team lead on it), A3 (another action), A7 (another
            version) or item_mismatch.
        StorageError: If the stored grant or its logged request fails a check,
            which means the database was changed outside the server.
    """
    row = session.get(ApprovalGrant, approval_id)
    if row is None or row.case_id != case_id:
        raise GrantRefusedError("A2", f"Case {case_id} has no approval {approval_id}.")
    grant = _stored_grant(row, settings)
    request = session.get(ItemRequest, grant.request_id)
    if request is None:
        raise StorageError(f"Approval {approval_id} names a request the server does not hold.")
    if request.status == REVOKED:
        raise GrantRefusedError("revoked", f"Approval {approval_id} was revoked.")
    if grant.requester != actor:
        raise GrantRefusedError(
            "A1", f"Approval {approval_id} was granted to another person than the one using it."
        )
    requester_roles = roles_on_case(session, actor, case_id)
    if not requester_roles & REQUEST_ROLES:
        raise GrantRefusedError(
            "role" if requester_roles else "not_assigned",
            f"{actor} is no longer an investigator or team lead on case {case_id}.",
        )
    leader = approval.check_leader(grant, case_roster(session, case_id))
    if leader.status != CheckStatus.VERIFIED:
        reason, message = leader.reason, leader.message
        if reason == "A6" and roles_on_case(session, grant.approver, case_id):
            # check_leader counts only investigators and export actors as on the
            # case; here a seizing officer is on it too.
            reason = "A5"
            message = f"Approver {grant.approver} is on the case but not as a team lead."
        raise GrantRefusedError(reason, message)
    logged = approval.match_request(
        grant, _logged_request(session, settings, case_id, request.request_entry)
    )
    if logged.status != CheckStatus.VERIFIED:
        raise StorageError(f"Approval {approval_id} does not match its logged request.")
    covers = approval.match_item(grant, item_id, version, action)
    if covers.status != CheckStatus.VERIFIED:
        raise GrantRefusedError(covers.reason, covers.message)
    return grant


def lock_case(session: Session, case_id: str) -> bool:
    """Lock the case row for this unit of work and say whether the case exists.

    Every request and decision takes this lock before anything else, so the
    changes to one case run one at a time on PostgreSQL and MySQL. Taking it
    any later deadlocks two decisions: inserting a grant or a request takes a
    shared lock on the case row through its foreign key, and custody_log.record
    then asks for the exclusive one. The lock also makes the duplicate-request
    check and the insert that follows one step. SQLite allows one writer at a
    time and ignores the lock.
    """
    case = session.get(Case, case_id, with_for_update=True, populate_existing=True)
    return case is not None


def _logged_request(
    session: Session, settings: Settings, case_id: str, entry_number: int
) -> CustodyEntry:
    """Read a signed request entry back and check its system signature.

    custody_log's read-back checks catch a row edited without recomputing its
    hash. Recomputing the hash needs no key, so the signature is checked too
    before the entry's fields are trusted.

    Raises:
        StorageError: If the entry is missing or its signature fails.
    """
    try:
        entry = custody_log.logged_entry(session, case_id, entry_number)
    except NotFoundError as exc:
        raise StorageError(
            f"The custody log of case {case_id} has no entry {entry_number}."
        ) from exc
    key = server_key(settings, KeyRole.SYSTEM).verification_key()
    if codec.verify(entry, key).status != CheckStatus.VERIFIED:
        raise StorageError(f"Entry {entry_number} of case {case_id} fails its signature check.")
    return entry


def _record_decision(
    session: Session,
    settings: Settings,
    ctx: RequestContext,
    row: ItemRequest,
    candidate: Approval,
    *,
    approve: bool,
    note: str | None,
) -> Decision:
    """Move a pending request to approved or refused, sign the grant and log it."""
    now = ctx.clock.now()
    # Only one decision can move the request out of pending. A second one that
    # read the same pending row finds nothing to update and stops here.
    result = session.execute(
        update(ItemRequest)
        .where(ItemRequest.request_id == row.request_id, ItemRequest.status == PENDING)
        .values(
            status=APPROVED if approve else REFUSED,
            decided_by=ctx.actor.username,
            decided_at=now,
            decision_note=note,
        )
        .execution_options(synchronize_session=False)
    )
    # An UPDATE returns a CursorResult, which reports matched rows.
    if cast(CursorResult[Any], result).rowcount != 1:
        raise ConflictError(f"Request {row.request_id} was decided by someone else just now.")

    grant: Approval | None = None
    details: dict[str, str] = {REQUESTED_ACTION_DETAIL: row.action}
    if approve:
        grant = codec.sign(candidate, server_key(settings, KeyRole.SYSTEM))
        # The grant is built from the request row; checking it against the
        # signed request entry catches a row changed outside the server (A1).
        logged = approval.match_request(
            grant, _logged_request(session, settings, row.case_id, row.request_entry)
        )
        if logged.status != CheckStatus.VERIFIED:
            raise StorageError(
                f"Request {row.request_id} no longer matches the request in the custody log."
            )
        session.add(
            ApprovalGrant(
                approval_id=grant.approval_id,
                request_id=grant.request_id,
                case_id=grant.case_id,
                item_id=grant.item_id,
                version=grant.version,
                requester=grant.requester,
                approver=grant.approver,
                action=grant.permitted_action.value,
                approved_at=now,
                record_json=codec.canonicalize(grant).decode("utf-8"),
            )
        )
        details[APPROVAL_ID_DETAIL] = grant.approval_id
    entry = custody_log.record(
        session,
        settings,
        custody_log.new_event(
            ctx,
            case_id=row.case_id,
            action=CustodyAction.APPROVE if approve else CustodyAction.REFUSE,
            result=CustodyResult.SUCCESS,
            item_id=row.item_id,
            version=row.version,
            request_id=row.request_id,
            details=details,
        ),
    )
    session.execute(
        update(ItemRequest)
        .where(ItemRequest.request_id == row.request_id)
        .values(decision_entry=entry.entry_number)
        .execution_options(synchronize_session=False)
    )
    session.refresh(row)
    return Decision(
        request=_view(row, approval_id=grant.approval_id if grant else None), grant=grant
    )


def _grant_for(
    row: ItemRequest, *, approver: str, ctx: RequestContext, signer_key_id: str
) -> Approval:
    """Build the unsigned Approval a team lead's approval of ``row`` would sign."""
    return Approval(
        signer_key_id=signer_key_id,
        approval_id=_new_id("approval"),
        request_id=row.request_id,
        case_id=row.case_id,
        item_id=row.item_id,
        version=row.version,
        requester=row.requester,
        approver=approver,
        approver_role=Role.LEADER,
        permitted_action=GrantAction(row.action),
        time=format_timestamp(ctx.clock.now()),
    )


def _stored_grant(row: ApprovalGrant, settings: Settings) -> Approval:
    """Parse a stored grant and check its signature and its copy columns.

    Raises:
        StorageError: If the stored bytes do not parse, the signature fails or
            a copy column disagrees with the signed grant.
    """
    try:
        grant = codec.parse_record(row.record_json.encode("utf-8"), Approval)
    except (RecordFormatError, ValidationError) as exc:
        raise StorageError(f"The stored approval {row.approval_id} is malformed.") from exc
    key = server_key(settings, KeyRole.SYSTEM).verification_key()
    signature = codec.verify(grant, key)
    if signature.status != CheckStatus.VERIFIED or (grant.approval_id, grant.case_id) != (
        row.approval_id,
        row.case_id,
    ):
        raise StorageError(f"The stored approval {row.approval_id} fails its checks.")
    return grant


def _denied_decision(
    reason: str, message: str, case_exists: bool, row: ItemRequest | None
) -> _DeniedError:
    """Describe a refused decision, naming the request only if it is in the case."""
    return _DeniedError(
        reason=reason,
        message=message,
        case_exists=case_exists,
        item_id=row.item_id if row else None,
        version=row.version if row else None,
        request_id=row.request_id if row else None,
        action=row.action if row else None,
    )


def _log_denial(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    case_id: str,
    action: CustodyAction,
    denied: _DeniedError,
) -> None:
    """Log a refused attempt in the case's custody chain, or the server log if no case."""
    logger.warning(
        "Refused: %s tried to %s on case %s (%s).",
        ctx.actor.username,
        action,
        case_id,
        denied.reason,
    )
    if not denied.case_exists:
        return
    details: dict[str, str] = {DENIAL_REASON_DETAIL: denied.reason}
    if denied.action is not None:
        details[REQUESTED_ACTION_DETAIL] = denied.action
    custody_log.record_denial(
        db,
        settings,
        custody_log.new_event(
            ctx,
            case_id=case_id,
            action=action,
            result=CustodyResult.DENIED,
            item_id=denied.item_id,
            version=denied.version,
            request_id=denied.request_id,
            details=details,
        ),
    )


def _has_pending(
    session: Session, requester: str, case_id: str, item_id: str, version: int, action: GrantAction
) -> bool:
    """Say whether ``requester`` already has this exact request pending."""
    return (
        session.scalar(
            select(ItemRequest.request_id)
            .where(
                ItemRequest.case_id == case_id,
                ItemRequest.item_id == item_id,
                ItemRequest.version == version,
                ItemRequest.requester == requester,
                ItemRequest.action == action.value,
                ItemRequest.status == PENDING,
            )
            .limit(1)
        )
        is not None
    )


def _view(row: ItemRequest, *, approval_id: str | None) -> RequestView:
    """Turn a stored request into what the screen shows."""
    return RequestView(
        request_id=row.request_id,
        case_id=row.case_id,
        item_id=row.item_id,
        version=row.version,
        action=GrantAction(row.action),
        reason=row.reason,
        requester=row.requester,
        requested_at=format_timestamp(row.requested_at),
        status=row.status,
        decided_by=row.decided_by,
        decided_at=format_timestamp(row.decided_at) if row.decided_at else None,
        decision_note=row.decision_note,
        approval_id=approval_id,
        revoked_by=row.revoked_by,
        revoked_at=format_timestamp(row.revoked_at) if row.revoked_at else None,
        revocation_reason=row.revocation_reason,
    )


def _new_id(prefix: str) -> str:
    """Return a new random ID such as request-1f2e3d4c5b6a7980.

    The ID is lowercase, so two IDs never differ only in case.
    """
    return f"{prefix}-{secrets.token_hex(8)}"


def _parse_action(action: str) -> GrantAction:
    """Return the GrantAction named by ``action``, or refuse it."""
    try:
        return GrantAction(action)
    except ValueError:
        names = ", ".join(member.value for member in GrantAction)
        raise InvalidRequestError(f"The action must be one of {names}.") from None


def _required_note(value: str | None, what: str) -> str:
    """Return a typed reason that must not be empty, after _optional_note's checks."""
    text = _optional_note(value, what)
    if text is None:
        raise InvalidRequestError(f"Give a {what}.")
    return text


def _optional_note(value: str | None, what: str) -> str | None:
    """Trim a typed reason or note, or return None if it is blank (see clean_text)."""
    return clean_text(value, what, max_chars=REQUEST_NOTE_MAX_LENGTH)


def clean_text(
    value: str | None,
    what: str,
    *,
    max_chars: int | None = None,
    max_bytes: int | None = None,
) -> str | None:
    """Trim free text a person typed and check its length and characters.

    Used for request reasons and decision notes, and for the seizing
    officer's acquisition details at intake. ``max_chars`` caps the length in
    characters and ``max_bytes`` in bytes of UTF-8; give either or both.

    Returns None for blank text. Windows and old Mac line breaks become
    newlines. Newlines and tabs are allowed; other control characters (C0, DEL
    and C1) and the bidirectional embedding, override and isolate characters
    are refused. PostgreSQL refuses NUL in text, and the others can disguise
    what the text says on screen or in a terminal.

    Raises:
        InvalidRequestError: If the text is over a cap or holds a refused
            character. ``what`` names the text in the message.
    """
    text = (value or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return None
    if max_chars is not None and len(text) > max_chars:
        raise InvalidRequestError(f"Keep the {what} to {max_chars} characters or fewer.")
    if max_bytes is not None and len(text.encode("utf-8")) > max_bytes:
        raise InvalidRequestError(f"Keep the {what} to {max_bytes} bytes or fewer.")
    for char in text:
        if char in _BIDI_CONTROLS or (unicodedata.category(char) == "Cc" and char not in "\n\t"):
            raise InvalidRequestError(f"Remove the control character from the {what}.")
    return text


def check_identifier(value: str, what: str) -> None:
    """Refuse an ID that breaks the identifier rule."""
    if not is_identifier(value):
        raise InvalidRequestError(f"{what} IDs use {IDENTIFIER_RULE}.")


def check_version(version: int) -> None:
    """Refuse a version that is not a whole number from 1 to MAX_ITEM_VERSION."""
    if type(version) is not int or not 1 <= version <= MAX_ITEM_VERSION:
        raise InvalidRequestError(
            f"The item version must be a whole number from 1 to {MAX_ITEM_VERSION}."
        )
