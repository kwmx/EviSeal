"""ApprovalScope: checks that tie a grant to a leader, request, item and actor.

This is the ApprovalScope interface from A4 view 07. The server's release gate
runs these checks before it releases a working copy or a ZIP, and the companion
CLI runs the same functions again on receipt against its own roster. One set of
functions on both sides means the sender and receiver cannot drift apart on what
a valid grant is.

Scenarios these checks cover (A4 Appendix B.4): A1 actor mismatch, A3 and
A3r access-only grant used for export, A4 self-approval, A5 wrong role, A6
leader not assigned to the case, A7 grant for another version. A2 (no grant
at all) is the caller's lookup: when no carried grant names an item, there is
nothing to pass to these functions.

The checks judge meaning only. Verify the grant's and the event's signatures
with codec.verify_with_ring first; these functions trust the fields they read.
Each returns a CheckResult whose reason is the A4 scenario ID where one
applies, so a report names the rule that failed. Roles and actions are compared
by value, so a caller may pass a GrantAction or its plain string ("export").

A request event carries the action it asks for in details["permitted_action"]
(docs/records.md, custody chain). match_request compares it with the grant.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3, view 07 and Appendix B.4, docs/records.md (approvals)
"""

from dataclasses import dataclass
from typing import Final

from eviseal.core.records import (
    Approval,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    Role,
)
from eviseal.core.results import CheckResult

# Check names as they appear in a VerificationReport.
LEADER_CHECK: Final = "approval_leader"
REQUEST_CHECK: Final = "approval_request"
ITEM_CHECK: Final = "approval_item"
ACTOR_CHECK: Final = "export_actor"
# The custody detail that names the action a request asks for.
REQUESTED_ACTION_DETAIL: Final = "permitted_action"


@dataclass(frozen=True)
class Roster:
    """Who holds which role on one case, as one side knows it.

    The server builds this from the case database at the moment of release. The
    receiver builds it from its local policy file. Both pass it to the same
    checks below.
    """

    case_id: str
    version: str
    leaders: frozenset[str]
    investigators: frozenset[str]
    export_actors: frozenset[str]


def check_leader(grant: Approval, roster: Roster) -> CheckResult:
    """Check the approver is an assigned leader of the case and not the requester.

    Fails with A4 for self-approval, A5 when the approver is on the case in
    another role or the grant records another role, and A6 when the approver
    is not on the case at all. A grant for another case than the roster's fails
    with case_mismatch, because this roster cannot vouch for it.
    """
    if grant.case_id != roster.case_id:
        return CheckResult.failed(
            LEADER_CHECK,
            "case_mismatch",
            f"Approval {grant.approval_id} is for another case than the roster's.",
        )
    if grant.approver == grant.requester:
        return CheckResult.failed(
            LEADER_CHECK,
            "A4",
            f"Approval {grant.approval_id} was approved by its own requester.",
        )
    if grant.approver_role != Role.LEADER:
        return CheckResult.failed(
            LEADER_CHECK,
            "A5",
            f"Approval {grant.approval_id} records the approver as {grant.approver_role}, "
            "not leader.",
        )
    if grant.approver not in roster.leaders:
        on_case = grant.approver in roster.investigators | roster.export_actors
        return CheckResult.failed(
            LEADER_CHECK,
            "A5" if on_case else "A6",
            f"Approver {grant.approver} is "
            + ("on the case but not as a leader." if on_case else "not assigned to the case."),
        )
    return CheckResult.verified(
        LEADER_CHECK,
        f"Approval {grant.approval_id} was approved by assigned leader {grant.approver}.",
    )


def match_request(grant: Approval, event: CustodyEntry) -> CheckResult:
    """Check the grant matches the logged request event: case, requester, item, action.

    ``event`` is the signed custody entry that recorded the request. Fails with
    A1 when the grant names another requester than the authenticated actor in
    that event, and A7 when it names another version.
    """
    if event.action != CustodyAction.REQUEST or event.result != CustodyResult.SUCCESS:
        return CheckResult.failed(
            REQUEST_CHECK,
            "not_a_request",
            f"Entry {event.entry_number} does not record a successful request.",
        )
    if (event.case_id, event.request_id) != (grant.case_id, grant.request_id):
        return CheckResult.failed(
            REQUEST_CHECK,
            "request_mismatch",
            f"Entry {event.entry_number} records another request than approval "
            f"{grant.approval_id}.",
        )
    if event.actor != grant.requester:
        return CheckResult.failed(
            REQUEST_CHECK,
            "A1",
            f"Approval {grant.approval_id} names another requester than the actor "
            f"recorded in entry {event.entry_number}.",
        )
    if event.item_id != grant.item_id:
        return CheckResult.failed(
            REQUEST_CHECK,
            "item_mismatch",
            f"Approval {grant.approval_id} is for another item than the logged request.",
        )
    if event.version != grant.version:
        return CheckResult.failed(
            REQUEST_CHECK,
            "A7",
            f"Approval {grant.approval_id} is for another version than the logged request.",
        )
    if event.details.get(REQUESTED_ACTION_DETAIL) != grant.permitted_action:
        return CheckResult.failed(
            REQUEST_CHECK,
            "action_mismatch",
            f"Approval {grant.approval_id} permits another action than the logged request "
            "asked for.",
        )
    return CheckResult.verified(
        REQUEST_CHECK,
        f"Approval {grant.approval_id} matches the request logged in entry {event.entry_number}.",
    )


def match_item(grant: Approval, item_id: str, version: int, action: GrantAction) -> CheckResult:
    """Check the grant covers exactly this item, this version and this action.

    Each action needs its own grant, so an access or download grant never
    covers an export. Fails with A7 for another version and A3 for another
    action (A3r when the receiver finds it in a ZIP).
    """
    if grant.item_id != item_id:
        return CheckResult.failed(
            ITEM_CHECK,
            "item_mismatch",
            f"Approval {grant.approval_id} covers item {grant.item_id}, not the item released.",
        )
    if grant.version != version:
        return CheckResult.failed(
            ITEM_CHECK,
            "A7",
            f"Approval {grant.approval_id} covers version {grant.version}, not the version "
            "released.",
        )
    if grant.permitted_action != action:
        return CheckResult.failed(
            ITEM_CHECK,
            "A3",
            f"Approval {grant.approval_id} permits {grant.permitted_action}, not {action}.",
        )
    return CheckResult.verified(
        ITEM_CHECK,
        f"Approval {grant.approval_id} covers {action} of item {item_id} version {version}.",
    )


def check_actor(actor: str, roster: Roster) -> CheckResult:
    """Check ``actor`` is allowed to perform formal exports for the case."""
    if actor not in roster.export_actors:
        return CheckResult.failed(
            ACTOR_CHECK,
            "unauthorized_export_actor",
            "The export actor is not an authorized export actor for the case.",
        )
    return CheckResult.verified(
        ACTOR_CHECK, f"{actor} is an authorized export actor for case {roster.case_id}."
    )
