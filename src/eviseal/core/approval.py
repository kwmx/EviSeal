"""ApprovalScope: checks that tie a grant to a leader, request, item and actor.

This is the ApprovalScope interface from A4 view 07. The server's release gate
runs these checks before it releases a working copy or a ZIP, and the companion
CLI runs the same functions again on receipt against its own roster. One set of
functions on both sides means the sender and receiver cannot drift apart on what
a valid grant is.

Scenarios these checks cover (A4 Appendix B.4): A1 actor mismatch, A2 missing
grant, A3 and A3r access-only grant used for export, A4 self-approval, A5 wrong
role, A6 leader not assigned to the case, A7 grant for another version.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3 and view 07, docs/architecture.md (approvals)
"""

from dataclasses import dataclass

from eviseal.core.errors import NotBuiltError
from eviseal.core.records import Approval, CustodyEntry, GrantAction
from eviseal.core.results import CheckResult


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
    """Check the approver is an assigned leader of the case and not the requester."""
    raise NotBuiltError("FAI-5", "approval.check_leader")


def match_request(grant: Approval, event: CustodyEntry) -> CheckResult:
    """Check the grant matches the logged request event: case, requester, item, action."""
    raise NotBuiltError("FAI-5", "approval.match_request")


def match_item(grant: Approval, item_id: str, version: int, action: GrantAction) -> CheckResult:
    """Check the grant covers exactly this item, this version and this action."""
    raise NotBuiltError("FAI-5", "approval.match_item")


def check_actor(actor: str, roster: Roster) -> CheckResult:
    """Check ``actor`` is allowed to perform formal exports for the case."""
    raise NotBuiltError("FAI-5", "approval.check_actor")
