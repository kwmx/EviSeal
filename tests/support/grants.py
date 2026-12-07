"""Request and approve one action on one item version through the server's services.

Owner: Faisal Alhisan (@kwmx), tasks FAI-6 and FAI-8
Design: docs/testing.md (shared helpers)
"""

from eviseal.core.clock import Clock
from eviseal.server.config import Settings
from eviseal.server.db.session import Database
from eviseal.server.services import approvals
from eviseal.server.services.context import Actor, RequestContext


def approved_grant(
    database: Database,
    settings: Settings,
    clock: Clock,
    *,
    case_id: str,
    item_id: str,
    version: int = 1,
    action: str = "download",
    requester: str = "investigator.one",
    approver: str = "leader.one",
) -> str:
    """Have ``requester`` ask and ``approver`` approve, and return the approval ID."""
    request = approvals.request_item(
        database,
        settings,
        RequestContext(actor=Actor(username=requester), clock=clock),
        case_id=case_id,
        item_id=item_id,
        version=version,
        action=action,
        reason="Needed for the report.",
    )
    decision = approvals.decide_request(
        database,
        settings,
        RequestContext(actor=Actor(username=approver), clock=clock),
        case_id=case_id,
        request_id=request.request_id,
        approve=True,
        note=None,
    )
    assert decision.grant is not None
    return decision.grant.approval_id
