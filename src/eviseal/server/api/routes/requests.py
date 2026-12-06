"""Item requests and team lead decisions.

    POST /api/v1/cases/<case_id>/requests
        Ask for one action on one item version.
    GET  /api/v1/cases/<case_id>/requests?view=mine|waiting|decided
        One of the three request lists.
    POST /api/v1/cases/<case_id>/requests/<request_id>/decision
        Approve or refuse a pending request.
    POST /api/v1/cases/<case_id>/approvals/<approval_id>/revocation
        Withdraw an approved grant.

An investigator or team lead on the case may request. Only a team lead on the
case who did not make the request may decide it, and any team lead on the case
may revoke a grant. The rules live in
eviseal.server.services.approvals.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3 and view 08, docs/architecture.md (HTTP API)
"""

from typing import Annotated

from fastapi import APIRouter, Query, status

from eviseal.contracts.api import (
    API_PREFIX,
    DecisionCreate,
    DecisionResponse,
    ItemRequestCreate,
    ItemRequestListResponse,
    ItemRequestView,
    RevocationCreate,
)
from eviseal.server.api.deps import ContextDep, DatabaseDep, SettingsDep
from eviseal.server.services import approvals

router = APIRouter(prefix=f"{API_PREFIX}/cases", tags=["requests"])


@router.post("/{case_id}/requests", status_code=status.HTTP_201_CREATED)
def create_request(
    case_id: str,
    body: ItemRequestCreate,
    ctx: ContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
) -> ItemRequestView:
    """Ask for one action on one item version. The request starts pending."""
    view = approvals.request_item(
        db,
        settings,
        ctx,
        case_id=case_id,
        item_id=body.item_id,
        version=body.version,
        action=body.action,
        reason=body.reason,
    )
    return _to_contract(view)


@router.get("/{case_id}/requests")
def list_requests(
    case_id: str,
    ctx: ContextDep,
    db: DatabaseDep,
    view: Annotated[
        approvals.RequestList,
        Query(description="mine: your requests; waiting and decided: the case's, for team leads."),
    ] = approvals.RequestList.MINE,
) -> ItemRequestListResponse:
    """Return one of the three request lists for the case."""
    rows = approvals.list_requests(db, ctx, case_id, view)
    return ItemRequestListResponse(requests=[_to_contract(row) for row in rows])


@router.post("/{case_id}/requests/{request_id}/decision")
def decide_request(
    case_id: str,
    request_id: str,
    body: DecisionCreate,
    ctx: ContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
) -> DecisionResponse:
    """Approve or refuse a pending request. Refusing needs a reason."""
    decision = approvals.decide_request(
        db,
        settings,
        ctx,
        case_id=case_id,
        request_id=request_id,
        approve=body.decision == "approve",
        note=body.note,
    )
    return DecisionResponse(request=_to_contract(decision.request), approval=decision.grant)


@router.post("/{case_id}/approvals/{approval_id}/revocation")
def revoke_approval(
    case_id: str,
    approval_id: str,
    body: RevocationCreate,
    ctx: ContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
) -> ItemRequestView:
    """Withdraw an approved grant. Release and export refuse it from then on."""
    view = approvals.revoke_grant(
        db, settings, ctx, case_id=case_id, approval_id=approval_id, reason=body.reason
    )
    return _to_contract(view)


def _to_contract(view: approvals.RequestView) -> ItemRequestView:
    """Copy a service view into the wire model."""
    return ItemRequestView.model_validate(view, from_attributes=True)
