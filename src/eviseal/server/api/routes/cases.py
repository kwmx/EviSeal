"""The caller's assigned cases.

    GET /api/v1/cases   cases the caller is assigned to, with the caller's roles

A user sees only their own assignments. Listing a case grants no access to its
evidence (A4 view 14).

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: A4 views 13 and 14, docs/architecture.md (HTTP API)
"""

from fastapi import APIRouter

from eviseal.contracts.api import API_PREFIX, CaseListResponse, CaseSummary
from eviseal.server.api.deps import ContextDep, DatabaseDep
from eviseal.server.services import cases

router = APIRouter(prefix=API_PREFIX, tags=["cases"])


@router.get("/cases")
def list_cases(ctx: ContextDep, db: DatabaseDep) -> CaseListResponse:
    """List the caller's assigned cases."""
    return CaseListResponse(
        cases=[
            CaseSummary(case_id=view.case_id, title=view.title, roles=sorted(view.roles))
            for view in cases.assigned_cases(db, ctx)
        ]
    )
