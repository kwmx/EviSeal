"""A case's custody log and its checkpoints.

    GET  /api/v1/cases/<case_id>/custody       the signed log, optionally one item's entries
    POST /api/v1/cases/<case_id>/checkpoints   sign a checkpoint for the current tip

Any role on the case may read its log. Only a team lead (``leader``) on the case
may issue a checkpoint. The rules live in eviseal.server.services.custody_view.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: A4 section 3.2 and view 06, docs/architecture.md (HTTP API)
"""

from fastapi import APIRouter, Query, status

from eviseal.contracts.api import API_PREFIX, CustodyLogEntry, CustodyLogResponse
from eviseal.core.records import Checkpoint
from eviseal.server.api.deps import ContextDep, DatabaseDep, SettingsDep
from eviseal.server.services import custody_view

router = APIRouter(prefix=f"{API_PREFIX}/cases", tags=["custody"])


@router.get("/{case_id}/custody")
def read_custody_log(
    case_id: str,
    ctx: ContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
    item_id: str | None = Query(default=None, description="Show only this item's entries."),
) -> CustodyLogResponse:
    """Return the case's signed custody log and its latest checkpoint."""
    view = custody_view.read_case_log(db, settings, ctx, case_id, item_id=item_id)
    return CustodyLogResponse(
        case_id=view.case_id,
        entries=[
            CustodyLogEntry(entry=logged.entry, entry_hash=logged.entry_hash)
            for logged in view.entries
        ],
        latest_checkpoint=view.latest_checkpoint,
        chain_check=view.chain_check,
    )


@router.post("/{case_id}/checkpoints", status_code=status.HTTP_201_CREATED)
def issue_checkpoint(
    case_id: str, ctx: ContextDep, db: DatabaseDep, settings: SettingsDep
) -> Checkpoint:
    """Sign a checkpoint for the case's current log tip and return it."""
    return custody_view.issue_checkpoint_as_leader(db, settings, ctx, case_id)
