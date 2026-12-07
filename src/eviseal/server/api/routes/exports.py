"""Formal exports and the recipients they may go to.

    GET  /api/v1/cases/<case_id>/recipients
        The case's named recipients, for the export screen.
    POST /api/v1/cases/<case_id>/exports
        Export item versions to a named recipient as one signed ZIP.

Any case member may list recipients. An export needs an investigator or team
lead on the case with an export grant for every item, and a recipient allowed
to receive the full case log. The rules live in eviseal.server.services.export
and eviseal.server.services.recipients.

Owner: Faisal Alhisan (@kwmx), task FAI-8
Design: A4 views 04 and 08, docs/architecture.md (HTTP API)
"""

from fastapi import APIRouter, status

from eviseal.contracts.api import (
    API_PREFIX,
    ExportCreate,
    ExportResponse,
    RecipientListResponse,
    RecipientSummary,
)
from eviseal.server.api.deps import ContextDep, DatabaseDep, SettingsDep
from eviseal.server.services import export, recipients

router = APIRouter(prefix=f"{API_PREFIX}/cases", tags=["exports"])


@router.get("/{case_id}/recipients")
def list_recipients(case_id: str, ctx: ContextDep, db: DatabaseDep) -> RecipientListResponse:
    """Return the case's named recipients."""
    rows = recipients.list_recipients(db, ctx, case_id)
    return RecipientListResponse(
        recipients=[RecipientSummary.model_validate(row, from_attributes=True) for row in rows]
    )


@router.post("/{case_id}/exports", status_code=status.HTTP_201_CREATED)
def create_export(
    case_id: str,
    body: ExportCreate,
    ctx: ContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
) -> ExportResponse:
    """Export item versions to a named recipient and release the ZIP."""
    result = export.export_transfer(
        db,
        settings,
        ctx,
        case_id=case_id,
        recipient_id=body.recipient_id,
        items=[
            export.ExportItem(
                item_id=item.item_id, version=item.version, approval_id=item.approval_id
            )
            for item in body.items
        ],
    )
    return ExportResponse(
        transfer_id=result.transfer_id,
        case_id=result.case_id,
        recipient_id=result.recipient_id,
        export_actor=result.export_actor,
        zip_sha256=result.zip_sha256,
        zip_length=result.zip_length,
        member_count=result.member_count,
        export_entry=result.export_entry,
        handoff_location=result.handoff_path.relative_to(settings.data_dir).as_posix(),
        checkpoint=result.checkpoint,
    )
