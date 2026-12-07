"""Evidence items: registering a finished upload and listing a case's items.

    POST /api/v1/cases/<case_id>/items
        Register the caller's finished upload as a new item (intake).
    GET  /api/v1/cases/<case_id>/items
        List the case's stored item versions.
    GET  /api/v1/cases/<case_id>/items/<item_id>/versions/<version>
        One item version and its signed intake certificate.

Only a seizing officer on the case may register, and only their own upload.
Seizing officers, investigators and team leads on the case may list items and
open one. The rules
live in eviseal.server.services.intake.

Owner: Adel Alrashdi (@adel14saad), task ADL-2
Design: A4 section 3.2 and view 08, docs/uploads.md, docs/architecture.md (HTTP API)
"""

from fastapi import APIRouter, status

from eviseal.contracts.api import (
    API_PREFIX,
    IntakeResponse,
    ItemCreate,
    ItemListResponse,
    ItemVersionDetail,
    ItemVersionView,
)
from eviseal.core.clock import format_timestamp
from eviseal.core.records import Coverage
from eviseal.server.api.deps import ContextDep, DatabaseDep, SettingsDep
from eviseal.server.services import intake

router = APIRouter(prefix=f"{API_PREFIX}/cases", tags=["items"])


@router.post("/{case_id}/items", status_code=status.HTTP_201_CREATED)
def register_item(
    case_id: str,
    body: ItemCreate,
    ctx: ContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
) -> IntakeResponse:
    """Store, hash and certify a finished upload as version 1 of a new item."""
    result = intake.register_item(
        db,
        settings,
        ctx,
        case_id=case_id,
        upload_id=body.upload_id,
        acquisition_details=body.acquisition_details,
    )
    return IntakeResponse(item=_to_contract(result.item), certificate=result.certificate)


@router.get("/{case_id}/items")
def list_items(case_id: str, ctx: ContextDep, db: DatabaseDep) -> ItemListResponse:
    """List the case's stored item versions. Listing gives no access to their content."""
    return ItemListResponse(
        items=[_to_contract(view) for view in intake.list_items(db, ctx, case_id)]
    )


@router.get("/{case_id}/items/{item_id}/versions/{version}")
def get_item_version(
    case_id: str,
    item_id: str,
    version: int,
    ctx: ContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
) -> ItemVersionDetail:
    """Return one item version and its checked, signed intake certificate, never its content."""
    detail = intake.get_item_version(db, settings, ctx, case_id, item_id, version)
    return ItemVersionDetail(item=_to_contract(detail.item), certificate=detail.certificate)


def _to_contract(view: intake.ItemVersionView) -> ItemVersionView:
    """Copy a service view into the wire model."""
    return ItemVersionView(
        case_id=view.case_id,
        item_id=view.item_id,
        version=view.version,
        file_name=view.file_name,
        size=view.size,
        sha256=view.sha256,
        officer=view.officer,
        intake_time=format_timestamp(view.intake_time),
        coverage=Coverage(view.coverage),
        acquisition_details=view.acquisition_details,
    )
