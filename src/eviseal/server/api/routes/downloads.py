"""Working-copy downloads.

    POST /api/v1/cases/<case_id>/items/<item_id>/versions/<version>/download
        Release a working copy under the caller's download grant and send its
        bytes.

The body names the grant (``approval_id``). The reply is the copy itself, with
``X-Eviseal-Release-Id`` naming the release and ``X-Eviseal-Content-SHA256``
giving the SHA-256 from the item's signed intake certificate, which the copy
was checked against. The file name is built from the item ID and version,
never from the uploader's file name. The rules live in
eviseal.server.services.release.

Owner: Faisal Alhisan (@kwmx), task FAI-6
Design: A4 section 3.3 and view 13, docs/architecture.md (HTTP API)
"""

from fastapi import APIRouter
from fastapi.responses import FileResponse

from eviseal.contracts.api import (
    API_PREFIX,
    CONTENT_SHA256_HEADER,
    RELEASE_ID_HEADER,
    DownloadCreate,
)
from eviseal.server.api.deps import ContextDep, DatabaseDep, SettingsDep
from eviseal.server.services import release

router = APIRouter(prefix=f"{API_PREFIX}/cases", tags=["downloads"])


@router.post("/{case_id}/items/{item_id}/versions/{version}/download")
def download_working_copy(
    case_id: str,
    item_id: str,
    version: int,
    body: DownloadCreate,
    ctx: ContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
) -> FileResponse:
    """Release a working copy of one item version and send its bytes."""
    copy = release.release_working_copy(
        db,
        settings,
        ctx,
        case_id=case_id,
        item_id=item_id,
        version=version,
        approval_id=body.approval_id,
    )
    return FileResponse(
        copy.path,
        media_type="application/octet-stream",
        filename=f"{copy.item_id}-v{copy.version}",
        headers={RELEASE_ID_HEADER: copy.release_id, CONTENT_SHA256_HEADER: copy.sha256},
    )
