"""HTTP API request and response models.

Add a model here when you add an endpoint, then use it in both the route
(eviseal.server.api.routes) and the client (eviseal.client.api_client). Keep
models free of server logic; they describe what crosses the wire and nothing more.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API), docs/uploads.md
"""

import re
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from eviseal.core.records import (
    Approval,
    Checkpoint,
    Coverage,
    CustodyEntry,
    GrantAction,
    IntakeCertificate,
    Role,
)
from eviseal.core.results import CheckResult

API_VERSION: Final = "v1"
# Every business endpoint lives under this prefix. /health sits outside it so
# container health checks never need a session.
API_PREFIX: Final = f"/api/{API_VERSION}"

# Resumable uploads speak tus 1.0.0 under this path (docs/uploads.md). Upload
# IDs are random URL-safe strings; anything else is refused before it reaches
# a file path or a database lookup.
UPLOADS_PATH: Final = f"{API_PREFIX}/uploads"
TUS_VERSION: Final = "1.0.0"
UPLOAD_ID_PATTERN: Final = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


class ApiModel(BaseModel):
    """Base for API models: unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid")


class HealthResponse(ApiModel):
    """Reply from GET /health."""

    status: Literal["ok"]
    version: str
    api_version: str


class ErrorResponse(ApiModel):
    """Body of every error reply.

    ``error`` is a stable code the client can branch on, such as "forbidden" or
    "conflict". ``message`` is one plain sentence safe to show the user.
    """

    error: str
    message: str


class LoginRequest(ApiModel):
    """Body of POST /api/v1/sessions.

    The password is a SecretStr, so printing or logging the parsed request
    shows asterisks instead of the password.
    """

    username: str = Field(min_length=1, max_length=128)
    password: SecretStr = Field(min_length=1, max_length=256)


class UserInfo(ApiModel):
    """A signed-in user's account details."""

    username: str
    display_name: str
    is_admin: bool


class SessionResponse(ApiModel):
    """Reply from POST /api/v1/sessions.

    ``token`` goes in the Authorization header of later requests as
    "Bearer <token>". ``expires_at`` is a UTC record timestamp.
    """

    token: str
    expires_at: str
    user: UserInfo


class CaseSummary(ApiModel):
    """One case the caller is assigned to, with the caller's roles on it."""

    case_id: str
    title: str
    roles: list[Role]


class CaseListResponse(ApiModel):
    """Reply from GET /api/v1/cases."""

    cases: list[CaseSummary]


class CustodyLogEntry(ApiModel):
    """One signed custody entry and its hash, the value the next entry links to."""

    entry: CustodyEntry
    entry_hash: str


class CustodyLogResponse(ApiModel):
    """Reply from GET /api/v1/cases/<case_id>/custody.

    ``entries`` run from entry 1 in order, or hold only one item's entries when
    the request names an item. Each entry is the signed record exactly as
    stored, so the frontend can offer it for download with
    ``package.encode_custody_log``. ``latest_checkpoint`` is the newest
    checkpoint the server issued for the case, or null.

    ``chain_check`` is the chain status: the result of ``custody.check_chain``
    over the whole log, from entry 1 to the newest entry, even when only one
    item's entries are shown. Verified means every signature and link holds;
    Failed carries C2 or P5. It is null for an empty log.
    """

    case_id: str
    entries: list[CustodyLogEntry]
    latest_checkpoint: Checkpoint | None
    chain_check: CheckResult | None = None


# Longest request reason, approval note or refusal reason, in characters.
REQUEST_NOTE_MAX_LENGTH: Final = 1000

# Highest item version the server accepts. The records allow versions up to
# MAX_SAFE_INTEGER, but the case database stores versions in 32-bit integer
# columns on PostgreSQL and MySQL.
MAX_ITEM_VERSION: Final = 2**31 - 1


# Longest acquisition statement, in characters. The server also caps it at
# 4096 bytes of UTF-8, which is what limits text outside ASCII.
ACQUISITION_DETAILS_MAX_LENGTH: Final = 4096


class ItemCreate(ApiModel):
    """Body of POST /api/v1/cases/<case_id>/items: register a finished upload.

    ``acquisition_details`` is the seizing officer's statement about how the
    evidence was acquired. eviSeal records it as a claim and does not check it.
    """

    upload_id: str = Field(pattern=UPLOAD_ID_PATTERN.pattern)
    acquisition_details: str | None = Field(default=None, max_length=ACQUISITION_DETAILS_MAX_LENGTH)


class ItemVersionView(ApiModel):
    """One stored item version, as the evidence list shows it.

    ``file_name`` and ``acquisition_details`` are the uploader's claims.
    ``intake_time`` is a UTC record timestamp.
    """

    case_id: str
    item_id: str
    version: int
    file_name: str
    size: int
    sha256: str
    officer: str
    intake_time: str
    coverage: Coverage
    acquisition_details: str | None


class IntakeResponse(ApiModel):
    """Reply to a registration: the new item version and its signed intake certificate."""

    item: ItemVersionView
    certificate: IntakeCertificate


class ItemVersionDetail(ApiModel):
    """Reply from GET /api/v1/cases/<case_id>/items/<item_id>/versions/<version>.

    The item version and the intake certificate signed for it. The server
    checks the certificate's signature, and that it names this item version,
    before sending it. The certificate holds what intake measured, never the
    item's content.
    """

    item: ItemVersionView
    certificate: IntakeCertificate


class ItemListResponse(ApiModel):
    """Reply from GET /api/v1/cases/<case_id>/items, oldest intake first."""

    items: list[ItemVersionView]


class ItemRequestCreate(ApiModel):
    """Body of POST /api/v1/cases/<case_id>/requests: one action on one item version."""

    item_id: str = Field(min_length=1, max_length=128)
    version: int = Field(ge=1, le=MAX_ITEM_VERSION, strict=True)
    action: GrantAction
    reason: str = Field(min_length=1, max_length=REQUEST_NOTE_MAX_LENGTH)


class ItemRequestView(ApiModel):
    """One request as the requests screen shows it.

    ``status`` is pending, approved, refused or revoked. ``decision_note`` is
    the optional approval note or the refusal reason. ``approval_id`` names
    the signed grant of an approved or revoked request. The ``revoked_``
    fields say who withdrew a grant, when and why. Times are UTC record
    timestamps.
    """

    request_id: str
    case_id: str
    item_id: str
    version: int
    action: GrantAction
    reason: str
    requester: str
    requested_at: str
    status: Literal["pending", "approved", "refused", "revoked"]
    decided_by: str | None
    decided_at: str | None
    decision_note: str | None
    approval_id: str | None
    revoked_by: str | None = None
    revoked_at: str | None = None
    revocation_reason: str | None = None


class ItemRequestListResponse(ApiModel):
    """Reply from GET /api/v1/cases/<case_id>/requests."""

    requests: list[ItemRequestView]


class DecisionCreate(ApiModel):
    """Body of POST /api/v1/cases/<case_id>/requests/<request_id>/decision.

    Refusing needs a reason in ``note``; approving takes an optional note.
    """

    decision: Literal["approve", "refuse"]
    note: str | None = Field(default=None, max_length=REQUEST_NOTE_MAX_LENGTH)


class DecisionResponse(ApiModel):
    """Reply to a decision: the decided request and, for an approval, the signed grant."""

    request: ItemRequestView
    approval: Approval | None


class RevocationCreate(ApiModel):
    """Body of POST /api/v1/cases/<case_id>/approvals/<approval_id>/revocation."""

    reason: str = Field(min_length=1, max_length=REQUEST_NOTE_MAX_LENGTH)


class DownloadCreate(ApiModel):
    """Body of POST /api/v1/cases/<case_id>/items/<item_id>/versions/<version>/download.

    The approval must be the caller's own download grant for that item version.
    """

    approval_id: str = Field(min_length=1, max_length=128)


# Headers on a working-copy download. The body is the copy's bytes; these say
# which release it was and the SHA-256 the copy must have (from the item's
# signed intake certificate), so the client can check what it saved.
RELEASE_ID_HEADER: Final = "X-Eviseal-Release-Id"
CONTENT_SHA256_HEADER: Final = "X-Eviseal-Content-SHA256"


# Most item versions one export may carry.
MAX_EXPORT_ITEMS: Final = 100


class RecipientSummary(ApiModel):
    """A receiving team a case's exports may go to."""

    recipient_id: str
    name: str
    full_log_allowed: bool


class RecipientListResponse(ApiModel):
    """Reply from GET /api/v1/cases/<case_id>/recipients."""

    recipients: list[RecipientSummary]


class ExportItemCreate(ApiModel):
    """One item version to export, with the caller's export grant for it."""

    item_id: str = Field(min_length=1, max_length=128)
    version: int = Field(ge=1, le=MAX_ITEM_VERSION, strict=True)
    approval_id: str = Field(min_length=1, max_length=128)


class ExportCreate(ApiModel):
    """Body of POST /api/v1/cases/<case_id>/exports."""

    recipient_id: str = Field(min_length=1, max_length=128)
    items: list[ExportItemCreate] = Field(min_length=1, max_length=MAX_EXPORT_ITEMS)


class ExportResponse(ApiModel):
    """Reply to a released export.

    ``export_entry`` is the custody entry the log was frozen at; the manifest
    signs the log through it. ``handoff_location`` is where the ZIP was placed,
    relative to the server's data folder. ``checkpoint`` signs the log at the
    export entry; deliver it apart from the ZIP, using
    ``codec.canonicalize(checkpoint)`` for the bytes.
    """

    transfer_id: str
    case_id: str
    recipient_id: str
    export_actor: str
    zip_sha256: str
    zip_length: int
    member_count: int
    export_entry: int
    handoff_location: str
    checkpoint: Checkpoint


class UploadTokenResponse(ApiModel):
    """Reply from POST /api/v1/cases/<case_id>/upload-tokens.

    Hand ``token`` to the browser's upload component as its bearer token, in
    place of the session token, which never reaches the page. It works only on
    the upload routes and only for ``case_id``. It expires at ``expires_at``
    (a UTC record timestamp) unless used: each use extends it by
    ``idle_seconds``, never past the session that asked for it.
    """

    token: str
    case_id: str
    expires_at: str
    idle_seconds: int
