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

from eviseal.core.records import Checkpoint, CustodyEntry, Role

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
    """

    case_id: str
    entries: list[CustodyLogEntry]
    latest_checkpoint: Checkpoint | None
