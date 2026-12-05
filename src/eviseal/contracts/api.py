"""HTTP API request and response models.

Add a model here when you add an endpoint, then use it in both the route
(eviseal.server.api.routes) and the client (eviseal.client.api_client). Keep
models free of server logic; they describe what crosses the wire and nothing more.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API), docs/uploads.md
"""

from typing import Final, Literal

from pydantic import BaseModel, ConfigDict

API_VERSION: Final = "v1"
# Every business endpoint lives under this prefix. /health sits outside it so
# container health checks never need a session.
API_PREFIX: Final = f"/api/{API_VERSION}"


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
