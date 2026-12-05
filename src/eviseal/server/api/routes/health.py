"""Health endpoint used by Docker and the frontend to see that the backend is up.

It needs no session and returns nothing about cases or evidence.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API)
"""

from fastapi import APIRouter

from eviseal import __version__
from eviseal.contracts.api import API_VERSION, HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health")
def get_health() -> HealthResponse:
    """Report that the backend process is running."""
    return HealthResponse(status="ok", version=__version__, api_version=API_VERSION)
