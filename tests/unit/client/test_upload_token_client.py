"""Tests for the client's upload token method, with a mock transport.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md (notes for the frontend)
"""

import httpx

from eviseal.client.api_client import EvisealClient


def test_issue_upload_token_asks_for_one_case() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == (
            "POST",
            "/api/v1/cases/case-001/upload-tokens",
        )
        assert request.headers["Authorization"] == "Bearer session-token"
        return httpx.Response(
            201,
            json={
                "token": "upl_example",
                "case_id": "case-001",
                "expires_at": "2026-12-12T09:40:00Z",
                "idle_seconds": 600,
            },
        )

    with EvisealClient(
        "http://backend.test", token="session-token", transport=httpx.MockTransport(handler)
    ) as client:
        reply = client.issue_upload_token("case-001")
    assert (reply.token, reply.idle_seconds) == ("upl_example", 600)
