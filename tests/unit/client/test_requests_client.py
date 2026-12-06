"""Tests for the client's item request and decision methods, with a mock transport.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: docs/architecture.md (HTTP API)
"""

import json

import httpx
import pytest

from eviseal.client.api_client import ApiError, EvisealClient

REQUEST = {
    "request_id": "request-1f2e3d4c5b6a7980",
    "case_id": "case-001",
    "item_id": "item-001",
    "version": 1,
    "action": "download",
    "reason": "For the report.",
    "requester": "investigator.one",
    "requested_at": "2026-12-07T09:00:00Z",
    "status": "pending",
    "decided_by": None,
    "decided_at": None,
    "decision_note": None,
    "approval_id": None,
}


def test_request_item_posts_the_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("POST", "/api/v1/cases/case-001/requests")
        assert json.loads(request.content) == {
            "item_id": "item-001",
            "version": 1,
            "action": "download",
            "reason": "For the report.",
        }
        return httpx.Response(201, json=REQUEST)

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        view = client.request_item("case-001", "item-001", 1, "download", "For the report.")
    assert view.request_id == REQUEST["request_id"]


def test_requests_asks_for_one_list() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["view"] == "waiting"
        return httpx.Response(200, json={"requests": [REQUEST]})

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        assert [view.status for view in client.requests("case-001", "waiting")] == ["pending"]


def test_decide_request_sends_the_decision_and_note() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == (
            "/api/v1/cases/case-001/requests/request-1f2e3d4c5b6a7980/decision"
        )
        assert json.loads(request.content) == {"decision": "refuse", "note": "Not needed."}
        refused = dict(REQUEST, status="refused", decided_by="leader.one", decision_note="No.")
        refused["decided_at"] = "2026-12-07T10:00:00Z"
        return httpx.Response(200, json={"request": refused, "approval": None})

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        reply = client.decide_request(
            "case-001", "request-1f2e3d4c5b6a7980", approve=False, note="Not needed."
        )
    assert reply.request.status == "refused"
    assert reply.approval is None


def test_a_refused_decision_raises_api_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": "forbidden", "message": "Not yours to decide."})

    with (
        EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client,
        pytest.raises(ApiError) as raised,
    ):
        client.decide_request("case-001", "request-1f2e3d4c5b6a7980", approve=True)
    assert raised.value.status_code == 403
