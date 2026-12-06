"""Tests for the item request and decision endpoints.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3, docs/architecture.md (HTTP API)
"""

from collections.abc import Iterator
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from eviseal.contracts.api import DecisionResponse, ItemRequestListResponse, ItemRequestView
from eviseal.core import codec
from eviseal.core.clock import FixedClock
from eviseal.core.keys import KeyRole
from eviseal.core.results import CheckStatus
from eviseal.server.api.app import create_app
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import EvidenceItem, EvidenceItemVersion
from eviseal.server.db.session import Database
from eviseal.server.signing import server_key
from support.accounts import TEST_PASSWORD

CASE = "case-001"
ITEM = "item-001"
REQUESTS = f"/api/v1/cases/{CASE}/requests"


@pytest.fixture
def client(
    server_settings: Settings, database: Database, fixed_clock: FixedClock, case_with_team: str
) -> Iterator[TestClient]:
    """A test client for case-001 with its team and item-001 version 1."""
    when = datetime.fromisoformat("2026-12-06T09:30:00+00:00")
    with database.scope() as session:
        session.add(EvidenceItem(case_id=CASE, item_id=ITEM, created_at=when))
        session.flush()
        session.add(
            EvidenceItemVersion(
                case_id=CASE,
                item_id=ITEM,
                version=1,
                file_name="disk.img",
                size=1024,
                sha256="ab" * 32,
                officer="officer.one",
                intake_time=when,
                coverage="opaque",
                certificate_json="{}",
                storage_ref=f"originals/{CASE}/{ITEM}-v1",
            )
        )
    app = create_app(server_settings, database=database, clock=fixed_clock)
    with TestClient(app) as test_client:
        yield test_client


def auth(client: TestClient, username: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/sessions", json={"username": username, "password": TEST_PASSWORD}
    )
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['token']}"}


def make_request(client: TestClient, username: str = "investigator.one") -> ItemRequestView:
    response = client.post(
        REQUESTS,
        headers=auth(client, username),
        json={"item_id": ITEM, "version": 1, "action": "download", "reason": "For the report."},
    )
    assert response.status_code == 201, response.text
    return ItemRequestView.model_validate(response.json())


def test_request_list_and_approve(client: TestClient, server_settings: Settings) -> None:
    request = make_request(client)
    assert request.status == "pending"

    mine = client.get(REQUESTS, headers=auth(client, "investigator.one"))
    assert mine.status_code == 200
    assert [r.request_id for r in ItemRequestListResponse.model_validate(mine.json()).requests] == [
        request.request_id
    ]
    leader = auth(client, "leader.one")
    waiting = client.get(REQUESTS, params={"view": "waiting"}, headers=leader)
    assert len(waiting.json()["requests"]) == 1

    decided = client.post(
        f"{REQUESTS}/{request.request_id}/decision",
        headers=leader,
        json={"decision": "approve"},
    )
    assert decided.status_code == 200, decided.text
    body = DecisionResponse.model_validate(decided.json())
    assert body.request.status == "approved"
    assert body.approval is not None
    key = server_key(server_settings, KeyRole.SYSTEM).verification_key()
    assert codec.verify(body.approval, key).status == CheckStatus.VERIFIED
    listed = client.get(REQUESTS, params={"view": "decided"}, headers=leader).json()["requests"]
    assert listed[0]["approval_id"] == body.approval.approval_id


def test_a_seizing_officer_is_refused(client: TestClient) -> None:
    response = client.post(
        REQUESTS,
        headers=auth(client, "officer.one"),
        json={"item_id": ITEM, "version": 1, "action": "download", "reason": "For the report."},
    )
    assert response.status_code == 403
    assert response.json()["error"] == "forbidden"


def test_self_approval_is_forbidden(client: TestClient) -> None:
    request = make_request(client, "leader.one")
    response = client.post(
        f"{REQUESTS}/{request.request_id}/decision",
        headers=auth(client, "leader.one"),
        json={"decision": "approve"},
    )
    assert response.status_code == 403


def test_a_refusal_without_a_reason_is_invalid(client: TestClient) -> None:
    request = make_request(client)
    response = client.post(
        f"{REQUESTS}/{request.request_id}/decision",
        headers=auth(client, "leader.one"),
        json={"decision": "refuse"},
    )
    assert response.status_code == 422
    assert response.json()["error"] == "invalid_request"


def test_a_second_decision_is_a_conflict(client: TestClient) -> None:
    request = make_request(client)
    leader = auth(client, "leader.one")
    path = f"{REQUESTS}/{request.request_id}/decision"
    assert client.post(path, headers=leader, json={"decision": "approve"}).status_code == 200
    second = client.post(path, headers=leader, json={"decision": "refuse", "note": "No."})
    assert second.status_code == 409


def test_an_unknown_request_is_not_found(client: TestClient) -> None:
    response = client.post(
        f"{REQUESTS}/request-0000000000000000/decision",
        headers=auth(client, "leader.one"),
        json={"decision": "approve"},
    )
    assert response.status_code == 404


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"item_id": ITEM, "version": 1, "action": "view", "reason": "R"}, id="action"),
        pytest.param(
            {"item_id": ITEM, "version": "1", "action": "access", "reason": "R"}, id="text version"
        ),
        pytest.param({"item_id": ITEM, "version": 1, "action": "access"}, id="no reason"),
        pytest.param(
            {"item_id": ITEM, "version": 2**31, "action": "access", "reason": "R"},
            id="huge version",
        ),
        pytest.param(
            {"item_id": ITEM, "version": 1, "action": "access", "reason": "R", "x": 1}, id="extra"
        ),
    ],
)
def test_a_malformed_request_is_refused(client: TestClient, body: dict[str, object]) -> None:
    response = client.post(REQUESTS, headers=auth(client, "investigator.one"), json=body)
    assert response.status_code == 422


def test_an_unknown_list_is_refused(client: TestClient) -> None:
    response = client.get(REQUESTS, params={"view": "all"}, headers=auth(client, "leader.one"))
    assert response.status_code == 422


def test_requests_need_a_session(client: TestClient) -> None:
    assert client.get(REQUESTS).status_code == 401
