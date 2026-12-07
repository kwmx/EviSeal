"""Tests for the custody log and checkpoint endpoints.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: A4 section 3.2, docs/architecture.md (HTTP API)
"""

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from eviseal.contracts.api import CustodyLogResponse
from eviseal.core import codec, package
from eviseal.core.clock import FixedClock
from eviseal.core.custody import CustodyEvent
from eviseal.core.records import Checkpoint, CustodyAction, CustodyResult
from eviseal.server.api.app import create_app
from eviseal.server.config import Settings
from eviseal.server.db.session import Database
from eviseal.server.services import custody_log
from support.accounts import TEST_PASSWORD, CreateUser

CASE = "case-001"


@pytest.fixture
def client(
    server_settings: Settings, database: Database, fixed_clock: FixedClock, case_with_team: str
) -> Iterator[TestClient]:
    """A test client for case-001 with its team and three custody entries."""
    with database.scope() as session:
        for item_id in ("item-001", "item-002", "item-001"):
            event = CustodyEvent(
                case_id=CASE,
                time="2026-12-12T09:30:00Z",
                actor="officer.one",
                action=CustodyAction.INTAKE,
                result=CustodyResult.SUCCESS,
                item_id=item_id,
                version=1,
            )
            custody_log.record(session, server_settings, event)
    app = create_app(server_settings, database=database, clock=fixed_clock)
    with TestClient(app) as test_client:
        yield test_client


def auth(client: TestClient, username: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/sessions", json={"username": username, "password": TEST_PASSWORD}
    )
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_case_member_reads_the_signed_log(client: TestClient) -> None:
    response = client.get(f"/api/v1/cases/{CASE}/custody", headers=auth(client, "officer.one"))
    assert response.status_code == 200
    body = response.json()
    first = body["entries"][0]["entry"]
    # Records travel under their JSON names, exactly as signed.
    assert first["type"] == "eviseal.custody-entry"
    assert first["schema"] == "eviseal-0.1"
    assert first["signature"]

    # The client's own model reads the reply, and the entries are the signed records.
    reply = CustodyLogResponse.model_validate_json(response.content)
    assert [item.entry.entry_number for item in reply.entries] == [1, 2, 3]
    # The chain status is the receiver's check_chain over the whole log.
    assert reply.chain_check is not None
    assert (reply.chain_check.check, reply.chain_check.status) == ("custody_chain", "Verified")
    for item in reply.entries:
        assert item.entry_hash == codec.record_digest(item.entry)
    assert reply.latest_checkpoint is None
    assert package.encode_custody_log([item.entry for item in reply.entries]).count(b"\n") == 3


def test_item_filter(client: TestClient) -> None:
    response = client.get(
        f"/api/v1/cases/{CASE}/custody",
        params={"item_id": "item-002"},
        headers=auth(client, "investigator.one"),
    )
    assert [item["entry"]["entry_number"] for item in response.json()["entries"]] == [2]


def test_leader_issues_a_checkpoint_and_the_log_shows_it(client: TestClient) -> None:
    leader = auth(client, "leader.one")
    issued = client.post(f"/api/v1/cases/{CASE}/checkpoints", headers=leader)
    assert issued.status_code == 201
    checkpoint = codec.parse_record(issued.content, Checkpoint)
    assert checkpoint.entry_number == 3

    log = client.get(f"/api/v1/cases/{CASE}/custody", headers=leader)
    assert CustodyLogResponse.model_validate_json(log.content).latest_checkpoint == checkpoint


def test_investigator_cannot_issue_a_checkpoint(client: TestClient) -> None:
    response = client.post(
        f"/api/v1/cases/{CASE}/checkpoints", headers=auth(client, "investigator.one")
    )
    assert response.status_code == 403
    assert "team lead" in response.json()["message"]


@pytest.mark.parametrize("case_id", [CASE, "case-999"])
def test_admin_without_a_case_role_gets_403_either_way(
    client: TestClient, create_user: CreateUser, case_id: str
) -> None:
    # Admin rights cover users and cases, never evidence or its history.
    create_user("admin.two", is_admin=True)
    response = client.get(f"/api/v1/cases/{case_id}/custody", headers=auth(client, "admin.two"))
    assert response.status_code == 403


def test_malformed_case_id_is_refused(client: TestClient) -> None:
    response = client.get("/api/v1/cases/bad%20id/custody", headers=auth(client, "leader.one"))
    assert response.status_code == 422


def test_endpoints_need_a_session(client: TestClient) -> None:
    assert client.get(f"/api/v1/cases/{CASE}/custody").status_code == 401
    assert client.post(f"/api/v1/cases/{CASE}/checkpoints").status_code == 401
