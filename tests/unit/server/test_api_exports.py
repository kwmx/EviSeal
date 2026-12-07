"""Tests for the export and recipient endpoints.

Owner: Faisal Alhisan (@kwmx), task FAI-8
Design: A4 views 04 and 08, docs/architecture.md (HTTP API)
"""

import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviseal.contracts.api import ExportResponse, RecipientListResponse
from eviseal.core.clock import FixedClock
from eviseal.server.api.app import create_app
from eviseal.server.config import Settings
from eviseal.server.db.session import Database
from eviseal.server.services import recipients
from eviseal.server.services.context import RequestContext
from support.accounts import TEST_PASSWORD
from support.evidence import store_signed_item
from support.grants import approved_grant

CASE = "case-001"
ITEM = "item-001"
EXPORTS = f"/api/v1/cases/{CASE}/exports"


@pytest.fixture
def client(
    server_settings: Settings,
    database: Database,
    fixed_clock: FixedClock,
    case_with_team: str,
    admin_ctx: RequestContext,
    tmp_path: Path,
) -> Iterator[TestClient]:
    """A test client for case-001 with a stored item and a named recipient."""
    store_signed_item(
        database, server_settings, tmp_path, case_id=CASE, item_id=ITEM, contents={1: b"x" * 64}
    )
    recipients.add_recipient(
        database,
        admin_ctx,
        case_id=CASE,
        recipient_id="receiving-team",
        name="Receiving team",
        full_log_allowed=True,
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


def body(approval_id: str, recipient_id: str = "receiving-team") -> dict[str, object]:
    return {
        "recipient_id": recipient_id,
        "items": [{"item_id": ITEM, "version": 1, "approval_id": approval_id}],
    }


def test_an_investigator_exports_with_an_export_grant(
    client: TestClient, database: Database, server_settings: Settings, fixed_clock: FixedClock
) -> None:
    approval_id = approved_grant(
        database, server_settings, fixed_clock, case_id=CASE, item_id=ITEM, action="export"
    )
    response = client.post(
        EXPORTS, headers=auth(client, "investigator.one"), json=body(approval_id)
    )
    assert response.status_code == 201, response.text
    reply = ExportResponse.model_validate(response.json())
    assert reply.handoff_location == f"handoff/receiving-team/{reply.transfer_id}.zip"
    handoff = server_settings.data_dir / reply.handoff_location
    assert hashlib.sha256(handoff.read_bytes()).hexdigest() == reply.zip_sha256
    assert reply.checkpoint.entry_number == reply.export_entry
    assert reply.export_actor == "investigator.one"


def test_a_download_grant_cannot_export(
    client: TestClient, database: Database, server_settings: Settings, fixed_clock: FixedClock
) -> None:
    approval_id = approved_grant(
        database, server_settings, fixed_clock, case_id=CASE, item_id=ITEM, action="download"
    )
    response = client.post(
        EXPORTS, headers=auth(client, "investigator.one"), json=body(approval_id)
    )
    assert response.status_code == 403
    assert response.json()["error"] == "forbidden"
    assert not server_settings.handoff_dir.exists() or not any(
        server_settings.handoff_dir.rglob("*.zip")
    )


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"recipient_id": "receiving-team", "items": []}, id="no items"),
        pytest.param(
            {"items": [{"item_id": ITEM, "version": 1, "approval_id": "a"}]}, id="no recipient"
        ),
        pytest.param(
            {"recipient_id": "r", "items": [{"item_id": ITEM, "version": "1", "approval_id": "a"}]},
            id="text version",
        ),
        pytest.param({"recipient_id": "r", "items": [], "extra": 1}, id="extra field"),
    ],
)
def test_a_malformed_export_is_refused(client: TestClient, payload: dict[str, object]) -> None:
    response = client.post(EXPORTS, headers=auth(client, "investigator.one"), json=payload)
    assert response.status_code == 422


def test_case_members_list_recipients(client: TestClient) -> None:
    response = client.get(f"/api/v1/cases/{CASE}/recipients", headers=auth(client, "officer.one"))
    assert response.status_code == 200
    listed = RecipientListResponse.model_validate(response.json()).recipients
    assert [(row.recipient_id, row.full_log_allowed) for row in listed] == [
        ("receiving-team", True)
    ]


def test_exports_need_a_session(client: TestClient) -> None:
    assert client.post(EXPORTS, json=body("approval-1")).status_code == 401
