"""Tests for the working-copy download and grant revocation endpoints.

Owner: Faisal Alhisan (@kwmx), task FAI-6
Design: A4 section 3.3 and view 13, docs/architecture.md (HTTP API)
"""

import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviseal.contracts.api import CONTENT_SHA256_HEADER, RELEASE_ID_HEADER
from eviseal.core.clock import FixedClock
from eviseal.server.api.app import create_app
from eviseal.server.config import Settings
from eviseal.server.db.session import Database
from support.accounts import TEST_PASSWORD
from support.evidence import store_signed_item

CASE = "case-001"
ITEM = "item-001"
CONTENT = b"working copy bytes\n" * 500
DOWNLOAD = f"/api/v1/cases/{CASE}/items/{ITEM}/versions/1/download"


@pytest.fixture
def client(
    server_settings: Settings,
    database: Database,
    fixed_clock: FixedClock,
    case_with_team: str,
    tmp_path: Path,
) -> Iterator[TestClient]:
    """A test client for case-001 with its team and item-001 version 1 stored."""
    store_signed_item(
        database, server_settings, tmp_path, case_id=CASE, item_id=ITEM, contents={1: CONTENT}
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


def approved_download(client: TestClient) -> str:
    request = client.post(
        f"/api/v1/cases/{CASE}/requests",
        headers=auth(client, "investigator.one"),
        json={"item_id": ITEM, "version": 1, "action": "download", "reason": "For the report."},
    ).json()
    decided = client.post(
        f"/api/v1/cases/{CASE}/requests/{request['request_id']}/decision",
        headers=auth(client, "leader.one"),
        json={"decision": "approve"},
    )
    assert decided.status_code == 200, decided.text
    return str(decided.json()["approval"]["approval_id"])


def test_the_requester_downloads_the_copy(client: TestClient) -> None:
    approval_id = approved_download(client)

    response = client.post(
        DOWNLOAD, headers=auth(client, "investigator.one"), json={"approval_id": approval_id}
    )

    assert response.status_code == 200
    assert response.content == CONTENT
    assert response.headers[CONTENT_SHA256_HEADER] == hashlib.sha256(CONTENT).hexdigest()
    assert response.headers[RELEASE_ID_HEADER].startswith("release-")
    assert response.headers["content-type"] == "application/octet-stream"
    # The file name comes from the item ID and version, never the upload's name.
    assert 'filename="item-001-v1"' in response.headers["content-disposition"]


def test_someone_else_is_refused(client: TestClient) -> None:
    approval_id = approved_download(client)
    response = client.post(
        DOWNLOAD, headers=auth(client, "leader.one"), json={"approval_id": approval_id}
    )
    assert response.status_code == 403
    assert response.json()["error"] == "forbidden"


def test_a_revoked_grant_is_refused(client: TestClient) -> None:
    approval_id = approved_download(client)
    revoked = client.post(
        f"/api/v1/cases/{CASE}/approvals/{approval_id}/revocation",
        headers=auth(client, "leader.one"),
        json={"reason": "Granted by mistake."},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["status"] == "revoked"

    response = client.post(
        DOWNLOAD, headers=auth(client, "investigator.one"), json={"approval_id": approval_id}
    )
    assert response.status_code == 403


def test_only_a_team_lead_may_revoke(client: TestClient) -> None:
    approval_id = approved_download(client)
    response = client.post(
        f"/api/v1/cases/{CASE}/approvals/{approval_id}/revocation",
        headers=auth(client, "investigator.one"),
        json={"reason": "Mine."},
    )
    assert response.status_code == 403


@pytest.mark.parametrize(
    ("path", "body"),
    [
        pytest.param(DOWNLOAD, {}, id="no approval"),
        pytest.param(DOWNLOAD, {"approval_id": "a", "extra": 1}, id="extra field"),
        pytest.param(
            DOWNLOAD.replace("/1/", "/2147483648/"), {"approval_id": "a"}, id="huge version"
        ),
        pytest.param(DOWNLOAD.replace("/1/", "/one/"), {"approval_id": "a"}, id="text version"),
    ],
)
def test_a_malformed_download_is_refused(
    client: TestClient, path: str, body: dict[str, object]
) -> None:
    response = client.post(path, headers=auth(client, "investigator.one"), json=body)
    assert response.status_code == 422


def test_downloads_need_a_session(client: TestClient) -> None:
    assert client.post(DOWNLOAD, json={"approval_id": "approval-1"}).status_code == 401
