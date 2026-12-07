"""Tests for upload tokens: the browser's upload component never holds a session token.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md, docs/security.md (authentication)
"""

import base64
from collections.abc import Iterator

import httpx
import pytest
from fastapi.testclient import TestClient

from eviseal.contracts.api import UploadTokenResponse
from eviseal.core.clock import FixedClock
from eviseal.core.records import Role
from eviseal.server.api.app import create_app
from eviseal.server.config import Settings
from eviseal.server.db.models.identity import UploadToken
from eviseal.server.db.session import Database
from eviseal.server.services import cases, uploads
from eviseal.server.services.context import RequestContext
from eviseal.server.services.identity import token_hash
from support.accounts import TEST_PASSWORD

UPLOADS = "/api/v1/uploads"
TUS = {"Tus-Resumable": "1.0.0"}
IDLE = 600


@pytest.fixture
def settings(server_settings: Settings) -> Settings:
    return server_settings.model_copy(
        update={
            "upload_max_bytes": 1000,
            "upload_chunk_max_bytes": 200,
            "upload_free_space_margin_bytes": 0,
            "upload_token_idle_seconds": IDLE,
        }
    )


@pytest.fixture
def client(
    settings: Settings,
    database: Database,
    fixed_clock: FixedClock,
    case_with_team: str,
    admin_ctx: RequestContext,
) -> Iterator[TestClient]:
    """case-001 with its team, and case-002 where officer.one is also an officer."""
    cases.create_case(database, admin_ctx, case_id="case-002", title="Second case")
    cases.assign_role(
        database, admin_ctx, case_id="case-002", username="officer.one", role=Role.SEIZING_OFFICER
    )
    app = create_app(settings, database=database, clock=fixed_clock)
    with TestClient(app) as test_client:
        yield test_client


def session_for(client: TestClient, username: str = "officer.one") -> str:
    response = client.post(
        "/api/v1/sessions", json={"username": username, "password": TEST_PASSWORD}
    )
    assert response.status_code == 201
    return str(response.json()["token"])


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def issue(client: TestClient, session: str, case_id: str = "case-001") -> httpx.Response:
    return client.post(f"/api/v1/cases/{case_id}/upload-tokens", headers=bearer(session))


def upload_token(client: TestClient, session: str, case_id: str = "case-001") -> str:
    response = issue(client, session, case_id)
    assert response.status_code == 201, response.text
    return UploadTokenResponse.model_validate(response.json()).token


def metadata(case_id: str) -> str:
    pairs = {"case_id": case_id, "filename": "image.dd"}
    return ",".join(f"{k} {base64.b64encode(v.encode()).decode()}" for k, v in pairs.items())


def create(client: TestClient, token: str, case_id: str = "case-001") -> httpx.Response:
    return client.post(
        UPLOADS,
        headers={
            **bearer(token),
            **TUS,
            "Upload-Length": "10",
            "Upload-Metadata": metadata(case_id),
        },
    )


def patch(client: TestClient, token: str, location: str, data: bytes) -> httpx.Response:
    return client.patch(
        location,
        content=data,
        headers={
            **bearer(token),
            **TUS,
            "Upload-Offset": "0",
            "Content-Type": "application/offset+octet-stream",
        },
    )


def test_an_officer_gets_a_token_and_uploads_with_it(
    client: TestClient, database: Database, fixed_clock: FixedClock
) -> None:
    session = session_for(client)
    response = issue(client, session)
    assert response.status_code == 201
    reply = UploadTokenResponse.model_validate(response.json())
    assert reply.token.startswith(uploads.UPLOAD_TOKEN_PREFIX)
    assert (reply.case_id, reply.idle_seconds) == ("case-001", IDLE)

    created = create(client, reply.token)
    assert created.status_code == 201, created.text
    location = created.headers["Location"]
    assert patch(client, reply.token, location, b"0123456789").status_code == 204
    status = client.head(location, headers={**bearer(reply.token), **TUS})
    assert status.headers["Upload-Offset"] == "10"

    # Only the hash is stored, never the token.
    with database.scope() as session_db:
        row = session_db.get(UploadToken, token_hash(reply.token))
        assert row is not None
        assert row.token_hash != reply.token
        assert (row.username, row.case_id) == ("officer.one", "case-001")


@pytest.mark.parametrize("username", ["investigator.one", "leader.one"])
def test_only_a_seizing_officer_on_the_case_gets_a_token(client: TestClient, username: str) -> None:
    assert issue(client, session_for(client, username)).status_code == 403


def test_a_missing_case_gets_the_same_refusal(client: TestClient) -> None:
    session = session_for(client, "investigator.one")
    missing = issue(client, session, "case-404").json()["message"]
    existing = issue(client, session).json()["message"]
    assert missing.replace("case-404", "case-001") == existing


def test_an_upload_token_cannot_issue_another(client: TestClient) -> None:
    token = upload_token(client, session_for(client))
    assert issue(client, token).status_code == 401


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/v1/me"),
        ("GET", "/api/v1/cases"),
        ("GET", "/api/v1/cases/case-001/custody"),
        ("GET", "/api/v1/cases/case-001/requests"),
    ],
)
def test_an_upload_token_works_on_the_upload_routes_only(
    client: TestClient, method: str, path: str
) -> None:
    token = upload_token(client, session_for(client))
    assert client.request(method, path, headers=bearer(token)).status_code == 401


def test_a_token_reaches_only_its_own_case(client: TestClient) -> None:
    session = session_for(client)
    token = upload_token(client, session, "case-001")

    # Opening an upload for another case is refused, even though the officer
    # may upload there with the session.
    assert create(client, token, "case-002").status_code == 403
    # An upload of the other case, opened with the session, is invisible to it.
    other = create(client, session, "case-002").headers["Location"]
    assert client.head(other, headers={**bearer(token), **TUS}).status_code == 404
    assert patch(client, token, other, b"0123456789").status_code == 404
    assert client.delete(other, headers={**bearer(token), **TUS}).status_code == 404


def test_a_token_expires_when_idle_and_lives_while_used(
    client: TestClient, fixed_clock: FixedClock
) -> None:
    session = session_for(client)
    token = upload_token(client, session)
    location = create(client, token).headers["Location"]

    # Each use extends it: well past the first expiry, it still works.
    for _ in range(3):
        fixed_clock.advance(IDLE - 60)
        assert client.head(location, headers={**bearer(token), **TUS}).status_code == 200

    fixed_clock.advance(IDLE + 1)
    assert client.head(location, headers={**bearer(token), **TUS}).status_code == 401


def test_a_slow_chunk_keeps_its_token_alive(
    client: TestClient, database: Database, settings: Settings, fixed_clock: FixedClock
) -> None:
    session = session_for(client)
    token = upload_token(client, session)
    upload_id = create(client, token).headers["Location"].rsplit("/", 1)[1]

    # The token is checked when the PATCH starts. The body then takes longer
    # than the idle time to arrive, but the upload was never idle.
    ctx = uploads.resolve_upload_token(database, settings, fixed_clock, token)
    writer = uploads.open_chunk(database, ctx, settings, upload_id, offset=0, content_length=10)
    fixed_clock.advance(IDLE + 60)
    writer.write(b"0123456789")
    assert writer.finish(database, fixed_clock, settings) == 10

    # A full idle period from when the chunk finished, not from when it began.
    fixed_clock.advance(IDLE - 60)
    location = f"{UPLOADS}/{upload_id}"
    assert client.head(location, headers={**bearer(token), **TUS}).status_code == 200


def test_a_finished_chunk_never_extends_a_token_past_its_session(
    client: TestClient, database: Database, settings: Settings, fixed_clock: FixedClock
) -> None:
    session = session_for(client)
    token = upload_token(client, session)
    upload_id = create(client, token).headers["Location"].rsplit("/", 1)[1]
    ctx = uploads.resolve_upload_token(database, settings, fixed_clock, token)
    writer = uploads.open_chunk(database, ctx, settings, upload_id, offset=0, content_length=10)

    # Signing out while the chunk is still arriving: finishing it must not
    # bring the token back.
    assert client.delete("/api/v1/sessions/current", headers=bearer(session)).status_code == 204
    writer.write(b"0123456789")
    writer.finish(database, fixed_clock, settings)
    assert (
        client.head(f"{UPLOADS}/{upload_id}", headers={**bearer(token), **TUS}).status_code == 401
    )


def test_signing_out_ends_the_upload_token(client: TestClient) -> None:
    session = session_for(client)
    token = upload_token(client, session)
    assert client.delete("/api/v1/sessions/current", headers=bearer(session)).status_code == 204
    assert create(client, token).status_code == 401


def test_the_session_still_works_on_the_upload_routes(client: TestClient) -> None:
    assert create(client, session_for(client)).status_code == 201


def test_a_forged_upload_token_is_refused(client: TestClient) -> None:
    forged = uploads.UPLOAD_TOKEN_PREFIX + "not-a-real-token"
    assert create(client, forged).status_code == 401
    assert create(client, uploads.UPLOAD_TOKEN_PREFIX + "x" * 200).status_code == 401
