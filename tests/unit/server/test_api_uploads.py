"""Tests for the tus upload endpoints: the protocol flow, headers and refusals.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md
"""

import base64
from collections.abc import Iterator

import httpx
import pytest
from fastapi.testclient import TestClient

from eviseal.core.clock import FixedClock
from eviseal.server.api.app import create_app
from eviseal.server.config import Settings
from eviseal.server.db.session import Database
from eviseal.server.services import uploads
from support.accounts import TEST_PASSWORD

UPLOADS = "/api/v1/uploads"
TUS = {"Tus-Resumable": "1.0.0"}
ORIGIN = "http://localhost:8501"


@pytest.fixture
def settings(server_settings: Settings) -> Settings:
    """Small limits, and a general body limit below the chunk limit."""
    return server_settings.model_copy(
        update={
            "upload_max_bytes": 1000,
            "upload_chunk_max_bytes": 200,
            "upload_free_space_margin_bytes": 0,
            "request_max_bytes": 96,
            "allowed_origins": [ORIGIN],
        }
    )


@pytest.fixture
def client(
    settings: Settings, database: Database, fixed_clock: FixedClock, case_with_team: str
) -> Iterator[TestClient]:
    """A test client for an app with case-001 and its team already set up."""
    app = create_app(settings, database=database, clock=fixed_clock)
    with TestClient(app) as test_client:
        yield test_client


def headers_for(client: TestClient, username: str = "officer.one") -> dict[str, str]:
    response = client.post(
        "/api/v1/sessions", json={"username": username, "password": TEST_PASSWORD}
    )
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['token']}", **TUS}


def metadata(**values: str) -> str:
    return ",".join(
        f"{key} {base64.b64encode(value.encode()).decode()}" for key, value in values.items()
    )


def create(client: TestClient, auth: dict[str, str], length: int) -> str:
    response = client.post(
        UPLOADS,
        headers={
            **auth,
            "Upload-Length": str(length),
            "Upload-Metadata": metadata(case_id="case-001", filename="image.dd"),
        },
    )
    assert response.status_code == 201, response.text
    return response.headers["Location"]


def patch(
    client: TestClient, auth: dict[str, str], location: str, offset: int, data: bytes
) -> httpx.Response:
    return client.patch(
        location,
        content=data,
        headers={
            **auth,
            "Upload-Offset": str(offset),
            "Content-Type": "application/offset+octet-stream",
        },
    )


def test_options_describes_what_the_server_supports(client: TestClient) -> None:
    response = client.options(UPLOADS)
    assert response.status_code == 204
    assert response.headers["Tus-Version"] == "1.0.0"
    assert response.headers["Tus-Extension"] == "creation,termination"
    assert response.headers["Tus-Max-Size"] == "1000"
    assert response.headers["Tus-Resumable"] == "1.0.0"


def test_full_tus_flow(client: TestClient, settings: Settings) -> None:
    auth = headers_for(client)
    data = bytes(range(150))
    location = create(client, auth, len(data))
    assert location.startswith(f"{UPLOADS}/")

    head = client.head(location, headers=auth)
    assert head.status_code == 200
    assert (head.headers["Upload-Offset"], head.headers["Upload-Length"]) == ("0", "150")
    assert head.headers["Cache-Control"] == "no-store"
    assert head.headers["Tus-Resumable"] == "1.0.0"

    # A 120-byte chunk passes even though other endpoints cap bodies at 96.
    first = patch(client, auth, location, 0, data[:120])
    assert first.status_code == 204, first.text
    assert first.headers["Upload-Offset"] == "120"
    second = patch(client, auth, location, 120, data[120:])
    assert second.headers["Upload-Offset"] == "150"

    upload_id = location.rpartition("/")[2]
    assert uploads.staged_path(settings, upload_id).read_bytes() == data


def test_missing_tus_resumable_gets_412(client: TestClient) -> None:
    auth = headers_for(client)
    del auth["Tus-Resumable"]
    response = client.post(UPLOADS, headers={**auth, "Upload-Length": "10"})
    assert response.status_code == 412
    assert response.headers["Tus-Version"] == "1.0.0"
    assert response.json()["error"] == "precondition_failed"


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ({"Upload-Length": "ten"}, "Upload-Length header must be a whole number"),
        ({"Upload-Length": "-1"}, "Upload-Length header must be a whole number"),
        ({"Upload-Length": "10", "Upload-Metadata": "case_id ***"}, "not valid tus metadata"),
        ({"Upload-Length": "10", "Upload-Metadata": "case_id a,case_id b"}, "not valid tus"),
        ({"Upload-Length": "10", "Upload-Metadata": metadata(case_id="case-001")}, "filename"),
    ],
)
def test_bad_creation_headers_get_400(
    client: TestClient, extra: dict[str, str], message: str
) -> None:
    response = client.post(UPLOADS, headers={**headers_for(client), **extra})
    assert response.status_code == 400
    assert response.json()["error"] == "bad_request"
    assert message in response.json()["message"]


def test_non_ascii_digits_get_400_not_500(client: TestClient) -> None:
    # Header bytes arrive as latin-1, where 0xB2 is a superscript two that
    # str.isdigit() accepts but int() refuses.
    headers = [(name.encode(), value.encode()) for name, value in headers_for(client).items()]
    response = client.post(UPLOADS, headers=[*headers, (b"Upload-Length", b"\xb2")])
    assert response.status_code == 400


def test_over_the_size_limit_gets_413(client: TestClient) -> None:
    response = client.post(
        UPLOADS,
        headers={
            **headers_for(client),
            "Upload-Length": "1001",
            "Upload-Metadata": metadata(case_id="case-001", filename="big.dd"),
        },
    )
    assert response.status_code == 413
    assert response.json()["error"] == "payload_too_large"


def test_patch_needs_the_tus_content_type(client: TestClient) -> None:
    auth = headers_for(client)
    location = create(client, auth, 10)
    response = client.patch(
        location,
        content=b"x" * 10,
        headers={**auth, "Upload-Offset": "0", "Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 415


def test_wrong_offset_gets_409(client: TestClient) -> None:
    auth = headers_for(client)
    location = create(client, auth, 10)
    response = patch(client, auth, location, 5, b"x" * 5)
    assert response.status_code == 409
    assert response.headers["Tus-Resumable"] == "1.0.0"


def test_upload_endpoints_need_a_session(client: TestClient) -> None:
    response = client.post(UPLOADS, headers={**TUS, "Upload-Length": "10"})
    assert response.status_code == 401
    assert response.headers["Tus-Resumable"] == "1.0.0"


def test_only_a_seizing_officer_can_open_an_upload(client: TestClient) -> None:
    response = client.post(
        UPLOADS,
        headers={
            **headers_for(client, "investigator.one"),
            "Upload-Length": "10",
            "Upload-Metadata": metadata(case_id="case-001", filename="a.dd"),
        },
    )
    assert response.status_code == 403


def test_another_user_gets_404_for_someone_elses_upload(client: TestClient) -> None:
    location = create(client, headers_for(client), 10)
    response = client.head(location, headers=headers_for(client, "investigator.one"))
    assert response.status_code == 404


def test_delete_cancels_the_upload(client: TestClient, settings: Settings) -> None:
    auth = headers_for(client)
    location = create(client, auth, 10)
    assert client.delete(location, headers=auth).status_code == 204
    assert client.head(location, headers=auth).status_code == 404
    assert not uploads.staged_path(settings, location.rpartition("/")[2]).exists()


def test_browser_preflight_allows_tus_requests(client: TestClient) -> None:
    response = client.options(
        f"{UPLOADS}/some-upload-id-1234",
        headers={
            "Origin": ORIGIN,
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": (
                "authorization,tus-resumable,upload-offset,content-type"
            ),
        },
    )
    assert response.status_code == 200
    assert "PATCH" in response.headers["Access-Control-Allow-Methods"]
