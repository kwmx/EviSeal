"""Tests for the sign-in, sign-out, current-user and case-list endpoints.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API), docs/security.md (authentication)
"""

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from eviseal.core.clock import FixedClock
from eviseal.server.api.app import create_app
from eviseal.server.config import Settings
from eviseal.server.db.session import Database
from support.accounts import TEST_PASSWORD


@pytest.fixture
def client(
    server_settings: Settings, database: Database, fixed_clock: FixedClock, case_with_team: str
) -> Iterator[TestClient]:
    """A test client for an app with case-001 and its team already set up."""
    app = create_app(server_settings, database=database, clock=fixed_clock)
    with TestClient(app) as test_client:
        yield test_client


def sign_in(client: TestClient, username: str = "investigator.one") -> str:
    response = client.post(
        "/api/v1/sessions", json={"username": username, "password": TEST_PASSWORD}
    )
    assert response.status_code == 201
    return str(response.json()["token"])


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_sign_in_returns_token_expiry_and_user(client: TestClient) -> None:
    response = client.post(
        "/api/v1/sessions", json={"username": "investigator.one", "password": TEST_PASSWORD}
    )
    assert response.status_code == 201
    body = response.json()
    assert body["expires_at"] == "2026-12-12T10:30:00Z"  # fixed clock plus one hour
    assert body["user"] == {
        "username": "investigator.one",
        "display_name": "Investigator One",
        "is_admin": False,
    }
    assert response.headers["Cache-Control"] == "no-store"


def test_wrong_password_gets_generic_401(client: TestClient) -> None:
    response = client.post(
        "/api/v1/sessions", json={"username": "investigator.one", "password": "wrong password!!"}
    )
    assert response.status_code == 401
    assert response.json() == {
        "error": "unauthenticated",
        "message": "The username or password is incorrect.",
    }
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_password_is_never_echoed(client: TestClient) -> None:
    secret = "p" * 300  # over the 256-character limit, so validation refuses it
    response = client.post("/api/v1/sessions", json={"username": "u", "password": secret})
    assert response.status_code == 422
    assert secret not in response.text


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Basic dXNlcjpwYXNz"}, {"Authorization": "Bearer made-up"}],
)
def test_protected_routes_need_a_valid_session(client: TestClient, headers: dict[str, str]) -> None:
    response = client.get("/api/v1/me", headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_me_returns_the_signed_in_user(client: TestClient) -> None:
    response = client.get("/api/v1/me", headers=bearer(sign_in(client)))
    assert response.status_code == 200
    assert response.json()["username"] == "investigator.one"


def test_sign_out_ends_the_session(client: TestClient) -> None:
    token = sign_in(client)
    assert client.delete("/api/v1/sessions/current", headers=bearer(token)).status_code == 204
    assert client.get("/api/v1/me", headers=bearer(token)).status_code == 401


def test_session_expires_on_the_server_clock(client: TestClient, fixed_clock: FixedClock) -> None:
    token = sign_in(client)
    fixed_clock.advance(3600)
    assert client.get("/api/v1/me", headers=bearer(token)).status_code == 401


def test_case_list_shows_only_assigned_cases(client: TestClient) -> None:
    response = client.get("/api/v1/cases", headers=bearer(sign_in(client, "leader.one")))
    assert response.status_code == 200
    assert response.json() == {
        "cases": [{"case_id": "case-001", "title": "Pilot case", "roles": ["leader"]}]
    }
