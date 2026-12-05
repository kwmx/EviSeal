"""Tests for the backend app factory, health route, middleware and error replies.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API), docs/security.md (HTTP API)
"""

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from eviseal import __version__
from eviseal.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    NotBuiltError,
    StorageError,
)
from eviseal.server.api.app import create_app
from eviseal.server.api.security import SECURITY_HEADERS
from eviseal.server.config import Settings


class LoginForTest(BaseModel):
    """Body model for the validation test route."""

    username: str
    password: str
    attempts: int


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Settings that keep files under the test folder, with a small body limit."""
    return Settings(
        database_url=f"sqlite:///{tmp_path / 'eviseal.db'}", data_dir=tmp_path, request_max_bytes=64
    )


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    """A fresh backend app."""
    return create_app(settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    """Test client that turns unexpected server errors into 500 replies."""
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def assert_security_headers(headers: object) -> None:
    """Check every security header is present with its value."""
    for name, value in SECURITY_HEADERS.items():
        assert headers[name] == value  # type: ignore[index]


def test_health_reports_version(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__, "api_version": "v1"}
    assert_security_headers(response.headers)


def test_docs_can_be_switched_off(tmp_path: Path) -> None:
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'eviseal.db'}",
        data_dir=tmp_path,
        api_docs_enabled=False,
    )
    client = TestClient(create_app(settings))
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_unknown_route_uses_error_shape(client: TestClient) -> None:
    response = client.get("/no-such-route")
    assert response.status_code == 404
    assert response.json() == {"error": "not_found", "message": "Not Found."}
    assert_security_headers(response.headers)


@pytest.mark.parametrize(
    ("error", "status", "code"),
    [
        (AuthorizationError("You are not assigned to this case."), 403, "forbidden"),
        (ConflictError("The upload offset does not match."), 409, "conflict"),
        (NotBuiltError("FAI-5", "approvals"), 501, "not_built"),
    ],
)
def test_errors_map_to_status_and_code(
    app: FastAPI, client: TestClient, error: Exception, status: int, code: str
) -> None:
    @app.get("/raise-for-test")
    def raise_for_test() -> None:
        raise error

    response = client.get("/raise-for-test")
    assert response.status_code == status
    assert response.json() == {"error": code, "message": str(error)}


def test_server_side_errors_are_logged_and_hidden(
    app: FastAPI, client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    @app.get("/raise-for-test")
    def raise_for_test() -> None:
        raise StorageError("disk path /var/lib/eviseal/originals/case-001 is full")

    with caplog.at_level(logging.ERROR):
        response = client.get("/raise-for-test")
    assert response.status_code == 500
    assert "/var/lib" not in response.text
    assert "StorageError" in caplog.text


def test_unexpected_errors_get_generic_reply_with_headers(app: FastAPI, client: TestClient) -> None:
    @app.get("/raise-for-test")
    def raise_for_test() -> None:
        raise RuntimeError("secret internal detail")

    response = client.get("/raise-for-test")
    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert "secret internal detail" not in response.text
    assert_security_headers(response.headers)


def test_validation_error_never_echoes_input(app: FastAPI, client: TestClient) -> None:
    @app.post("/login-for-test")
    def login_for_test(body: LoginForTest) -> None:
        return None

    response = client.post(
        "/login-for-test", json={"username": "u", "password": "pw-test", "attempts": "x"}
    )
    assert response.status_code == 422
    assert response.json()["error"] == "invalid_request"
    assert "body.attempts" in response.json()["message"]
    assert "pw-test" not in response.text


def test_declared_oversized_body_is_refused(app: FastAPI, client: TestClient) -> None:
    @app.post("/echo-for-test")
    def echo_for_test(body: LoginForTest) -> None:
        return None

    response = client.post("/echo-for-test", content=b"x" * 65)
    assert response.status_code == 413
    assert response.json()["error"] == "payload_too_large"
    assert_security_headers(response.headers)


def test_chunked_body_without_length_is_refused(app: FastAPI, client: TestClient) -> None:
    @app.post("/echo-for-test")
    def echo_for_test(body: LoginForTest) -> None:
        return None

    def chunks() -> Iterator[bytes]:
        yield b"x" * 10
        yield b"x" * 10

    response = client.post("/echo-for-test", content=chunks())
    assert response.status_code == 411
    assert response.json()["error"] == "length_required"


def test_lookalike_upload_path_keeps_body_limit(app: FastAPI, client: TestClient) -> None:
    @app.post("/api/v1/uploads-report")
    async def report_for_test() -> dict[str, int]:
        return {"ok": 1}

    response = client.post("/api/v1/uploads-report", content=b"x" * 1000)
    assert response.status_code == 413


def test_unauthenticated_reply_names_bearer_scheme(app: FastAPI, client: TestClient) -> None:
    @app.get("/raise-for-test")
    def raise_for_test() -> None:
        raise AuthenticationError("Sign in again; your session has expired.")

    response = client.get("/raise-for-test")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_unknown_http_status_keeps_its_code(app: FastAPI, client: TestClient) -> None:
    @app.get("/raise-for-test")
    def raise_for_test() -> None:
        raise HTTPException(status_code=499)

    response = client.get("/raise-for-test")
    assert response.status_code == 499
    assert response.json() == {"error": "http_error", "message": "Request failed."}


def test_upload_api_is_exempt_from_body_limit(app: FastAPI, client: TestClient) -> None:
    @app.post("/api/v1/uploads/limit-test")
    async def upload_for_test() -> dict[str, int]:
        return {"ok": 1}

    response = client.post("/api/v1/uploads/limit-test", content=b"x" * 1000)
    assert response.status_code == 200
