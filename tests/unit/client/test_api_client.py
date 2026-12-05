"""Tests for the backend HTTP client, using a mock transport instead of a server.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API)
"""

import httpx
import pytest

from eviseal.client.api_client import ApiError, BackendUnavailableError, EvisealClient


def client_with(handler: httpx.MockTransport) -> EvisealClient:
    """Client that sends every request to ``handler``."""
    return EvisealClient("http://backend.test", transport=handler)


def test_health_parses_reply() -> None:
    transport = httpx.MockTransport(
        lambda _request: httpx.Response(
            200, json={"status": "ok", "version": "0.1.0", "api_version": "v1"}
        )
    )
    with client_with(transport) as client:
        assert client.health().version == "0.1.0"


def test_token_is_sent_as_bearer() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("Authorization", ""))
        return httpx.Response(200, json={"status": "ok", "version": "0.1.0", "api_version": "v1"})

    with EvisealClient(
        "http://backend.test", token="test-token", transport=httpx.MockTransport(handler)
    ) as client:
        client.health()
    assert seen == ["Bearer test-token"]


def test_error_reply_becomes_api_error() -> None:
    transport = httpx.MockTransport(
        lambda _request: httpx.Response(
            403, json={"error": "forbidden", "message": "You are not assigned to this case."}
        )
    )
    with client_with(transport) as client, pytest.raises(ApiError) as caught:
        client.health()
    assert (caught.value.status_code, caught.value.error) == (403, "forbidden")


def test_unexpected_error_body_still_becomes_api_error() -> None:
    transport = httpx.MockTransport(lambda _request: httpx.Response(502, text="Bad gateway"))
    with client_with(transport) as client, pytest.raises(ApiError) as caught:
        client.health()
    assert caught.value.error == "unexpected_response"


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(200, text="<html>not json</html>"),
        httpx.Response(200, json={"status": "ok"}),  # missing fields
    ],
)
def test_malformed_success_reply_becomes_api_error(reply: httpx.Response) -> None:
    transport = httpx.MockTransport(lambda _request: reply)
    with client_with(transport) as client, pytest.raises(ApiError) as caught:
        client.health()
    assert caught.value.error == "unexpected_response"


def test_transport_failure_becomes_backend_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    transport = httpx.MockTransport(handler)
    with client_with(transport) as client, pytest.raises(BackendUnavailableError):
        client.health()


def test_login_then_logout_manages_the_token() -> None:
    seen: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.headers.get("Authorization", "")))
        if request.url.path == "/api/v1/sessions":
            return httpx.Response(
                201,
                json={
                    "token": "issued-token",
                    "expires_at": "2026-12-12T10:30:00Z",
                    "user": {"username": "u1", "display_name": "U One", "is_admin": False},
                },
            )
        if request.url.path == "/api/v1/cases":
            return httpx.Response(
                200, json={"cases": [{"case_id": "case-001", "title": "T", "roles": ["leader"]}]}
            )
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "version": "0", "api_version": "v1"})
        return httpx.Response(204)

    with client_with(httpx.MockTransport(handler)) as client:
        assert client.login("u1", "test password value").user.username == "u1"
        assert client.cases()[0].case_id == "case-001"
        client.logout()
        client.health()
    assert seen[1] == ("GET", "/api/v1/cases", "Bearer issued-token")
    assert seen[2] == ("DELETE", "/api/v1/sessions/current", "Bearer issued-token")
    assert seen[3] == ("GET", "/health", "")  # no token after logout


def test_logout_forgets_the_token_even_when_the_call_fails() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("Authorization", ""))
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "version": "0", "api_version": "v1"})
        return httpx.Response(401, json={"error": "unauthenticated", "message": "Sign in again."})

    transport = httpx.MockTransport(handler)
    with EvisealClient("http://backend.test", token="old-token", transport=transport) as client:
        with pytest.raises(ApiError):
            client.logout()
        client.health()
    assert seen == ["Bearer old-token", ""]
