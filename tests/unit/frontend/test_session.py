"""Tests for the frontend's sign-in, sign-out and case list calls.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, UI kit AGENTS.md section 5 (Wording)
"""

import json

import httpx
import pytest

from eviseal.client.api_client import EvisealClient
from eviseal.core.records import Role
from eviseal.frontend import session
from eviseal.frontend.session import FrontendError

USER = {"username": "test-investigator", "display_name": "Test Investigator", "is_admin": False}
SESSION_REPLY = {"token": "test-token", "expires_at": "2026-12-06T20:00:00Z", "user": USER}
# The backend's internal address, which no message may repeat.
BACKEND = "http://backend.internal:8000"


def client_for(handler: httpx.MockTransport, token: str | None = None) -> EvisealClient:
    return EvisealClient(BACKEND, token=token, transport=handler)


def replying(status: int, body: object) -> httpx.MockTransport:
    return httpx.MockTransport(lambda _request: httpx.Response(status, json=body))


def unreachable() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    return httpx.MockTransport(handler)


def error_body(code: str) -> dict[str, str]:
    return {"error": code, "message": f"Backend detail for {code} at {BACKEND}"}


# ---------------------------------------------------------------------------
# sign_in
# ---------------------------------------------------------------------------


def test_sign_in_returns_the_session_and_uses_it() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/api/v1/sessions":
            return httpx.Response(201, json=SESSION_REPLY)
        return httpx.Response(200, json={"cases": []})

    with client_for(httpx.MockTransport(handler)) as client:
        reply = session.sign_in(client, "  test-investigator ", "test-password")
        session.assigned_cases(client)

    assert reply.user.display_name == "Test Investigator"
    assert json.loads(seen[0].content) == {
        "username": "test-investigator",
        "password": "test-password",
    }
    assert seen[1].headers["Authorization"] == "Bearer test-token"


@pytest.mark.parametrize(("username", "password"), [("", "pw"), ("   ", "pw"), ("user", "")])
def test_sign_in_asks_for_both_fields_without_calling_the_backend(
    username: str, password: str
) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(201, json=SESSION_REPLY)

    with (
        client_for(httpx.MockTransport(handler)) as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.sign_in(client, username, password)

    assert caught.value.message == session.MISSING_CREDENTIALS
    assert calls == []


@pytest.mark.parametrize(
    ("username", "password"),
    [
        ("u" * (session.MAX_USERNAME_LENGTH + 1), "pw"),
        ("user", "p" * (session.MAX_PASSWORD_LENGTH + 1)),
    ],
)
def test_sign_in_refuses_overlong_fields_without_calling_the_backend(
    username: str, password: str
) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(201, json=SESSION_REPLY)

    with (
        client_for(httpx.MockTransport(handler)) as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.sign_in(client, username, password)

    assert caught.value.message == session.WRONG_CREDENTIALS
    assert calls == []


def test_a_refused_sign_in_says_the_details_do_not_match() -> None:
    with (
        client_for(replying(401, error_body("unauthenticated"))) as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.sign_in(client, "test-investigator", "wrong")

    assert caught.value.message == session.WRONG_CREDENTIALS
    assert not caught.value.session_ended


@pytest.mark.parametrize("status", [403, 422, 429, 500, 503])
def test_other_sign_in_failures_give_a_general_message(status: int) -> None:
    with (
        client_for(replying(status, error_body("problem"))) as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.sign_in(client, "test-investigator", "pw")

    assert caught.value.message == session.SIGN_IN_FAILED


def test_sign_in_with_the_backend_down_says_so() -> None:
    with client_for(unreachable()) as client, pytest.raises(FrontendError) as caught:
        session.sign_in(client, "test-investigator", "pw")

    assert caught.value.message == session.BACKEND_DOWN


def test_messages_never_repeat_backend_detail() -> None:
    messages = []
    for transport in (replying(401, error_body("x")), replying(500, error_body("y"))):
        with client_for(transport) as client, pytest.raises(FrontendError) as caught:
            session.sign_in(client, "test-investigator", "pw")
        messages.append(caught.value.message)
    with client_for(unreachable()) as client, pytest.raises(FrontendError) as caught:
        session.assigned_cases(client)
    messages.append(caught.value.message)

    for message in messages:
        assert "backend.internal" not in message
        assert "Backend detail" not in message


# ---------------------------------------------------------------------------
# sign_out
# ---------------------------------------------------------------------------


def test_sign_out_ends_the_backend_session() -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        return httpx.Response(204)

    with client_for(httpx.MockTransport(handler), token="test-token") as client:
        session.sign_out(client)

    assert seen == [("DELETE", "/api/v1/sessions/current")]


@pytest.mark.parametrize("transport", [replying(401, error_body("x")), unreachable()])
def test_sign_out_ignores_a_failure(transport: httpx.MockTransport) -> None:
    with client_for(transport, token="test-token") as client:
        session.sign_out(client)


# ---------------------------------------------------------------------------
# assigned_cases
# ---------------------------------------------------------------------------


def test_assigned_cases_sorts_by_title_then_id() -> None:
    cases = [
        {"case_id": "TEST-0003", "title": "beta", "roles": ["investigator"]},
        {"case_id": "TEST-0002", "title": "Alpha", "roles": ["leader"]},
        {"case_id": "TEST-0001", "title": "alpha", "roles": ["seizing_officer"]},
    ]
    with client_for(replying(200, {"cases": cases}), token="test-token") as client:
        result = session.assigned_cases(client)

    assert [case.case_id for case in result] == ["TEST-0001", "TEST-0002", "TEST-0003"]
    assert result[1].roles == [Role.LEADER]


def test_a_refused_session_ends_it() -> None:
    with (
        client_for(replying(401, error_body("unauthenticated")), token="old") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.assigned_cases(client)

    assert caught.value.session_ended
    assert caught.value.message == session.SESSION_ENDED


@pytest.mark.parametrize("status", [403, 500])
def test_other_case_list_failures_keep_the_session(status: int) -> None:
    with (
        client_for(replying(status, error_body("problem")), token="t") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.assigned_cases(client)

    assert not caught.value.session_ended
    assert caught.value.message == session.CASES_FAILED


def test_case_list_with_the_backend_down_keeps_the_session() -> None:
    with client_for(unreachable(), token="t") as client, pytest.raises(FrontendError) as caught:
        session.assigned_cases(client)

    assert not caught.value.session_ended
    assert caught.value.message == session.BACKEND_DOWN


# ---------------------------------------------------------------------------
# backend_version
# ---------------------------------------------------------------------------


def test_backend_version_reads_health() -> None:
    reply = {"status": "ok", "version": "0.1.0", "api_version": "v1"}
    with client_for(replying(200, reply)) as client:
        assert session.backend_version(client) == "0.1.0"


@pytest.mark.parametrize("transport", [replying(500, error_body("x")), unreachable()])
def test_backend_version_is_none_when_the_backend_fails(transport: httpx.MockTransport) -> None:
    with client_for(transport) as client:
        assert session.backend_version(client) is None
