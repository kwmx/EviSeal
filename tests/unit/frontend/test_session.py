"""Tests for the frontend's sign-in, case list, evidence and request calls.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, UI kit AGENTS.md section 5 (Wording)
"""

import hashlib
import json
import tempfile
from pathlib import Path

import httpx
import pytest

from eviseal.client.api_client import EvisealClient
from eviseal.contracts.api import (
    CONTENT_SHA256_HEADER,
    MAX_EXPORT_ITEMS,
    RELEASE_ID_HEADER,
    REQUEST_NOTE_MAX_LENGTH,
    ItemRequestView,
    ItemVersionView,
    RecipientSummary,
)
from eviseal.core import codec
from eviseal.core.keys import KeyRole, generate_signing_key
from eviseal.core.records import Checkpoint, GrantAction, Role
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


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------

ITEM = ItemVersionView.model_validate(
    {
        "case_id": "TEST-0001",
        "item_id": "item-0000000000a1",
        "version": 2,
        "file_name": "phone.img",
        "size": 4096,
        "sha256": "0" * 64,
        "officer": "test-officer",
        "intake_time": "2026-12-07T09:30:00Z",
        "coverage": "opaque",
        "acquisition_details": None,
    }
)


def request_body(status: str = "pending", approval_id: str | None = None) -> dict[str, object]:
    return {
        "request_id": "req-0001",
        "case_id": "TEST-0001",
        "item_id": "item-0000000000a1",
        "version": 2,
        "action": "download",
        "reason": "Check the file list.",
        "requester": "test-investigator",
        "requested_at": "2026-12-07T10:00:00Z",
        "status": status,
        "decided_by": None,
        "decided_at": None,
        "decision_note": None,
        "approval_id": approval_id,
        "revoked_by": None,
        "revoked_at": None,
        "revocation_reason": None,
    }


REQUEST = ItemRequestView.model_validate(request_body())
APPROVED = ItemRequestView.model_validate(request_body("approved", "apr-0001"))


class Recorder:
    """A mock transport that keeps each request and gives one reply."""

    def __init__(self, status: int, body: object) -> None:
        self.seen: list[httpx.Request] = []
        self.status = status
        self.body = body

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return httpx.Response(self.status, json=self.body)

    def client(self) -> EvisealClient:
        return client_for(httpx.MockTransport(self), token="t")

    def sent(self) -> dict[str, object]:
        body: dict[str, object] = json.loads(self.seen[-1].content)
        return body


def test_request_item_sends_one_version_and_one_action() -> None:
    backend = Recorder(201, request_body())

    with backend.client() as client:
        made = session.request_item(client, ITEM, GrantAction.EXPORT, "  For Lab B.  ")

    assert made.request_id == "req-0001"
    assert backend.seen[-1].url.path == "/api/v1/cases/TEST-0001/requests"
    assert backend.sent() == {
        "item_id": "item-0000000000a1",
        "version": 2,
        "action": "export",
        "reason": "For Lab B.",
    }


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", session.REQUEST_NEEDS_REASON),
        ("   ", session.REQUEST_NEEDS_REASON),
        ("x" * (REQUEST_NOTE_MAX_LENGTH + 1), session.TEXT_TOO_LONG),
    ],
)
def test_request_item_checks_the_reason_before_sending(text: str, message: str) -> None:
    backend = Recorder(201, request_body())

    with backend.client() as client, pytest.raises(FrontendError) as caught:
        session.request_item(client, ITEM, GrantAction.DOWNLOAD, text)

    assert caught.value.message == message
    assert backend.seen == []


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (403, session.REQUEST_REFUSED),
        (404, session.ITEM_GONE),
        (409, session.REQUEST_PENDING),
        (422, session.TEXT_REFUSED),
        (500, session.REQUEST_FAILED),
    ],
)
def test_request_item_failures(status: int, message: str) -> None:
    with (
        client_for(replying(status, error_body("problem")), token="t") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.request_item(client, ITEM, GrantAction.DOWNLOAD, "Reason.")

    assert caught.value.message == message
    assert not caught.value.session_ended
    assert BACKEND not in caught.value.message


def test_request_calls_end_a_refused_session() -> None:
    with (
        client_for(replying(401, error_body("unauthenticated")), token="old") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.case_requests(client, "TEST-0001", "mine")

    assert caught.value.session_ended
    assert caught.value.message == session.SESSION_ENDED


def test_request_calls_with_the_backend_down() -> None:
    with client_for(unreachable(), token="t") as client, pytest.raises(FrontendError) as caught:
        session.case_requests(client, "TEST-0001", "waiting")

    assert caught.value.message == session.BACKEND_DOWN


def test_case_requests_asks_for_one_list() -> None:
    backend = Recorder(200, {"requests": [request_body()]})

    with backend.client() as client:
        lists = session.case_requests(client, "TEST-0001", "waiting")

    assert [request.request_id for request in lists] == ["req-0001"]
    assert backend.seen[-1].url.params["view"] == "waiting"


@pytest.mark.parametrize(
    ("status", "message"), [(403, session.REQUESTS_REFUSED), (500, session.REQUESTS_FAILED)]
)
def test_case_requests_failures(status: int, message: str) -> None:
    with (
        client_for(replying(status, error_body("problem")), token="t") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.case_requests(client, "TEST-0001", "mine")

    assert caught.value.message == message


def test_an_approval_without_a_note_sends_none() -> None:
    backend = Recorder(200, {"request": request_body("approved", "apr-0001"), "approval": None})

    with backend.client() as client:
        decided = session.decide_request(client, REQUEST, approve=True, note="   ")

    assert decided.status == "approved"
    assert backend.seen[-1].url.path == "/api/v1/cases/TEST-0001/requests/req-0001/decision"
    assert backend.sent() == {"decision": "approve", "note": None}


def test_a_refusal_sends_its_reason() -> None:
    backend = Recorder(200, {"request": request_body("refused"), "approval": None})

    with backend.client() as client:
        session.decide_request(client, REQUEST, approve=False, note=" Wrong version. ")

    assert backend.sent() == {"decision": "refuse", "note": "Wrong version."}


def test_a_refusal_needs_a_reason() -> None:
    backend = Recorder(200, {})

    with backend.client() as client, pytest.raises(FrontendError) as caught:
        session.decide_request(client, REQUEST, approve=False, note=" ")

    assert caught.value.message == session.REFUSAL_NEEDS_REASON
    assert backend.seen == []


def test_an_approval_note_has_the_same_limit() -> None:
    backend = Recorder(200, {})

    with backend.client() as client, pytest.raises(FrontendError) as caught:
        session.decide_request(
            client, REQUEST, approve=True, note="x" * (REQUEST_NOTE_MAX_LENGTH + 1)
        )

    assert caught.value.message == session.TEXT_TOO_LONG
    assert backend.seen == []


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (403, session.DECISION_REFUSED),
        (404, session.DECISION_CONFLICT),
        (409, session.DECISION_CONFLICT),
        (500, session.DECISION_FAILED),
    ],
)
def test_decision_failures(status: int, message: str) -> None:
    with (
        client_for(replying(status, error_body("problem")), token="t") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.decide_request(client, REQUEST, approve=True, note="")

    assert caught.value.message == message


def test_withdraw_approval_sends_the_reason_for_the_grant() -> None:
    backend = Recorder(200, request_body("revoked", "apr-0001"))

    with backend.client() as client:
        withdrawn = session.withdraw_approval(client, APPROVED, "Wrong version.")

    assert withdrawn.status == "revoked"
    assert backend.seen[-1].url.path == "/api/v1/cases/TEST-0001/approvals/apr-0001/revocation"
    assert backend.sent() == {"reason": "Wrong version."}


def test_withdrawal_needs_a_reason_and_a_grant() -> None:
    backend = Recorder(200, {})

    with backend.client() as client:
        with pytest.raises(FrontendError) as caught:
            session.withdraw_approval(client, APPROVED, "")
        assert caught.value.message == session.WITHDRAWAL_NEEDS_REASON
        with pytest.raises(FrontendError) as caught:
            session.withdraw_approval(client, REQUEST, "Reason.")
        assert caught.value.message == session.WITHDRAWAL_CONFLICT

    assert backend.seen == []


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (403, session.WITHDRAWAL_REFUSED),
        (409, session.WITHDRAWAL_CONFLICT),
        (500, session.WITHDRAWAL_FAILED),
    ],
)
def test_withdrawal_failures(status: int, message: str) -> None:
    with (
        client_for(replying(status, error_body("problem")), token="t") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.withdraw_approval(client, APPROVED, "Reason.")

    assert caught.value.message == message


# ---------------------------------------------------------------------------
# Working-copy download
# ---------------------------------------------------------------------------

COPY = b"working copy bytes"
COPY_SHA256 = hashlib.sha256(COPY).hexdigest()
DOWNLOAD_PATH = "/api/v1/cases/TEST-0001/items/item-0000000000a1/versions/2/download"


def download_request(status: str = "approved", action: str = "download") -> ItemRequestView:
    approval = "apr-0001" if status in {"approved", "revoked"} else None
    return ItemRequestView.model_validate({**request_body(status, approval), "action": action})


def releasing(body: bytes = COPY, sha256: str = COPY_SHA256) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == DOWNLOAD_PATH
        assert json.loads(request.content) == {"approval_id": "apr-0001"}
        return httpx.Response(
            200,
            content=body,
            headers={RELEASE_ID_HEADER: "rel-0001", CONTENT_SHA256_HEADER: sha256},
        )

    return httpx.MockTransport(handler)


@pytest.fixture
def temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the temporary folders download_copy makes at an empty folder."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return tmp_path


def test_a_download_returns_the_checked_copy_and_leaves_nothing_on_disk(temp_root: Path) -> None:
    with client_for(releasing()) as client:
        copy = session.download_copy(client, download_request(), len(COPY))

    assert copy == session.ReleasedCopy(COPY, "rel-0001", COPY_SHA256)
    assert list(temp_root.iterdir()) == []


def test_a_copy_that_does_not_match_is_not_returned(temp_root: Path) -> None:
    with client_for(releasing(sha256="0" * 64)) as client, pytest.raises(FrontendError) as caught:
        session.download_copy(client, download_request(), len(COPY))

    assert caught.value.message == session.DOWNLOAD_FAILED
    assert list(temp_root.iterdir()) == []


@pytest.mark.parametrize(
    ("request_", "size", "message"),
    [
        (download_request("pending"), 10, session.DOWNLOAD_NOT_APPROVED),
        (download_request("revoked"), 10, session.DOWNLOAD_NOT_APPROVED),
        (download_request(action="export"), 10, session.DOWNLOAD_NOT_APPROVED),
        (download_request(), None, session.DOWNLOAD_SIZE_UNKNOWN),
        (download_request(), session.DOWNLOAD_MAX_BYTES + 1, session.DOWNLOAD_TOO_LARGE),
    ],
)
def test_nothing_is_released_that_the_browser_cannot_take(
    request_: ItemRequestView, size: int | None, message: str
) -> None:
    backend = Recorder(200, {})

    with backend.client() as client, pytest.raises(FrontendError) as caught:
        session.download_copy(client, request_, size)

    assert caught.value.message == message
    assert backend.seen == []


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (403, session.DOWNLOAD_REFUSED),
        (404, session.DOWNLOAD_GONE),
        (409, session.DOWNLOAD_REFUSED),
        (500, session.DOWNLOAD_FAILED),
    ],
)
def test_download_failures(temp_root: Path, status: int, message: str) -> None:
    with (
        client_for(replying(status, error_body("refused"))) as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.download_copy(client, download_request(), len(COPY))

    assert caught.value.message == message
    assert not caught.value.session_ended
    assert BACKEND not in caught.value.message
    assert list(temp_root.iterdir()) == []


def test_an_expired_session_ends_a_download(temp_root: Path) -> None:
    with (
        client_for(replying(401, error_body("unauthenticated"))) as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.download_copy(client, download_request(), len(COPY))

    assert caught.value.session_ended


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


def export_request(status: str, action: str, approval_id: str | None) -> dict[str, object]:
    return {**request_body(status, approval_id), "action": action}


def signed_checkpoint() -> Checkpoint:
    key = generate_signing_key("checkpoint-test", KeyRole.CHECKPOINT)
    record = Checkpoint(
        case_id="TEST-0001",
        issuer="test-investigator",
        issue_time="2026-12-07T12:00:00Z",
        entry_number=4,
        entry_hash="ab" * 32,
        signer_key_id=key.key_id,
    )
    return codec.sign(record, key)


EXPORT_APPROVED = ItemRequestView.model_validate(export_request("approved", "export", "apr-0009"))
LAB_B = RecipientSummary(recipient_id="lab-b", name="Lab B", full_log_allowed=True)


def test_only_approved_exports_with_a_grant_are_offered() -> None:
    mine = [
        export_request("approved", "export", "apr-0009"),
        export_request("approved", "download", "apr-0001"),
        export_request("pending", "export", None),
        export_request("revoked", "export", "apr-0002"),
    ]
    backend = Recorder(200, {"requests": mine})

    with backend.client() as client:
        offered = session.export_approvals(client, "TEST-0001")

    assert [request.approval_id for request in offered] == ["apr-0009"]
    assert backend.seen[0].url.params["view"] == "mine"


def test_recipients_are_sorted_by_name() -> None:
    teams = [
        {"recipient_id": "lab-z", "name": "zeta lab", "full_log_allowed": True},
        {"recipient_id": "lab-a", "name": "Alpha lab", "full_log_allowed": False},
    ]
    with client_for(replying(200, {"recipients": teams}), token="t") as client:
        recipients = session.case_recipients(client, "TEST-0001")

    assert [team.recipient_id for team in recipients] == ["lab-a", "lab-z"]


def test_export_sends_each_item_with_its_grant() -> None:
    reply = {
        "transfer_id": "trf-0001",
        "case_id": "TEST-0001",
        "recipient_id": "lab-b",
        "export_actor": "test-investigator",
        "zip_sha256": "cd" * 32,
        "zip_length": 1,
        "member_count": 1,
        "export_entry": 4,
        "handoff_location": "handoff/lab-b/trf-0001.zip",
        "checkpoint": json.loads(codec.canonicalize(signed_checkpoint())),
    }
    backend = Recorder(201, reply)

    with backend.client() as client:
        result = session.export_items(client, "TEST-0001", LAB_B, [EXPORT_APPROVED])

    assert result.transfer_id == "trf-0001"
    assert backend.sent() == {
        "recipient_id": "lab-b",
        "items": [{"item_id": "item-0000000000a1", "version": 2, "approval_id": "apr-0009"}],
    }


@pytest.mark.parametrize(
    ("recipient", "approvals", "message"),
    [
        (LAB_B, [], session.EXPORT_NEEDS_ITEMS),
        (None, [EXPORT_APPROVED], session.EXPORT_NEEDS_RECIPIENT),
        (LAB_B, [EXPORT_APPROVED] * (MAX_EXPORT_ITEMS + 1), session.EXPORT_TOO_MANY),
    ],
)
def test_export_checks_its_choices_before_sending(
    recipient: RecipientSummary | None, approvals: list[ItemRequestView], message: str
) -> None:
    backend = Recorder(201, {})

    with backend.client() as client, pytest.raises(FrontendError) as caught:
        session.export_items(client, "TEST-0001", recipient, approvals)

    assert caught.value.message == message
    assert backend.seen == []


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (403, session.EXPORT_REFUSED),
        (404, session.EXPORT_GONE),
        (409, session.EXPORT_CONFLICT),
        (422, session.EXPORT_INVALID),
        (507, session.EXPORT_FAILED),
    ],
)
def test_export_failures(status: int, message: str) -> None:
    with (
        client_for(replying(status, error_body("problem")), token="t") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.export_items(client, "TEST-0001", LAB_B, [EXPORT_APPROVED])

    assert caught.value.message == message
    assert BACKEND not in caught.value.message


# ---------------------------------------------------------------------------
# Upload token and registration
# ---------------------------------------------------------------------------

DECLARED = "ab" * 32


def test_upload_token_returns_the_upload_only_token() -> None:
    reply = {
        "token": "test-upload-token",
        "case_id": "TEST-0001",
        "expires_at": "2026-12-07T10:00:00Z",
        "idle_seconds": 600,
    }
    with client_for(replying(201, reply), token="test-token") as client:
        assert session.upload_token(client, "TEST-0001").token == "test-upload-token"


@pytest.mark.parametrize(
    ("status", "message"),
    [(403, session.UPLOAD_REFUSED), (500, session.UPLOAD_NOT_READY)],
)
def test_upload_token_failures(status: int, message: str) -> None:
    with (
        client_for(replying(status, error_body("x")), token="test-token") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.upload_token(client, "TEST-0001")
    assert caught.value.message == message
    assert not caught.value.session_ended


@pytest.mark.parametrize(
    ("text", "expected"),
    [("", None), ("   ", None), (DECLARED, DECLARED), (f" {DECLARED.upper()} ", DECLARED)],
)
def test_declared_sha256_is_optional_and_lower_case(text: str, expected: str | None) -> None:
    assert session.declared_sha256(text) == expected


@pytest.mark.parametrize("text", ["abc", "g" * 64, DECLARED + "0", "ab " * 21 + "a"])
def test_a_malformed_sha256_is_refused(text: str) -> None:
    with pytest.raises(FrontendError) as caught:
        session.declared_sha256(text)
    assert caught.value.message == session.SHA256_MALFORMED


def test_register_upload_needs_a_finished_upload() -> None:
    with client_for(unreachable()) as client, pytest.raises(FrontendError) as caught:
        session.register_upload(client, "TEST-0001", None, "")
    assert caught.value.message == session.REGISTER_NEEDS_UPLOAD


def test_register_upload_counts_detail_bytes_before_sending() -> None:
    # Two bytes each in UTF-8, so 2,049 of them pass the 4,096-byte limit.
    text = chr(0x0639) * 2049
    with client_for(unreachable()) as client, pytest.raises(FrontendError) as caught:
        session.register_upload(client, "TEST-0001", "u" * 32, text)
    assert caught.value.message == session.DETAILS_TOO_LONG


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (403, session.REGISTER_REFUSED),
        (404, session.REGISTER_GONE),
        (409, session.REGISTER_CONFLICT),
        (422, session.REGISTER_MISMATCH),
        (500, session.REGISTER_FAILED),
    ],
)
def test_register_upload_failures(status: int, message: str) -> None:
    with (
        client_for(replying(status, error_body("x")), token="test-token") as client,
        pytest.raises(FrontendError) as caught,
    ):
        session.register_upload(client, "TEST-0001", "u" * 32, "Details.")
    assert caught.value.message == message
    assert BACKEND not in caught.value.message
