"""Runs the Streamlit app against a fake backend: sign-in, cases, evidence and requests.

Streamlit's AppTest runs app.py in this process. Every EvisealClient the app
opens is pointed at FakeBackend through a mock transport, so no server or
network is needed.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, UI kit AGENTS.md sections 3 to 5
"""

import hashlib
import json
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from eviseal.client import api_client
from eviseal.contracts.api import CONTENT_SHA256_HEADER, RELEASE_ID_HEADER
from eviseal.core import codec
from eviseal.core.custody import CustodyEvent, append, entry_hash
from eviseal.core.keys import KeyRole, generate_signing_key
from eviseal.core.records import (
    Checkpoint,
    Coverage,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    IntakeCertificate,
)
from eviseal.frontend import app as app_module
from eviseal.frontend import session, ui

APP = Path(api_client.__file__).parents[1] / "frontend" / "app.py"
TOKEN = "test-token-never-shown"
PASSWORD = "test-password"
HOSTILE_TITLE = '<b>Escaping check</b> & "quotes"'
DIGEST = "ca7cfcff" + "0" * 48 + "c7152e37"
COPY = b"working copy of phone.img"
COPY_SHA256 = hashlib.sha256(COPY).hexdigest()


def item(
    item_id: str, file_name: str, size: int = 4096, coverage: str = "opaque"
) -> dict[str, object]:
    return {
        "case_id": "TEST-0001",
        "item_id": item_id,
        "version": 1,
        "file_name": file_name,
        "size": size,
        "sha256": DIGEST,
        "officer": "test-officer",
        "intake_time": "2026-12-07T09:30:00Z",
        "coverage": coverage,
        "acquisition_details": None,
    }


class FakeBackend:
    """Answers the few routes the sign-in and case screens use."""

    def __init__(self) -> None:
        self.roles: dict[str, list[str]] = {"TEST-0001": ["investigator"]}
        self.titles: dict[str, str] = {"TEST-0001": "Pilot test case"}
        self.items: list[dict[str, object]] = []
        self.items_status = 200
        self.session_valid = True
        self.down = False
        self.requests: list[tuple[str, str]] = []
        # Request lists by view, the status each request route answers with,
        # and the JSON bodies the app sent, by path.
        self.request_lists: dict[str, list[dict[str, object]]] = {
            "mine": [],
            "waiting": [],
            "decided": [],
        }
        self.request_status = 200
        self.bodies: dict[str, dict[str, object]] = {}
        self.recipients: list[dict[str, object]] = []
        self.export_status = 201
        self.log: list[CustodyEntry] = []
        self.chain_check: dict[str, object] | None = None
        self.checkpoint_status = 201
        self.upload_token_status = 201
        self.register_status = 201
        self.item_status = 200
        self.download_status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, request.url.path))
        if self.down:
            raise httpx.ConnectError("Connection refused", request=request)
        path = request.url.path
        if path == "/health":
            return httpx.Response(
                200, json={"status": "ok", "version": "0.1.0", "api_version": "v1"}
            )
        if path == "/api/v1/sessions":
            body = json.loads(request.content)
            if body["password"] != PASSWORD:
                return unauthenticated()
            user = {"username": body["username"], "display_name": "Test User", "is_admin": False}
            return httpx.Response(
                201, json={"token": TOKEN, "expires_at": "2026-12-06T20:00:00Z", "user": user}
            )
        if request.headers.get("Authorization") != f"Bearer {TOKEN}" or not self.session_valid:
            return unauthenticated()
        if path == "/api/v1/sessions/current":
            return httpx.Response(204)
        if path == "/api/v1/cases":
            cases = [
                {"case_id": case_id, "title": self.titles[case_id], "roles": roles}
                for case_id, roles in self.roles.items()
            ]
            return httpx.Response(200, json={"cases": cases})
        if path == "/api/v1/cases/TEST-0001/items" and request.method == "POST":
            self.bodies[path] = json.loads(request.content)
            if self.register_status != 201:
                return httpx.Response(self.register_status, json={"error": "x", "message": "No."})
            return httpx.Response(201, json=intake_reply())
        if path.endswith("/download"):
            self.bodies[path] = json.loads(request.content)
            if self.download_status != 200:
                return httpx.Response(self.download_status, json={"error": "x", "message": "No."})
            headers = {RELEASE_ID_HEADER: "rel-0001", CONTENT_SHA256_HEADER: COPY_SHA256}
            return httpx.Response(200, content=COPY, headers=headers)
        if path.startswith("/api/v1/cases/TEST-0001/items/") and "/versions/" in path:
            if self.item_status != 200:
                return httpx.Response(self.item_status, json={"error": "x", "message": "No."})
            return httpx.Response(200, json=intake_reply())
        if path == "/api/v1/cases/TEST-0001/items":
            if self.items_status != 200:
                return httpx.Response(
                    self.items_status, json={"error": "forbidden", "message": "No."}
                )
            return httpx.Response(200, json={"items": self.items})
        if path.startswith("/api/v1/cases/TEST-0001/"):
            return self.request_route(request, path)
        return httpx.Response(404, json={"error": "not_found", "message": "Not found."})

    def request_route(self, request: httpx.Request, path: str) -> httpx.Response:
        """Answer the request, decision, revocation, recipient and export routes."""
        if path.endswith("/custody"):
            return httpx.Response(200, json=self.custody_reply())
        if path.endswith("/upload-tokens"):
            if self.upload_token_status != 201:
                return httpx.Response(
                    self.upload_token_status, json={"error": "x", "message": "No."}
                )
            reply = {
                "token": UPLOAD_TOKEN,
                "case_id": "TEST-0001",
                "expires_at": "2026-12-07T10:00:00Z",
                "idle_seconds": 600,
            }
            return httpx.Response(201, json=reply)
        if path.endswith("/checkpoints"):
            if self.checkpoint_status != 201:
                return httpx.Response(self.checkpoint_status, json={"error": "x", "message": "No."})
            return httpx.Response(201, json=json.loads(codec.canonicalize(CHECKPOINT)))
        if path.endswith("/recipients"):
            return httpx.Response(200, json={"recipients": self.recipients})
        if path.endswith("/exports"):
            self.bodies[path] = json.loads(request.content)
            if self.export_status != 201:
                return httpx.Response(self.export_status, json={"error": "x", "message": "No."})
            return httpx.Response(201, json=export_reply())
        if self.request_status != 200:
            return httpx.Response(self.request_status, json={"error": "x", "message": "No."})
        if request.method == "GET":
            view = request.url.params["view"]
            return httpx.Response(200, json={"requests": self.request_lists[view]})
        body = json.loads(request.content)
        self.bodies[path] = body
        if path.endswith("/requests"):
            return httpx.Response(201, json=item_request(reason=body["reason"]))
        if path.endswith("/decision"):
            status = "approved" if body["decision"] == "approve" else "refused"
            return httpx.Response(200, json={"request": item_request(status), "approval": None})
        return httpx.Response(200, json=item_request("revoked", approval_id="apr-0001"))

    def custody_reply(self) -> dict[str, object]:
        return {
            "case_id": "TEST-0001",
            "entries": [
                {"entry": json.loads(codec.canonicalize(entry)), "entry_hash": entry_hash(entry)}
                for entry in self.log
            ],
            "latest_checkpoint": None,
            "chain_check": self.chain_check,
        }


def item_request(
    status: str = "pending",
    *,
    action: str = "download",
    request_id: str = "req-0001",
    requester: str = "test-investigator",
    reason: str = "Check the file list.",
    approval_id: str | None = None,
) -> dict[str, object]:
    return {
        "request_id": request_id,
        "case_id": "TEST-0001",
        "item_id": "item-0000000000a1",
        "version": 1,
        "action": action,
        "reason": reason,
        "requester": requester,
        "requested_at": "2026-12-07T10:00:00Z",
        "status": status,
        "decided_by": None if status == "pending" else "test-lead",
        "decided_at": None if status == "pending" else "2026-12-07T11:00:00Z",
        "decision_note": None,
        "approval_id": approval_id,
        "revoked_by": None,
        "revoked_at": None,
        "revocation_reason": None,
    }


CHECKPOINT_KEY = generate_signing_key("checkpoint-test", KeyRole.CHECKPOINT)
CHECKPOINT = codec.sign(
    Checkpoint(
        case_id="TEST-0001",
        issuer="test-investigator",
        issue_time="2026-12-07T12:00:00Z",
        entry_number=9,
        entry_hash="ab" * 32,
        signer_key_id=CHECKPOINT_KEY.key_id,
    ),
    CHECKPOINT_KEY,
)


def export_reply() -> dict[str, object]:
    return {
        "transfer_id": "trf-0001",
        "case_id": "TEST-0001",
        "recipient_id": "lab-b",
        "export_actor": "test-user",
        "zip_sha256": "cd" * 32,
        "zip_length": 20480,
        "member_count": 7,
        "export_entry": 9,
        "handoff_location": "handoff/lab-b/trf-0001.zip",
        "checkpoint": json.loads(codec.canonicalize(CHECKPOINT)),
    }


def recipient(recipient_id: str, name: str, *, full_log: bool = True) -> dict[str, object]:
    return {"recipient_id": recipient_id, "name": name, "full_log_allowed": full_log}


UPLOAD_TOKEN = "test-upload-token"
UPLOAD_ID = "u" * 32
INTAKE_KEY = generate_signing_key("system-intake-test", KeyRole.SYSTEM)
CERTIFICATE = codec.sign(
    IntakeCertificate(
        case_id="TEST-0001",
        item_id="item-0000000000b2",
        version=1,
        file_name="seized-disk.dd",
        size=4096,
        sha256=DIGEST,
        intake_time="2026-12-07T09:30:00Z",
        officer="test-user",
        coverage=Coverage.OPAQUE,
        profile=None,
        leaf_count=None,
        merkle_root=None,
        signer_key_id=INTAKE_KEY.key_id,
    ),
    INTAKE_KEY,
)


def intake_reply() -> dict[str, object]:
    registered = item("item-0000000000b2", "seized-disk.dd")
    registered["officer"] = "test-user"
    return {"item": registered, "certificate": json.loads(codec.canonicalize(CERTIFICATE))}


def unauthenticated() -> httpx.Response:
    return httpx.Response(401, json={"error": "unauthenticated", "message": "Sign in."})


@pytest.fixture
def backend(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeBackend]:
    fake = FakeBackend()
    original = api_client.EvisealClient.__init__

    def connect_to_fake(self: api_client.EvisealClient, base_url: str, **kwargs: object) -> None:
        kwargs["transport"] = httpx.MockTransport(fake)
        original(self, base_url, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(api_client.EvisealClient, "__init__", connect_to_fake)
    yield fake


def start() -> AppTest:
    return AppTest.from_file(str(APP), default_timeout=10).run()


def html(app: AppTest) -> str:
    """All HTML the app drew, sidebar included, as one string."""
    return "\n".join(element.proto.body for element in app.get("html"))


def visible_text(app: AppTest) -> str:
    """Everything drawn: HTML, labels and button text."""
    labels = [button.label for button in app.button] + [box.label for box in app.text_input]
    return html(app) + "\n" + "\n".join(labels)


def sign_in(app: AppTest, username: str = "test-user", password: str = PASSWORD) -> AppTest:
    app.text_input[0].input(username)
    app.text_input[1].input(password)
    app.button[0].click()
    return app.run()


def sidebar_labels(app: AppTest) -> list[str]:
    return [button.label for button in app.sidebar.button]


# ---------------------------------------------------------------------------
# Signed out
# ---------------------------------------------------------------------------


def test_sign_in_screen(backend: FakeBackend) -> None:
    app = start()

    assert not app.exception
    page = html(app)
    assert '<h1 class="es-h1">Sign in</h1>' in page
    assert "Use the account your case administrator gave you." in page
    assert "Connected to the eviSeal backend, version 0.1.0" in page
    assert [box.label for box in app.text_input] == ["Username", "Password"]
    assert app.text_input[1].proto.type == app.text_input[1].proto.PASSWORD
    assert sidebar_labels(app) == []


def test_sign_in_screen_with_the_backend_down(backend: FakeBackend) -> None:
    backend.down = True

    app = start()

    assert not app.exception
    assert session.BACKEND_DOWN in html(app)


def test_a_wrong_password_shows_the_kit_message(backend: FakeBackend) -> None:
    app = sign_in(start(), password="wrong")

    assert not app.exception
    assert "That username and password don&#x27;t match." in html(app)
    assert "token" not in app.session_state


def test_empty_fields_are_not_sent(backend: FakeBackend) -> None:
    app = sign_in(start(), username="", password="")

    assert session.MISSING_CREDENTIALS in html(app)
    assert ("POST", "/api/v1/sessions") not in backend.requests


# ---------------------------------------------------------------------------
# Signed in
# ---------------------------------------------------------------------------


def test_signing_in_shows_the_cases_assigned(backend: FakeBackend) -> None:
    app = sign_in(start())

    assert not app.exception
    page = html(app)
    assert '<h1 class="es-h1">Cases</h1>' in page
    assert "Pilot test case" in page
    assert '<span class="es-badge es-badge--plain">Investigator</span>' in page
    assert [button.label for button in app.main.button] == ["Open case"]
    # Before a case is open the sidebar has only Cases and Sign out.
    assert sidebar_labels(app) == ["Cases", "Sign out"]


def test_the_token_never_reaches_the_page(backend: FakeBackend) -> None:
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()

    assert app.session_state["token"] == TOKEN
    assert TOKEN not in visible_text(app)


def test_case_titles_are_escaped(backend: FakeBackend) -> None:
    backend.titles["TEST-0001"] = HOSTILE_TITLE

    app = sign_in(start())

    assert "<b>Escaping check</b>" not in html(app)
    assert "&lt;b&gt;Escaping check&lt;/b&gt; &amp; &quot;quotes&quot;" in html(app)


def test_no_cases_says_who_to_ask(backend: FakeBackend) -> None:
    backend.roles.clear()

    app = sign_in(start())

    assert "No cases are assigned to you yet." in html(app)
    assert list(app.main.button) == []


def test_opening_a_case_adds_its_screens(backend: FakeBackend) -> None:
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()

    assert sidebar_labels(app) == [
        "Cases",
        "Evidence",
        "Requests",
        "Exports",
        "Custody log",
        "Sign out",
    ]
    page = html(app)
    assert '<div class="es-side-case"><span>Current case</span>' in page
    assert "Cases / Pilot test case / <strong>Evidence</strong>" in page
    assert '<h1 class="es-h1">Evidence</h1>' in page


def test_the_open_case_is_marked_current(backend: FakeBackend) -> None:
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()
    app.button(key="nav-cases").click()
    app = app.run()

    assert "Current case</span>" in html(app)
    assert [button.label for button in app.main.button] == ["Go to case"]


def test_a_seizing_officer_sees_no_requests_or_exports(backend: FakeBackend) -> None:
    backend.roles["TEST-0001"] = ["seizing_officer"]

    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()

    assert sidebar_labels(app) == ["Cases", "Evidence", "Custody log", "Sign out"]


def test_an_administrator_cannot_open_a_case(backend: FakeBackend) -> None:
    backend.roles["TEST-0001"] = ["admin"]

    app = sign_in(start())

    assert list(app.main.button) == []
    assert "no access to evidence" in html(app)


def test_a_case_taken_away_closes_it(backend: FakeBackend) -> None:
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()

    backend.roles.clear()
    app = app.run()

    assert "case_id" not in app.session_state
    assert sidebar_labels(app) == ["Cases", "Sign out"]


def test_moving_between_screens(backend: FakeBackend) -> None:
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()
    app.button(key="nav-custody-log").click()
    app = app.run()

    assert '<h1 class="es-h1">Custody log</h1>' in html(app)


# ---------------------------------------------------------------------------
# Leaving
# ---------------------------------------------------------------------------


def test_sign_out_ends_the_session_everywhere(backend: FakeBackend) -> None:
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()

    app.sidebar.button[-1].click()
    app = app.run()

    assert ("DELETE", "/api/v1/sessions/current") in backend.requests
    assert "token" not in app.session_state
    assert "case_id" not in app.session_state
    assert "You have signed out." in html(app)
    assert '<h1 class="es-h1">Sign in</h1>' in html(app)


def test_an_expired_session_returns_to_sign_in(backend: FakeBackend) -> None:
    app = sign_in(start())

    backend.session_valid = False
    app = app.run()

    assert not app.exception
    assert "token" not in app.session_state
    assert session.SESSION_ENDED in html(app)


def test_the_backend_going_down_keeps_the_session(backend: FakeBackend) -> None:
    app = sign_in(start())

    backend.down = True
    app = app.run()

    assert not app.exception
    assert app.session_state["token"] == TOKEN
    assert session.BACKEND_DOWN in html(app)
    assert "Try again" in [button.label for button in app.main.button]


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------


def open_evidence(backend: FakeBackend) -> AppTest:
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    return app.run()


def test_evidence_lists_the_case_items(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", "phone.img", 2 * 1024 * 1024)]

    app = open_evidence(backend)

    assert not app.exception
    page = html(app)
    assert "1 item in this case. Seeing an item here doesn&#x27;t let you open it." in page
    assert "Ask for a copy and the team lead decides." in page
    assert '<span class="es-cell-title">phone.img</span>' in page
    assert "item-0000000000a1 &middot; v1" in page
    assert "2 MiB" in page
    assert f'title="{DIGEST}"' in page
    assert "Not indexed" in page


def test_evidence_file_names_are_escaped(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", HOSTILE_TITLE)]

    page = html(open_evidence(backend))

    assert "<b>Escaping check</b>" not in page
    assert "&lt;b&gt;Escaping check&lt;/b&gt;" in page


def test_an_officer_is_not_told_to_ask_for_copies(backend: FakeBackend) -> None:
    backend.roles["TEST-0001"] = ["seizing_officer"]
    backend.items = [item("item-0000000000a1", "phone.img")]

    page = html(open_evidence(backend))

    assert "Seeing an item here doesn&#x27;t let you open it." in page
    assert "Ask for a copy" not in page


def test_an_empty_case_says_so(backend: FakeBackend) -> None:
    app = open_evidence(backend)

    assert "No evidence has been registered in this case yet." in html(app)
    assert [box.label for box in app.text_input] == []


def test_search_filters_by_name_id_and_hash(backend: FakeBackend) -> None:
    backend.items = [
        item("item-0000000000a1", "phone.img"),
        item("item-0000000000b2", "laptop.dd"),
    ]
    app = open_evidence(backend)

    app.text_input(key="evidence-search-TEST-0001").input("LAPTOP").run()
    assert "laptop.dd" in html(app)
    assert "phone.img" not in html(app)

    app.text_input(key="evidence-search-TEST-0001").input("a1").run()
    assert "phone.img" in html(app)
    assert "laptop.dd" not in html(app)

    app.text_input(key="evidence-search-TEST-0001").input("nothing").run()
    assert "No item matches your search." in html(app)


def test_a_refused_list_explains_and_keeps_the_session(backend: FakeBackend) -> None:
    backend.items_status = 403

    app = open_evidence(backend)

    assert not app.exception
    assert session.ITEMS_REFUSED.replace("'", "&#x27;") in html(app)
    assert app.session_state["token"] == TOKEN


# ---------------------------------------------------------------------------
# Evidence in Arabic (mockup evidence-ar.html)
# ---------------------------------------------------------------------------


def open_evidence_in_arabic(backend: FakeBackend) -> AppTest:
    app = open_evidence(backend)
    app.button(key="switch-language").click()
    return app.run()


def test_the_evidence_screen_switches_to_arabic_and_back(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", "phone.img", 2 * 1024 * 1024)]
    app = open_evidence(backend)
    assert app.button(key="switch-language").label == "العربية"

    app = open_evidence_in_arabic(backend)

    assert not app.exception
    page = html(app)
    assert '<div lang="ar" dir="rtl">' in page
    assert '<h1 class="es-h1">الأدلة</h1>' in page
    assert "في هذه القضية عنصر واحد." in page
    assert '<span class="es-cell-title es-mono">phone.img</span>' in page
    assert "2 MiB" in page
    assert app.text_input(key="evidence-search-TEST-0001").label == "بحث"
    assert app.button(key="switch-language").label == "English"
    # The sidebar stays in English.
    assert "Evidence" in sidebar_labels(app)

    app.button(key="switch-language").click()
    app = app.run()
    assert '<h1 class="es-h1">Evidence</h1>' in html(app)
    assert '<div lang="ar" dir="rtl">' not in html(app)


def test_search_works_the_same_in_arabic(backend: FakeBackend) -> None:
    backend.items = [
        item("item-0000000000a1", "phone.img"),
        item("item-0000000000b2", "laptop.dd"),
    ]
    app = open_evidence_in_arabic(backend)

    app.text_input(key="evidence-search-TEST-0001").input("LAPTOP").run()
    assert "laptop.dd" in html(app)
    assert "phone.img" not in html(app)

    app.text_input(key="evidence-search-TEST-0001").input("nothing").run()
    assert "لا يوجد عنصر يطابق بحثك." in html(app)


def test_an_empty_case_says_so_in_arabic(backend: FakeBackend) -> None:
    app = open_evidence_in_arabic(backend)

    assert "لم يُسجَّل أي دليل في هذه القضية بعد." in html(app)


def test_a_request_sent_in_arabic_is_the_same_request(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", "phone.img")]
    app = open_evidence_in_arabic(backend)

    assert app.radio[0].options == ["تنزيل نسخة", "تصدير إلى فريق آخر"]
    app.radio[0].set_value(GrantAction.EXPORT)
    app.text_area[0].input("Formal handoff to the receiving team.")
    app.button(key="send-request").click()
    app = app.run()

    assert not app.exception
    assert backend.bodies[REQUESTS_PATH] == {
        "item_id": "item-0000000000a1",
        "version": 1,
        "action": "export",
        "reason": "Formal handoff to the receiving team.",
    }
    assert "أُرسل الطلب." in html(app)


# ---------------------------------------------------------------------------
# Asking for a copy or an export (Evidence)
# ---------------------------------------------------------------------------

REQUESTS_PATH = "/api/v1/cases/TEST-0001/requests"


def test_the_request_form_is_for_investigators_and_leads(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", "phone.img")]

    app = open_evidence(backend)

    assert "Request a copy or an export" in html(app)
    [picker] = [box for box in app.selectbox if box.label == "Item version"]
    assert picker.options == ["phone.img (item-0000000000a1, v1)"]
    assert app.radio[0].options == ["Download a copy", "Export to another team"]

    backend.roles["TEST-0001"] = ["seizing_officer"]
    app = open_evidence(backend)
    assert "Request a copy or an export" not in html(app)
    assert [box.label for box in app.selectbox] == ["Open an item"]


def test_a_request_needs_a_reason(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", "phone.img")]
    app = open_evidence(backend)

    app.button(key="send-request").click()
    app = app.run()

    assert session.REQUEST_NEEDS_REASON in html(app)
    assert ("POST", REQUESTS_PATH) not in backend.requests


def test_sending_a_request(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", "phone.img")]
    app = open_evidence(backend)

    app.radio[0].set_value(GrantAction.EXPORT)
    app.text_area[0].input("Formal handoff to the receiving team.")
    app.button(key="send-request").click()
    app = app.run()

    assert not app.exception
    assert backend.bodies[REQUESTS_PATH] == {
        "item_id": "item-0000000000a1",
        "version": 1,
        "action": "export",
        "reason": "Formal handoff to the receiving team.",
    }
    page = html(app)
    assert "Request sent." in page
    assert "is waiting for a team lead." in page
    # The form starts again, empty.
    assert app.text_area[0].value == ""


def test_a_second_request_for_the_same_thing_is_explained(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", "phone.img")]
    app = open_evidence(backend)
    backend.request_status = 409

    app.text_area[0].input("Again.")
    app.button(key="send-request").click()
    app = app.run()

    assert "You already asked for this" in html(app)


# ---------------------------------------------------------------------------
# Requests screen
# ---------------------------------------------------------------------------


def open_requests(backend: FakeBackend, role: str = "leader") -> AppTest:
    backend.roles["TEST-0001"] = [role]
    backend.items = [item("item-0000000000a1", "phone.img")]
    app = open_evidence(backend)
    app.button(key="nav-requests").click()
    return app.run()


def test_an_investigator_sees_only_their_own_requests(backend: FakeBackend) -> None:
    backend.request_lists["mine"] = [item_request(requester="test-user", reason=HOSTILE_TITLE)]

    app = open_requests(backend, "investigator")

    assert not app.exception
    page = html(app)
    assert '<h1 class="es-h1">Requests</h1>' in page
    assert len(app.tabs) == 0
    assert "test-user (you)" in page
    assert '<span class="es-cell-title">phone.img</span>' in page
    assert "Download a copy" in page
    assert "Waiting for team lead" in page
    assert "<b>Escaping check</b>" not in page
    assert "&lt;b&gt;Escaping check&lt;/b&gt;" in page
    assert ("GET", REQUESTS_PATH) in backend.requests
    assert not [b for b in app.main.button if b.label in ("Approve", "Refuse")]


DOWNLOAD_PATH = "/api/v1/cases/TEST-0001/items/item-0000000000a1/versions/1/download"


def approved_download(backend: FakeBackend, size: int = len(COPY)) -> None:
    backend.request_lists["mine"] = [
        item_request("approved", requester="test-user", approval_id="apr-0001")
    ]
    backend.items = [item("item-0000000000a1", "phone.img", size)]


def open_requests_with(backend: FakeBackend) -> AppTest:
    """Open Requests as an investigator without resetting the items."""
    backend.roles["TEST-0001"] = ["investigator"]
    app = open_evidence(backend)
    app.button(key="nav-requests").click()
    return app.run()


def saved_copies(app: AppTest) -> list[Any]:
    return list(app.get("download_button"))


def test_an_approved_download_releases_only_on_click(
    backend: FakeBackend, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    approved_download(backend)
    app = open_requests_with(backend)

    assert ("POST", DOWNLOAD_PATH) not in backend.requests
    assert saved_copies(app) == []

    app.button(key="download-req-0001").click()
    app = app.run()

    assert not app.exception
    assert backend.bodies[DOWNLOAD_PATH] == {"approval_id": "apr-0001"}
    [save] = saved_copies(app)
    assert save.proto.label == "Save the copy"
    assert ui.COPY_READY in html(app)
    _, approval, copy = app.session_state[app_module.RELEASED_COPY]
    assert (approval, copy.data, copy.sha256) == ("apr-0001", COPY, COPY_SHA256)
    # The copy went from the temporary folder straight into memory.
    assert list(tmp_path.iterdir()) == []
    # Redrawing doesn't release it again.
    app = app.run()
    assert backend.requests.count(("POST", DOWNLOAD_PATH)) == 1


def test_leaving_requests_drops_the_released_copy(backend: FakeBackend) -> None:
    approved_download(backend)
    app = open_requests_with(backend)
    app.button(key="download-req-0001").click()
    app = app.run()

    app.button(key="nav-evidence").click()
    app = app.run()

    assert app_module.RELEASED_COPY not in app.session_state


def test_a_copy_over_the_cap_is_never_released(backend: FakeBackend) -> None:
    approved_download(backend, size=session.DOWNLOAD_MAX_BYTES + 1)

    app = open_requests_with(backend)

    assert app.button(key="download-req-0001").disabled
    assert ui.COPY_TOO_LARGE in html(app)
    assert ("POST", DOWNLOAD_PATH) not in backend.requests


def test_a_refused_download_says_nothing_was_released(backend: FakeBackend) -> None:
    approved_download(backend)
    backend.download_status = 403
    app = open_requests_with(backend)

    app.button(key="download-req-0001").click()
    app = app.run()

    assert not app.exception
    assert "nothing was released" in html(app)
    assert saved_copies(app) == []
    assert app.session_state["token"] == TOKEN


def test_only_an_approved_download_gets_the_button(backend: FakeBackend) -> None:
    backend.request_lists["mine"] = [
        item_request("pending", requester="test-user"),
        item_request(
            "approved",
            action="export",
            request_id="req-0002",
            requester="test-user",
            approval_id="apr-0002",
        ),
    ]
    backend.items = [item("item-0000000000a1", "phone.img")]

    app = open_requests_with(backend)

    assert not [button for button in app.button if button.label == "Download copy"]


def test_an_investigator_with_no_requests_is_told_where_to_ask(backend: FakeBackend) -> None:
    app = open_requests(backend, "investigator")

    assert "You haven&#x27;t asked for any copies or exports in this case." in html(app)


def test_a_team_lead_sees_three_lists(backend: FakeBackend) -> None:
    backend.request_lists["waiting"] = [
        item_request(),
        item_request(request_id="req-0002", requester="test-user"),
    ]

    app = open_requests(backend)

    assert not app.exception
    assert [tab.label for tab in app.tabs] == ["Waiting for you", "Decided", "Requests you made"]
    assert app.button(key="approve-req-0001").label == "Approve"
    assert app.button(key="refuse-req-0001").label == "Refuse"
    # The lead's own request has the kit's sentence in place of the buttons.
    assert "Another team lead has to." in html(app)
    keys = {button.key for button in app.button}
    assert "approve-req-0002" not in keys
    assert "refuse-req-0002" not in keys
    assert "No requests in this case have been decided yet." in html(app)


def test_approving_a_request(backend: FakeBackend) -> None:
    backend.request_lists["waiting"] = [item_request()]
    app = open_requests(backend)

    app.button(key="approve-req-0001").click()
    app = app.run()
    assert "<dt>Allows</dt><dd>One working copy of this version</dd>" in html(app)
    app.text_input(key="approve-note-req-0001").input("For the file list only.")
    app.button(key="approve-sign-req-0001").click()
    app = app.run()

    assert not app.exception
    path = f"{REQUESTS_PATH}/req-0001/decision"
    assert backend.bodies[path] == {"decision": "approve", "note": "For the file list only."}
    assert "Request approved." in html(app)


def test_refusing_needs_a_reason(backend: FakeBackend) -> None:
    backend.request_lists["waiting"] = [item_request()]
    app = open_requests(backend)

    app.button(key="refuse-req-0001").click()
    app = app.run()
    app.button(key="refuse-send-req-0001").click()
    app = app.run()
    assert session.REFUSAL_NEEDS_REASON in html(app)
    assert f"{REQUESTS_PATH}/req-0001/decision" not in backend.bodies

    app.text_area(key="refuse-reason-req-0001").input("Wrong version.")
    app.button(key="refuse-send-req-0001").click()
    app = app.run()

    assert backend.bodies[f"{REQUESTS_PATH}/req-0001/decision"] == {
        "decision": "refuse",
        "note": "Wrong version.",
    }
    assert "Request refused." in html(app)


def test_a_decision_someone_else_made_first(backend: FakeBackend) -> None:
    backend.request_lists["waiting"] = [item_request()]
    app = open_requests(backend)
    app.button(key="approve-req-0001").click()
    app = app.run()

    backend.request_status = 409
    app.button(key="approve-sign-req-0001").click()
    app = app.run()

    assert not app.exception
    assert "Someone else may have decided it" in html(app)


def test_withdrawing_an_approval(backend: FakeBackend) -> None:
    backend.request_lists["decided"] = [
        item_request("approved", approval_id="apr-0001"),
        item_request("refused", request_id="req-0002"),
    ]
    app = open_requests(backend)

    assert "Approved by test-lead" in html(app)
    assert "Refused by test-lead" in html(app)
    keys = {button.key for button in app.button}
    assert "withdraw-req-0001" in keys
    assert "withdraw-req-0002" not in keys

    app.button(key="withdraw-req-0001").click()
    app = app.run()
    app.text_area(key="withdraw-reason-req-0001").input("Sent to the wrong team.")
    app.button(key="withdraw-send-req-0001").click()
    app = app.run()

    assert not app.exception
    path = "/api/v1/cases/TEST-0001/approvals/apr-0001/revocation"
    assert backend.bodies[path] == {"reason": "Sent to the wrong team."}
    assert "Approval withdrawn." in html(app)


def test_a_refused_request_list_keeps_the_session(backend: FakeBackend) -> None:
    backend.roles["TEST-0001"] = ["leader"]
    app = open_evidence(backend)
    backend.request_status = 403
    app.button(key="nav-requests").click()
    app = app.run()

    assert not app.exception
    assert "You no longer have access to this case&#x27;s requests." in html(app)
    assert app.session_state["token"] == TOKEN


def test_an_expired_session_on_requests_returns_to_sign_in(backend: FakeBackend) -> None:
    app = open_requests(backend)
    backend.session_valid = False

    app.button(key="nav-evidence").click()
    app.button(key="nav-requests").click()
    app = app.run()

    assert "token" not in app.session_state
    assert session.SESSION_ENDED in html(app)


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


def open_exports(backend: FakeBackend) -> AppTest:
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()
    app.sidebar.button(key="nav-exports").click()
    return app.run()


def export_ready(backend: FakeBackend) -> None:
    backend.items = [item("item-0000000000a1", "dfr-15-ext.dd")]
    backend.request_lists["mine"] = [
        item_request("approved", action="export", approval_id="apr-0001"),
        item_request("approved", action="download", request_id="req-0002", approval_id="apr-0002"),
        item_request("pending", action="export", request_id="req-0003"),
    ]
    backend.recipients = [
        recipient("lab-b", "Lab B receiving team"),
        recipient("lab-c", "Lab C, items only", full_log=False),
    ]


def release_button(app: AppTest) -> object:
    return app.button(key="export-release-TEST-0001")


def test_no_export_approvals_says_how_to_get_one(backend: FakeBackend) -> None:
    backend.request_lists["mine"] = [item_request("approved", approval_id="apr-0002")]

    app = open_exports(backend)

    assert not app.exception
    assert "Export to another team" in html(app)
    assert "You have no export approvals in this case." in html(app)
    assert not app.multiselect


def test_only_approved_exports_can_be_chosen(backend: FakeBackend) -> None:
    export_ready(backend)

    app = open_exports(backend)

    assert app.multiselect[0].options == ["dfr-15-ext.dd (item-0000000000a1, v1)"]
    assert release_button(app).disabled
    assert "Choose at least one item to release." in html(app)


def test_a_team_that_may_not_read_the_full_log_blocks_release(backend: FakeBackend) -> None:
    export_ready(backend)
    app = open_exports(backend)

    app.multiselect[0].select(app.multiselect[0].options[0])
    app = app.run()
    app.selectbox[0].select_index(1)
    app = app.run()

    assert release_button(app).disabled
    assert "may not read the full case log" in html(app)
    assert "1 of 3 failed" in html(app)


def test_releasing_an_export_shows_the_zip_and_the_checkpoint(backend: FakeBackend) -> None:
    export_ready(backend)
    app = open_exports(backend)
    app.multiselect[0].select(app.multiselect[0].options[0])
    app = app.run()
    app.selectbox[0].select_index(0)
    app = app.run()
    assert not release_button(app).disabled
    assert "Approved by test-lead" in html(app)

    release_button(app).click()
    app = app.run()

    assert not app.exception
    assert backend.bodies["/api/v1/cases/TEST-0001/exports"] == {
        "recipient_id": "lab-b",
        "items": [{"item_id": "item-0000000000a1", "version": 1, "approval_id": "apr-0001"}],
    }
    page = html(app)
    assert "trf-0001" in page
    assert "Entry 9" in page
    assert "Send the checkpoint separately" in page
    assert app.get("download_button")
    assert TOKEN not in page

    app.button(key="export-again").click()
    app = app.run()
    assert app.multiselect[0].value == []


def test_a_refused_export_says_nothing_was_built(backend: FakeBackend) -> None:
    export_ready(backend)
    backend.export_status = 403
    app = open_exports(backend)
    app.multiselect[0].select(app.multiselect[0].options[0])
    app = app.run()
    app.selectbox[0].select_index(0)
    app = app.run()

    release_button(app).click()
    app = app.run()

    assert session.EXPORT_REFUSED in html(app)
    assert "trf-0001" not in html(app)


def test_no_receiving_team_says_who_to_ask(backend: FakeBackend) -> None:
    export_ready(backend)
    backend.recipients = []

    app = open_exports(backend)

    assert "No receiving team is named for this case yet." in html(app)
    assert release_button(app).disabled


# ---------------------------------------------------------------------------
# Custody log
# ---------------------------------------------------------------------------

SYSTEM_KEY = generate_signing_key("system-test", KeyRole.SYSTEM)
VERIFIED_CHAIN = {
    "check": "custody_chain",
    "status": "Verified",
    "reason": "ok",
    "message": "The chain holds.",
}


def sample_log() -> list[CustodyEntry]:
    events = [
        (CustodyAction.INTAKE, CustodyResult.SUCCESS, "test-officer", {"sha256": "ab" * 32}),
        (CustodyAction.REQUEST, CustodyResult.SUCCESS, "test-user", {"permitted_action": "export"}),
        (CustodyAction.APPROVE, CustodyResult.DENIED, "test-user", {"permitted_action": "export"}),
        (CustodyAction.EXPORT, CustodyResult.SUCCESS, "test-user", {"recipient": HOSTILE_TITLE}),
    ]
    log: list[CustodyEntry] = []
    for action, result, actor, details in events:
        event = CustodyEvent(
            case_id="TEST-0001",
            time="2026-12-07T09:30:00Z",
            actor=actor,
            action=action,
            result=result,
            item_id="item-0000000000a1",
            version=1,
            request_id=None,
            details=details,
        )
        log.append(append(log, event, SYSTEM_KEY))
    return log


def open_log(backend: FakeBackend, role: str = "investigator") -> AppTest:
    backend.roles["TEST-0001"] = [role]
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()
    app.sidebar.button(key="nav-custody-log").click()
    return app.run()


def test_the_log_lists_entries_newest_first(backend: FakeBackend) -> None:
    backend.log = sample_log()
    backend.chain_check = VERIFIED_CHAIN

    app = open_log(backend)

    assert not app.exception
    page = html(app)
    assert "Entries 1 to 4 link correctly" in page
    assert page.index("Exported to") < page.index("Registered evidence")
    assert "Tried to approve an export" in page
    assert "Asked for an export" in page
    assert "<b>Escaping check</b>" not in page
    assert "&lt;b&gt;Escaping check&lt;/b&gt;" in page
    assert "No checkpoint has been issued for this case yet." in page
    assert app.get("download_button")


def test_the_log_filters_by_result(backend: FakeBackend) -> None:
    backend.log = sample_log()
    app = open_log(backend)

    app.selectbox(key="log-result-TEST-0001").select("Refused")
    app = app.run()

    page = html(app)
    assert "Tried to approve an export" in page
    assert "Registered evidence" not in page


def test_a_broken_chain_is_shown(backend: FakeBackend) -> None:
    backend.log = sample_log()
    backend.chain_check = {**VERIFIED_CHAIN, "status": "Failed", "reason": "C2"}

    app = open_log(backend)

    assert "An entry is missing, changed or unsigned." in html(app)


def test_an_empty_log_says_so(backend: FakeBackend) -> None:
    app = open_log(backend)

    assert "The log has no entries yet." in html(app)
    assert not app.get("download_button")


def test_only_a_team_lead_can_issue_a_checkpoint(backend: FakeBackend) -> None:
    backend.log = sample_log()
    app = open_log(backend)
    assert "issue-checkpoint-TEST-0001" not in {button.key for button in app.button}

    app = open_log(backend, role="leader")
    app.button(key="issue-checkpoint-TEST-0001").click()
    app = app.run()

    assert not app.exception
    assert "Checkpoint issued at entry 9." in html(app)
    assert len(app.get("download_button")) == 2


def test_a_refused_checkpoint_says_nothing_was_signed(backend: FakeBackend) -> None:
    backend.log = sample_log()
    backend.checkpoint_status = 403
    app = open_log(backend, role="leader")

    app.button(key="issue-checkpoint-TEST-0001").click()
    app = app.run()

    assert session.CHECKPOINT_REFUSED in html(app)


# ---------------------------------------------------------------------------
# Register evidence
# ---------------------------------------------------------------------------


def open_register(backend: FakeBackend) -> AppTest:
    backend.roles["TEST-0001"] = ["seizing_officer"]
    app = sign_in(start())
    app.button(key="open-TEST-0001").click()
    app = app.run()
    app.button(key="open-register").click()
    return app.run()


def uploader_data(app: AppTest) -> dict[str, object]:
    """Return the data the app handed the browser's upload component."""
    [node] = [node for node in walk(app._tree) if node.type == "bidi_component"]
    return json.loads(node.proto.json)


def walk(node: object) -> Iterator[Any]:
    for child in getattr(node, "children", {}).values():
        yield child
        yield from walk(child)


def finish_upload(app: AppTest) -> AppTest:
    """Stand in for the browser reporting a finished upload."""
    app.session_state["upload-done"] = ("TEST-0001", 0, UPLOAD_ID, "seized-disk.dd", 4096)
    return app.run()


def test_only_a_seizing_officer_can_open_register(backend: FakeBackend) -> None:
    app = open_evidence(backend)
    assert not [button for button in app.button if button.key == "open-register"]

    app = open_register(backend)

    assert not app.exception
    assert "Register evidence" in visible_text(app)
    assert ("POST", "/api/v1/cases/TEST-0001/upload-tokens") in backend.requests


def test_the_component_gets_the_upload_token_never_the_session_token(
    backend: FakeBackend,
) -> None:
    app = open_register(backend)

    data = uploader_data(app)
    assert data["token"] == UPLOAD_TOKEN
    assert data["caseId"] == "TEST-0001"
    assert data["blocked"] == ""
    assert TOKEN not in json.dumps(data)
    assert TOKEN not in html(app)
    # Reruns reuse the token instead of asking for a new one each time.
    app.run()
    asked = [r for r in backend.requests if r[1].endswith("/upload-tokens")]
    assert len(asked) == 1


def test_register_waits_for_the_upload_and_says_why(backend: FakeBackend) -> None:
    app = open_register(backend)

    assert app.button(key="register").disabled
    assert "You can register once the upload finishes." in [c.value for c in app.caption]


def test_a_malformed_sha256_blocks_the_upload(backend: FakeBackend) -> None:
    app = open_register(backend)
    app.text_input(key="register-sha-TEST-0001-0").input("not-a-hash")
    app = app.run()

    data = uploader_data(app)
    assert data["blocked"] == session.SHA256_MALFORMED
    assert data["sha256"] == ""
    assert session.SHA256_MALFORMED in visible_text(app)


def test_a_declared_sha256_goes_to_the_upload_in_lower_case(backend: FakeBackend) -> None:
    app = open_register(backend)
    app.text_input(key="register-sha-TEST-0001-0").input(DIGEST.upper())
    app = app.run()

    assert uploader_data(app)["sha256"] == DIGEST


def test_a_refused_upload_token_blocks_the_upload(backend: FakeBackend) -> None:
    backend.upload_token_status = 403

    app = open_register(backend)

    assert not app.exception
    assert uploader_data(app)["blocked"] == session.UPLOAD_REFUSED


def test_registering_a_finished_upload(backend: FakeBackend) -> None:
    app = finish_upload(open_register(backend))
    assert "seized-disk.dd" in html(app)
    app.text_area(key="register-details-TEST-0001-0").input("Write blocker, test laptop.")
    app = app.run()

    app.button(key="register").click()
    app = app.run()

    assert not app.exception
    assert backend.bodies["/api/v1/cases/TEST-0001/items"] == {
        "upload_id": UPLOAD_ID,
        "acquisition_details": "Write blocker, test laptop.",
    }
    page = html(app)
    assert "item-0000000000b2" in page
    assert DIGEST in page
    [download] = app.get("download_button")
    assert download.proto.label == "Download intake certificate"
    # The next registration starts a fresh form and upload.
    assert app.session_state["register-round"] == 1
    assert "upload-done" not in app.session_state


def test_a_hash_mismatch_is_explained_and_nothing_is_kept(backend: FakeBackend) -> None:
    backend.register_status = 422
    app = finish_upload(open_register(backend))

    app.button(key="register").click()
    app = app.run()

    assert not app.exception
    assert session.REGISTER_MISMATCH in visible_text(app)
    assert "No." not in visible_text(app)
    assert "register-result" not in app.session_state


def test_an_expired_token_is_replaced(backend: FakeBackend) -> None:
    app = open_register(backend)
    # What the component's token_expired callback does.
    app.session_state["upload-token"] = None
    app = app.run()

    asked = [r for r in backend.requests if r[1].endswith("/upload-tokens")]
    assert len(asked) == 2
    assert uploader_data(app)["token"] == UPLOAD_TOKEN


@pytest.mark.parametrize(
    "reported",
    [
        {"upload_id": "../../etc", "file_name": "x", "size": 1},
        {"upload_id": UPLOAD_ID, "file_name": 5, "size": 1},
        {"upload_id": UPLOAD_ID, "file_name": "x", "size": -1},
        "not a dict",
        None,
    ],
)
def test_a_malformed_report_from_the_browser_is_ignored(reported: object) -> None:
    with patch.object(app_module.st, "session_state", {}):
        assert app_module.take_finished_upload("TEST-0001", 0, reported) is None


# ---------------------------------------------------------------------------
# Evidence item
# ---------------------------------------------------------------------------


def open_item_screen(
    backend: FakeBackend, role: str = "investigator", item_id: str = "item-0000000000b2"
) -> AppTest:
    backend.roles["TEST-0001"] = [role]
    backend.items = [item(item_id, "seized-disk.dd")]
    app = open_evidence(backend)
    app.button(key="open-item").click()
    return app.run()


def test_opening_an_item_shows_its_certificate(backend: FakeBackend) -> None:
    backend.log = sample_log()

    app = open_item_screen(backend)

    assert not app.exception
    assert ("GET", "/api/v1/cases/TEST-0001/items/item-0000000000b2/versions/1") in (
        backend.requests
    )
    page = html(app)
    assert "seized-disk.dd" in page
    assert "4,096 bytes (4 KiB)" in page
    assert DIGEST in page
    assert INTAKE_KEY.key_id in page
    assert 'es-badge--ok" title="Checked by the eviSeal server">Signature valid' in page
    [download] = app.get("download_button")
    assert download.proto.label == "Download certificate (JSON)"
    assert "Custody history" in page


@pytest.mark.parametrize(
    ("item_id", "shown"), [("item-0000000000a1", True), ("item-0000000000b2", False)]
)
def test_the_item_history_lists_only_this_item(
    backend: FakeBackend, item_id: str, shown: bool
) -> None:
    # Every entry in the sample log is for item-0000000000a1, version 1.
    backend.log = sample_log()
    app = open_item_screen(backend, item_id=item_id)

    page = html(app)
    history = page[page.index("Custody history") :]
    for entry in backend.log:
        assert (f'<span class="es-seq">{entry.entry_number}</span>' in history) == shown
    assert (ui.NO_ITEM_HISTORY in history) != shown


def test_a_seizing_officer_can_open_an_item_too(backend: FakeBackend) -> None:
    app = open_item_screen(backend, "seizing_officer")

    assert not app.exception
    assert "Intake certificate" in html(app)


def test_an_item_that_is_gone_says_so(backend: FakeBackend) -> None:
    backend.item_status = 404

    app = open_item_screen(backend)

    assert not app.exception
    assert session.ITEM_NOT_FOUND in visible_text(app)
    assert "No." not in visible_text(app)


def test_back_to_evidence(backend: FakeBackend) -> None:
    app = open_item_screen(backend)

    app.button(key="item-back").click()
    app = app.run()

    assert "Request a copy or an export" in html(app)
