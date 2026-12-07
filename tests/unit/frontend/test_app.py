"""Runs the Streamlit app against a fake backend: sign-in, cases, sidebar and sign-out.

Streamlit's AppTest runs app.py in this process. Every EvisealClient the app
opens is pointed at FakeBackend through a mock transport, so no server or
network is needed.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, UI kit AGENTS.md sections 3 to 5
"""

import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from eviseal.client import api_client
from eviseal.frontend import session

APP = Path(api_client.__file__).parents[1] / "frontend" / "app.py"
TOKEN = "test-token-never-shown"
PASSWORD = "test-password"
HOSTILE_TITLE = '<b>Escaping check</b> & "quotes"'
DIGEST = "ca7cfcff" + "0" * 48 + "c7152e37"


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
        if path == "/api/v1/cases/TEST-0001/items":
            if self.items_status != 200:
                return httpx.Response(
                    self.items_status, json={"error": "forbidden", "message": "No."}
                )
            return httpx.Response(200, json={"items": self.items})
        return httpx.Response(404, json={"error": "not_found", "message": "Not found."})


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
