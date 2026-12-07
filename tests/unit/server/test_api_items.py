"""Tests for the item endpoints: registering an upload and listing a case's items.

Owner: Adel Alrashdi (@adel14saad), task ADL-2
Design: A4 section 3.2 and view 08, docs/uploads.md, docs/architecture.md (HTTP API)
"""

import hashlib
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from eviseal.core import codec
from eviseal.core.clock import FixedClock
from eviseal.core.keys import KeyRole
from eviseal.core.records import IntakeCertificate
from eviseal.core.results import CheckStatus
from eviseal.server.api.app import create_app
from eviseal.server.config import Settings
from eviseal.server.db.session import Database
from eviseal.server.services import uploads
from eviseal.server.services.context import Actor, RequestContext
from eviseal.server.signing import server_key
from support.accounts import TEST_PASSWORD, CreateUser

CASE = "case-001"
ITEMS = f"/api/v1/cases/{CASE}/items"
CONTENT = b"synthetic evidence bytes\n" * 40


@pytest.fixture
def settings(server_settings: Settings) -> Settings:
    return server_settings.model_copy(update={"upload_free_space_margin_bytes": 0})


@pytest.fixture
def client(
    settings: Settings, database: Database, fixed_clock: FixedClock, case_with_team: str
) -> Iterator[TestClient]:
    app = create_app(settings, database=database, clock=fixed_clock)
    with TestClient(app) as test_client:
        yield test_client


def auth(client: TestClient, username: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/sessions", json={"username": username, "password": TEST_PASSWORD}
    )
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['token']}"}


def finished_upload(
    database: Database, settings: Settings, clock: FixedClock, content: bytes = CONTENT
) -> str:
    """An upload by officer.one with every byte sent."""
    ctx = RequestContext(actor=Actor(username="officer.one"), clock=clock)
    view = uploads.create_upload(
        database,
        ctx,
        settings,
        case_id=CASE,
        file_name="phone.img",
        length=len(content),
        declared_sha256=None,
    )
    writer = uploads.open_chunk(
        database, ctx, settings, view.upload_id, offset=0, content_length=len(content)
    )
    writer.write(content)
    writer.finish(database, clock, settings)
    return view.upload_id


def test_the_officer_registers_an_upload(
    client: TestClient, database: Database, settings: Settings, fixed_clock: FixedClock
) -> None:
    upload_id = finished_upload(database, settings, fixed_clock)

    response = client.post(
        ITEMS,
        headers=auth(client, "officer.one"),
        json={"upload_id": upload_id, "acquisition_details": "Seized at the scene."},
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["item"]["sha256"] == hashlib.sha256(CONTENT).hexdigest()
    assert body["item"]["size"] == len(CONTENT)
    assert body["item"]["file_name"] == "phone.img"
    assert body["item"]["coverage"] == "opaque"
    assert body["item"]["intake_time"] == body["certificate"]["intake_time"]
    assert body["item"]["acquisition_details"] == "Seized at the scene."
    certificate = IntakeCertificate.model_validate(body["certificate"])
    assert body["certificate"]["type"] == "eviseal.intake-certificate"
    key = server_key(settings, KeyRole.SYSTEM).verification_key()
    assert codec.verify(certificate, key).status == CheckStatus.VERIFIED
    assert certificate.item_id == body["item"]["item_id"]


def test_an_investigator_cannot_register(
    client: TestClient, database: Database, settings: Settings, fixed_clock: FixedClock
) -> None:
    upload_id = finished_upload(database, settings, fixed_clock)

    response = client.post(
        ITEMS, headers=auth(client, "investigator.one"), json={"upload_id": upload_id}
    )

    assert response.status_code == 403
    assert response.json()["error"] == "forbidden"


def test_a_mismatched_hash_is_refused(
    client: TestClient, database: Database, settings: Settings, fixed_clock: FixedClock
) -> None:
    ctx = RequestContext(actor=Actor(username="officer.one"), clock=fixed_clock)
    view = uploads.create_upload(
        database,
        ctx,
        settings,
        case_id=CASE,
        file_name="phone.img",
        length=4,
        declared_sha256="ab" * 32,
    )
    writer = uploads.open_chunk(database, ctx, settings, view.upload_id, offset=0, content_length=4)
    writer.write(b"data")
    writer.finish(database, fixed_clock, settings)

    response = client.post(
        ITEMS, headers=auth(client, "officer.one"), json={"upload_id": view.upload_id}
    )

    assert response.status_code == 422
    assert "SHA-256" in response.json()["message"]


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({}, id="missing"),
        pytest.param({"upload_id": "../../etc"}, id="bad-id"),
        pytest.param({"upload_id": "a" * 32, "acquisition_details": "x" * 4097}, id="long"),
        pytest.param({"upload_id": "a" * 32, "item_id": "chosen"}, id="extra-field"),
    ],
)
def test_malformed_bodies_are_refused(client: TestClient, body: dict[str, object]) -> None:
    response = client.post(ITEMS, headers=auth(client, "officer.one"), json=body)

    assert response.status_code == 422


def test_an_unknown_upload_is_not_found(client: TestClient) -> None:
    response = client.post(ITEMS, headers=auth(client, "officer.one"), json={"upload_id": "a" * 32})

    assert response.status_code == 404


def test_registering_needs_a_session(client: TestClient) -> None:
    assert client.post(ITEMS, json={"upload_id": "a" * 32}).status_code == 401
    assert client.get(ITEMS).status_code == 401


def test_the_team_lists_items(
    client: TestClient, database: Database, settings: Settings, fixed_clock: FixedClock
) -> None:
    upload_id = finished_upload(database, settings, fixed_clock)
    registered = client.post(
        ITEMS, headers=auth(client, "officer.one"), json={"upload_id": upload_id}
    ).json()

    response = client.get(ITEMS, headers=auth(client, "investigator.one"))

    assert response.status_code == 200
    assert response.json() == {"items": [registered["item"]]}


def test_an_outsider_cannot_list(client: TestClient, create_user: CreateUser) -> None:
    create_user("outsider.one")

    response = client.get(ITEMS, headers=auth(client, "outsider.one"))

    assert response.status_code == 403


def test_the_team_opens_one_item_version(
    client: TestClient, database: Database, settings: Settings, fixed_clock: FixedClock
) -> None:
    upload_id = finished_upload(database, settings, fixed_clock)
    registered = client.post(
        ITEMS, headers=auth(client, "officer.one"), json={"upload_id": upload_id}
    ).json()
    item_id = registered["item"]["item_id"]

    response = client.get(f"{ITEMS}/{item_id}/versions/1", headers=auth(client, "investigator.one"))

    assert response.status_code == 200, response.text
    assert response.json() == registered


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("item-0000000000ff/versions/1", 404),
        ("item-0000000000ff/versions/0", 422),
        ("-not-an-id/versions/1", 422),
    ],
)
def test_a_missing_or_malformed_item_version(client: TestClient, path: str, status: int) -> None:
    response = client.get(f"{ITEMS}/{path}", headers=auth(client, "investigator.one"))

    assert response.status_code == status


def test_an_outsider_cannot_open_an_item(client: TestClient, create_user: CreateUser) -> None:
    create_user("outsider.one")

    response = client.get(
        f"{ITEMS}/item-0000000000ff/versions/1", headers=auth(client, "outsider.one")
    )

    # Refused before the item is looked up, so it says nothing about what exists.
    assert response.status_code == 403
