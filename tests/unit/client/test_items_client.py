"""Tests for the client's item methods, with a mock transport.

Owner: Adel Alrashdi (@adel14saad), task ADL-2
Design: docs/uploads.md (handing over to intake), docs/architecture.md (HTTP API)
"""

import json

import httpx

from eviseal.client.api_client import REGISTER_TIMEOUT_SECONDS, EvisealClient
from eviseal.core import codec
from eviseal.core.keys import KeyRole
from eviseal.core.records import Coverage, IntakeCertificate
from support.transfers import seeded_key

ITEM = {
    "case_id": "case-001",
    "item_id": "item-0123456789ab",
    "version": 1,
    "file_name": "phone.img",
    "size": 4,
    "sha256": "ab" * 32,
    "officer": "officer.one",
    "intake_time": "2026-12-07T09:30:00Z",
    "coverage": "opaque",
    "acquisition_details": None,
}


def certificate() -> IntakeCertificate:
    key = seeded_key("system-test", KeyRole.SYSTEM)
    return codec.sign(
        IntakeCertificate(
            case_id="case-001",
            item_id="item-0123456789ab",
            version=1,
            file_name="phone.img",
            size=4,
            sha256="ab" * 32,
            intake_time="2026-12-07T09:30:00Z",
            officer="officer.one",
            coverage=Coverage.OPAQUE,
            profile=None,
            leaf_count=None,
            merkle_root=None,
            signer_key_id=key.key_id,
        ),
        key,
    )


def test_register_item_posts_the_upload_and_parses_the_certificate() -> None:
    signed = certificate()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = {"item": ITEM, "certificate": json.loads(codec.canonicalize(signed))}
        return httpx.Response(201, json=body)

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        reply = client.register_item("case-001", "a" * 32, "Seized at the scene.")

    assert (seen[0].method, seen[0].url.path) == ("POST", "/api/v1/cases/case-001/items")
    assert json.loads(seen[0].content) == {
        "upload_id": "a" * 32,
        "acquisition_details": "Seized at the scene.",
    }
    assert reply.certificate == signed
    # Registering hashes, stores and indexes the file, which outlasts the usual limit.
    assert seen[0].extensions["timeout"]["read"] == REGISTER_TIMEOUT_SECONDS
    assert reply.item.coverage == Coverage.OPAQUE


def test_items_lists_the_case() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("GET", "/api/v1/cases/case-001/items")
        return httpx.Response(200, json={"items": [ITEM]})

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        items = client.items("case-001")

    assert [item.item_id for item in items] == ["item-0123456789ab"]


def test_item_version_asks_for_one_version_and_parses_the_certificate() -> None:
    signed = certificate()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = {"item": ITEM, "certificate": json.loads(codec.canonicalize(signed))}
        return httpx.Response(200, json=body)

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        reply = client.item_version("case-001", "item-0000000000a1", 2)

    assert (seen[0].method, seen[0].url.path) == (
        "GET",
        "/api/v1/cases/case-001/items/item-0000000000a1/versions/2",
    )
    assert reply.certificate == signed
