"""Tests for the client's working-copy download and revocation, with a mock transport.

Owner: Faisal Alhisan (@kwmx), task FAI-6
Design: docs/architecture.md (HTTP API)
"""

import hashlib
import json
from pathlib import Path

import httpx
import pytest

from eviseal.client.api_client import ApiError, DownloadError, EvisealClient
from eviseal.contracts.api import CONTENT_SHA256_HEADER, RELEASE_ID_HEADER

CONTENT = b"working copy bytes\n" * 1000
PATH = "/api/v1/cases/case-001/items/item-001/versions/1/download"


def serving(content: bytes, sha256: str) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("POST", PATH)
        assert json.loads(request.content) == {"approval_id": "approval-1"}
        return httpx.Response(
            200,
            content=content,
            headers={RELEASE_ID_HEADER: "release-1", CONTENT_SHA256_HEADER: sha256},
        )

    return httpx.MockTransport(handler)


def test_a_download_is_saved_and_checked(tmp_path: Path) -> None:
    destination = tmp_path / "copy.img"
    transport = serving(CONTENT, hashlib.sha256(CONTENT).hexdigest())
    with EvisealClient("http://backend.test", transport=transport) as client:
        saved = client.download_working_copy("case-001", "item-001", 1, "approval-1", destination)
    assert destination.read_bytes() == CONTENT
    assert (saved.release_id, saved.size) == ("release-1", len(CONTENT))
    assert saved.sha256 == hashlib.sha256(CONTENT).hexdigest()


def test_a_copy_that_does_not_match_is_deleted(tmp_path: Path) -> None:
    destination = tmp_path / "copy.img"
    transport = serving(CONTENT[:-1], hashlib.sha256(CONTENT).hexdigest())
    with (
        EvisealClient("http://backend.test", transport=transport) as client,
        pytest.raises(DownloadError, match="does not match"),
    ):
        client.download_working_copy("case-001", "item-001", 1, "approval-1", destination)
    assert not destination.exists()


def test_an_existing_file_is_never_overwritten(tmp_path: Path) -> None:
    destination = tmp_path / "copy.img"
    destination.write_bytes(b"keep me")
    transport = serving(CONTENT, hashlib.sha256(CONTENT).hexdigest())
    with (
        EvisealClient("http://backend.test", transport=transport) as client,
        pytest.raises(DownloadError, match="already exists"),
    ):
        client.download_working_copy("case-001", "item-001", 1, "approval-1", destination)
    assert destination.read_bytes() == b"keep me"


def test_a_refused_download_leaves_nothing_behind(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": "forbidden", "message": "Approval revoked."})

    destination = tmp_path / "copy.img"
    with (
        EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client,
        pytest.raises(ApiError) as raised,
    ):
        client.download_working_copy("case-001", "item-001", 1, "approval-1", destination)
    assert raised.value.status_code == 403
    assert not destination.exists()


def test_revoke_approval_posts_the_reason() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/cases/case-001/approvals/approval-1/revocation"
        assert json.loads(request.content) == {"reason": "Granted by mistake."}
        return httpx.Response(
            200,
            json={
                "request_id": "request-1",
                "case_id": "case-001",
                "item_id": "item-001",
                "version": 1,
                "action": "download",
                "reason": "For the report.",
                "requester": "investigator.one",
                "requested_at": "2026-12-07T09:00:00Z",
                "status": "revoked",
                "decided_by": "leader.one",
                "decided_at": "2026-12-07T09:30:00Z",
                "decision_note": None,
                "approval_id": "approval-1",
                "revoked_by": "leader.two",
                "revoked_at": "2026-12-07T10:00:00Z",
                "revocation_reason": "Granted by mistake.",
            },
        )

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        view = client.revoke_approval("case-001", "approval-1", "Granted by mistake.")
    assert (view.status, view.revoked_by) == ("revoked", "leader.two")
