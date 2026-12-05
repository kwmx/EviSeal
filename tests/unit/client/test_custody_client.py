"""Tests for the client's custody log and checkpoint methods, with a mock transport.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: docs/architecture.md (HTTP API)
"""

import httpx
import pytest

from eviseal.client.api_client import ApiError, EvisealClient
from eviseal.core import codec
from eviseal.core.records import Checkpoint, CustodyEntry
from support.transfers import build_n1


@pytest.fixture(scope="module")
def signed_records(
    tmp_path_factory: pytest.TempPathFactory,
) -> tuple[list[CustodyEntry], Checkpoint]:
    transfer = build_n1(tmp_path_factory.mktemp("n1"))
    return transfer.custody_log, transfer.checkpoint


def test_custody_log_asks_for_the_case_and_parses_the_signed_entries(
    signed_records: tuple[list[CustodyEntry], Checkpoint],
) -> None:
    log, checkpoint = signed_records
    seen: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url)
        body = {
            "case_id": "case-001",
            "entries": [
                {"entry": entry.model_dump(mode="json", by_alias=True), "entry_hash": "ab" * 32}
                for entry in log
            ],
            "latest_checkpoint": checkpoint.model_dump(mode="json", by_alias=True),
        }
        return httpx.Response(200, json=body)

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        reply = client.custody_log("case-001", item_id="item-001")
    assert seen[0].path == "/api/v1/cases/case-001/custody"
    assert seen[0].params["item_id"] == "item-001"
    assert [item.entry for item in reply.entries] == log
    assert reply.latest_checkpoint == checkpoint


def test_issue_checkpoint_returns_the_signed_record(
    signed_records: tuple[list[CustodyEntry], Checkpoint],
) -> None:
    _log, checkpoint = signed_records

    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("POST", "/api/v1/cases/case-001/checkpoints")
        return httpx.Response(201, content=codec.canonicalize(checkpoint))

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        assert client.issue_checkpoint("case-001") == checkpoint


def test_case_id_cannot_change_the_path() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.raw_path.decode())
        return httpx.Response(403, json={"error": "forbidden", "message": "No."})

    with (
        EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client,
        pytest.raises(ApiError),
    ):
        client.custody_log("../sessions/current")
    assert seen == ["/api/v1/cases/..%2Fsessions%2Fcurrent/custody"]
