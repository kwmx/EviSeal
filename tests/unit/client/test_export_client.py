"""Tests for the client's export and recipient methods, with a mock transport.

Owner: Faisal Alhisan (@kwmx), task FAI-8
Design: docs/architecture.md (HTTP API)
"""

import json
from pathlib import Path

import httpx
import pytest

from eviseal.client.api_client import EvisealClient
from eviseal.contracts.api import ExportItemCreate
from support.transfers import build_n1


def test_export_posts_the_items_and_parses_the_reply(tmp_path: Path) -> None:
    checkpoint = build_n1(tmp_path).checkpoint

    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("POST", "/api/v1/cases/case-001/exports")
        assert json.loads(request.content) == {
            "recipient_id": "receiving-team",
            "items": [{"item_id": "item-001", "version": 1, "approval_id": "approval-1"}],
        }
        return httpx.Response(
            201,
            json={
                "transfer_id": "transfer-1",
                "case_id": "case-001",
                "recipient_id": "receiving-team",
                "export_actor": "investigator.one",
                "zip_sha256": "ab" * 32,
                "zip_length": 6091,
                "member_count": 4,
                "export_entry": checkpoint.entry_number,
                "handoff_location": "handoff/receiving-team/transfer-1.zip",
                "checkpoint": checkpoint.model_dump(mode="json", by_alias=True),
            },
        )

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        reply = client.export(
            "case-001",
            "receiving-team",
            [ExportItemCreate(item_id="item-001", version=1, approval_id="approval-1")],
        )
    assert reply.transfer_id == "transfer-1"
    assert reply.checkpoint == checkpoint


@pytest.mark.parametrize("full_log", [True, False])
def test_recipients_lists_the_case_recipients(full_log: bool) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/cases/case-001/recipients"
        return httpx.Response(
            200,
            json={
                "recipients": [
                    {"recipient_id": "team", "name": "Team", "full_log_allowed": full_log}
                ]
            },
        )

    with EvisealClient("http://backend.test", transport=httpx.MockTransport(handler)) as client:
        assert client.recipients("case-001")[0].full_log_allowed is full_log
