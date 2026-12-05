"""Tests for the client's resumable upload, against a small fake tus server.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md
"""

import base64
from pathlib import Path

import httpx
import pytest

from eviseal.client import api_client
from eviseal.client.api_client import (
    ApiError,
    BackendUnavailableError,
    EvisealClient,
    UploadError,
)

UPLOAD_ID = "fake-upload-id-0001"
LOCATION = f"/api/v1/uploads/{UPLOAD_ID}"


class FakeTusServer:
    """Just enough of the tus protocol to drive the client, with injectable faults.

    ``drop_after`` lists PATCH numbers (1-based) whose bytes are stored but
    whose reply is lost, as if the connection broke on the way back.
    ``refuse`` lists PATCH numbers that fail to connect at all.
    """

    def __init__(self, *, drop_after: set[int] | None = None, refuse: set[int] | None = None):
        self.length = -1
        self.data = b""
        self.metadata: dict[str, str] = {}
        self.patches = 0
        self.posts = 0
        self.drop_after = drop_after or set()
        self.refuse = refuse or set()
        self.location = LOCATION
        # Report this offset on the next HEAD instead of the real one.
        self.stale_offset: int | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["Tus-Resumable"] == "1.0.0"
        if request.method == "POST":
            self.posts += 1
            self.length = int(request.headers["Upload-Length"])
            for pair in request.headers["Upload-Metadata"].split(","):
                key, value = pair.split(" ")
                self.metadata[key] = base64.b64decode(value).decode()
            return httpx.Response(201, headers={"Location": self.location})
        assert request.url.path == LOCATION
        if request.method == "HEAD":
            offset, self.stale_offset = self.stale_offset, None
            if offset is not None:
                return httpx.Response(
                    200, headers={"Upload-Offset": str(offset), "Upload-Length": str(self.length)}
                )
            return httpx.Response(
                200,
                headers={"Upload-Offset": str(len(self.data)), "Upload-Length": str(self.length)},
            )
        if request.method == "PATCH":
            self.patches += 1
            if self.patches in self.refuse:
                raise httpx.ConnectError("connection refused", request=request)
            assert request.headers["Content-Type"] == "application/offset+octet-stream"
            if int(request.headers["Upload-Offset"]) != len(self.data):
                return httpx.Response(409, json={"error": "conflict", "message": "Wrong offset."})
            self.data += request.content
            if self.patches in self.drop_after:
                raise httpx.ReadError("connection reset", request=request)
            return httpx.Response(204, headers={"Upload-Offset": str(len(self.data))})
        if request.method == "DELETE":
            return httpx.Response(204)
        raise AssertionError(f"unexpected {request.method}")


@pytest.fixture(autouse=True)
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record retry pauses instead of sleeping through them."""
    recorded: list[float] = []
    monkeypatch.setattr(api_client.time, "sleep", recorded.append)
    return recorded


def make_file(tmp_path: Path, size: int) -> Path:
    path = tmp_path / "evidence.bin"
    path.write_bytes(bytes(index % 251 for index in range(size)))
    return path


def client_for(server: FakeTusServer) -> EvisealClient:
    return EvisealClient("http://backend.test", transport=httpx.MockTransport(server))


def test_upload_sends_every_chunk_with_metadata(tmp_path: Path) -> None:
    path = make_file(tmp_path, 25)
    server = FakeTusServer()
    with client_for(server) as client:
        upload_id = client.upload_file(path, "case-001", declared_sha256="ab" * 32, chunk_bytes=10)
    assert upload_id == UPLOAD_ID
    assert server.data == path.read_bytes()
    assert server.patches == 3
    assert server.metadata == {
        "case_id": "case-001",
        "filename": "evidence.bin",
        "sha256": "ab" * 32,
    }


def test_upload_uses_a_given_file_name_and_skips_an_absent_digest(tmp_path: Path) -> None:
    server = FakeTusServer()
    with client_for(server) as client:
        client.upload_file(make_file(tmp_path, 5), "case-001", file_name="phone image.dd")
    assert server.metadata == {"case_id": "case-001", "filename": "phone image.dd"}


def test_lost_reply_is_resumed_without_sending_bytes_twice(tmp_path: Path) -> None:
    path = make_file(tmp_path, 30)
    server = FakeTusServer(drop_after={2})
    with client_for(server) as client:
        client.upload_file(path, "case-001", chunk_bytes=10)
    assert server.data == path.read_bytes()


def test_refused_connection_is_retried_after_growing_pauses(
    tmp_path: Path, waits: list[float]
) -> None:
    path = make_file(tmp_path, 30)
    server = FakeTusServer(refuse={1, 2})
    with client_for(server) as client:
        client.upload_file(path, "case-001", chunk_bytes=10, max_retries=2)
    assert server.data == path.read_bytes()
    assert waits == [1.0, 2.0]


def test_retry_pauses_are_capped(tmp_path: Path, waits: list[float]) -> None:
    server = FakeTusServer(refuse=set(range(1, 9)))
    with client_for(server) as client, pytest.raises(BackendUnavailableError):
        client.upload_file(
            make_file(tmp_path, 10), "case-001", max_retries=7, retry_wait_seconds=4.0
        )
    assert waits == [4.0, 8.0, 16.0, 30.0, 30.0, 30.0, 30.0]


def test_non_ascii_digits_in_a_reply_are_refused(tmp_path: Path) -> None:
    def reply(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(201, headers={"Location": LOCATION})
        # Raw latin-1 bytes: 0xB2 is a superscript two, which str.isdigit() accepts.
        return httpx.Response(200, headers=[(b"Upload-Offset", b"\xb2"), (b"Upload-Length", b"5")])

    with (
        EvisealClient("http://backend.test", transport=httpx.MockTransport(reply)) as client,
        pytest.raises(ApiError, match="Upload-Offset"),
    ):
        client.upload_file(make_file(tmp_path, 5), "case-001")


def test_offset_conflict_asks_for_the_offset_again(tmp_path: Path) -> None:
    path = make_file(tmp_path, 20)
    server = FakeTusServer()
    server.length = 20
    server.data = path.read_bytes()[:10]
    server.stale_offset = 0  # the first HEAD is out of date, so PATCH gets 409
    with client_for(server) as client:
        client.upload_file(path, "case-001", upload_id=UPLOAD_ID, chunk_bytes=10)
    assert server.data == path.read_bytes()


def test_upload_gives_up_after_max_retries_in_a_row(tmp_path: Path) -> None:
    server = FakeTusServer(refuse={1, 2, 3})
    with client_for(server) as client, pytest.raises(BackendUnavailableError):
        client.upload_file(make_file(tmp_path, 30), "case-001", chunk_bytes=10, max_retries=2)


def test_on_created_gets_the_id_before_any_bytes_are_sent(tmp_path: Path) -> None:
    server = FakeTusServer()
    seen: list[tuple[str, int]] = []
    with client_for(server) as client:
        client.upload_file(
            make_file(tmp_path, 25),
            "case-001",
            chunk_bytes=10,
            on_created=lambda upload_id: seen.append((upload_id, server.patches)),
        )
    assert seen == [(UPLOAD_ID, 0)]


def test_saved_id_resumes_an_upload_that_gave_up(tmp_path: Path) -> None:
    path = make_file(tmp_path, 30)
    server = FakeTusServer(refuse={2, 3})
    saved: list[str] = []
    with client_for(server) as client:
        with pytest.raises(BackendUnavailableError):
            client.upload_file(
                path, "case-001", chunk_bytes=10, max_retries=1, on_created=saved.append
            )
        assert len(server.data) == 10  # the first chunk landed before the outage
        client.upload_file(path, "case-001", chunk_bytes=10, upload_id=saved[0])
    assert server.posts == 1
    assert server.data == path.read_bytes()


def test_on_created_is_not_called_when_resuming(tmp_path: Path) -> None:
    path = make_file(tmp_path, 10)
    server = FakeTusServer()
    server.length = 10
    seen: list[str] = []
    with client_for(server) as client:
        client.upload_file(path, "case-001", upload_id=UPLOAD_ID, on_created=seen.append)
    assert seen == []


def test_resume_with_an_upload_id_skips_creation(tmp_path: Path) -> None:
    path = make_file(tmp_path, 20)
    server = FakeTusServer()
    server.length = 20
    server.data = path.read_bytes()[:10]  # an earlier run sent the first half
    with client_for(server) as client:
        assert (
            client.upload_file(path, "case-001", upload_id=UPLOAD_ID, chunk_bytes=10) == UPLOAD_ID
        )
    assert server.posts == 0
    assert server.data == path.read_bytes()


def test_resume_refuses_a_file_of_another_size(tmp_path: Path) -> None:
    server = FakeTusServer()
    server.length = 99
    with client_for(server) as client, pytest.raises(UploadError, match="different size"):
        client.upload_file(make_file(tmp_path, 20), "case-001", upload_id=UPLOAD_ID)


@pytest.mark.parametrize("upload_id", ["../sessions/current", "short", "has space in it!!"])
def test_resume_refuses_an_id_that_could_change_the_path(tmp_path: Path, upload_id: str) -> None:
    with client_for(FakeTusServer()) as client, pytest.raises(UploadError):
        client.upload_file(make_file(tmp_path, 5), "case-001", upload_id=upload_id)


def test_unusable_location_header_is_an_api_error(tmp_path: Path) -> None:
    server = FakeTusServer()
    server.location = "/api/v1/uploads/../../sessions"
    with client_for(server) as client, pytest.raises(ApiError, match="upload address"):
        client.upload_file(make_file(tmp_path, 5), "case-001")


def test_server_refusal_is_raised_at_once(tmp_path: Path) -> None:
    def refuse(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": "forbidden", "message": "Not on this case."})

    with (
        EvisealClient("http://backend.test", transport=httpx.MockTransport(refuse)) as client,
        pytest.raises(ApiError) as caught,
    ):
        client.upload_file(make_file(tmp_path, 5), "case-001")
    assert caught.value.error == "forbidden"


def test_empty_file_needs_no_chunks(tmp_path: Path) -> None:
    server = FakeTusServer()
    with client_for(server) as client:
        client.upload_file(make_file(tmp_path, 0), "case-001")
    assert (server.posts, server.patches) == (1, 0)


def test_cancel_upload_sends_delete() -> None:
    server = FakeTusServer()
    with client_for(server) as client:
        client.cancel_upload(UPLOAD_ID)


def test_bad_arguments_are_refused(tmp_path: Path) -> None:
    with client_for(FakeTusServer()) as client, pytest.raises(ValueError):
        client.upload_file(make_file(tmp_path, 5), "case-001", chunk_bytes=0)
