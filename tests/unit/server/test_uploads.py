"""Tests for the resumable upload service: who may upload, limits, offsets and expiry.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md
"""

import os
from types import SimpleNamespace

import pytest
from sqlalchemy import update

from eviseal.core.clock import FixedClock
from eviseal.core.errors import (
    AuthorizationError,
    ConflictError,
    InsufficientStorageError,
    InvalidRequestError,
    NotFoundError,
    TooLargeError,
)
from eviseal.core.records import Role
from eviseal.server.config import Settings
from eviseal.server.db.models.uploads import UploadSession
from eviseal.server.db.session import Database
from eviseal.server.services import cases, uploads
from eviseal.server.services.context import Actor, RequestContext
from eviseal.server.services.uploads import UploadStatus
from support.accounts import CreateUser

CASE = "case-001"
TTL_SECONDS = 3600


@pytest.fixture
def settings(server_settings: Settings) -> Settings:
    """Small limits so tests stay fast, and no free-space margin."""
    return server_settings.model_copy(
        update={
            "upload_max_bytes": 1000,
            "upload_chunk_max_bytes": 100,
            "upload_free_space_margin_bytes": 0,
            "upload_session_ttl_seconds": TTL_SECONDS,
        }
    )


@pytest.fixture
def officer(fixed_clock: FixedClock, case_with_team: str) -> RequestContext:
    """The seizing officer on case-001."""
    return RequestContext(actor=Actor(username="officer.one", is_admin=False), clock=fixed_clock)


def open_upload(
    database: Database, ctx: RequestContext, settings: Settings, length: int
) -> uploads.UploadView:
    return uploads.create_upload(
        database,
        ctx,
        settings,
        case_id=CASE,
        file_name="disk image.dd",
        length=length,
        declared_sha256=None,
    )


def send(
    database: Database,
    ctx: RequestContext,
    settings: Settings,
    upload_id: str,
    offset: int,
    data: bytes,
) -> int:
    writer = uploads.open_chunk(
        database, ctx, settings, upload_id, offset=offset, content_length=len(data)
    )
    writer.write(data)
    return writer.finish(database, ctx.clock, settings)


def test_officer_sends_a_file_in_chunks(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    data = bytes(range(250))
    view = open_upload(database, officer, settings, len(data))
    assert view.status == UploadStatus.RECEIVING

    offset = 0
    while offset < len(data):
        offset = send(
            database, officer, settings, view.upload_id, offset, data[offset : offset + 100]
        )

    finished = uploads.get_upload(database, officer, view.upload_id)
    assert (finished.received_bytes, finished.status) == (250, UploadStatus.COMPLETE)
    staged = uploads.staged_path(settings, view.upload_id)
    assert staged.read_bytes() == data
    # Staged under the random ID, never the uploaded file's name.
    assert staged.name == f"{view.upload_id}.part"


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_staged_files_are_private_to_the_server(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 10)
    assert uploads.staged_path(settings, view.upload_id).stat().st_mode & 0o777 == 0o600
    assert settings.upload_dir.stat().st_mode & 0o777 == 0o700


def test_only_a_seizing_officer_on_the_case_may_open_an_upload(
    database: Database, settings: Settings, fixed_clock: FixedClock, case_with_team: str
) -> None:
    investigator = RequestContext(actor=Actor("investigator.one", False), clock=fixed_clock)
    with pytest.raises(AuthorizationError):
        open_upload(database, investigator, settings, 10)

    officer = RequestContext(actor=Actor("officer.one", False), clock=fixed_clock)
    with pytest.raises(AuthorizationError):
        uploads.create_upload(
            database,
            officer,
            settings,
            case_id="case-unknown",
            file_name="a.dd",
            length=10,
            declared_sha256=None,
        )


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"case_id": "../case"}, InvalidRequestError),
        ({"file_name": ""}, InvalidRequestError),
        ({"file_name": "x" * 256}, InvalidRequestError),
        ({"file_name": "line\nbreak.dd"}, InvalidRequestError),
        ({"length": -1}, InvalidRequestError),
        ({"length": 1001}, TooLargeError),
        ({"declared_sha256": "AB" * 32}, InvalidRequestError),
        ({"declared_sha256": "ab"}, InvalidRequestError),
    ],
)
def test_create_checks_its_inputs(
    database: Database,
    officer: RequestContext,
    settings: Settings,
    changes: dict[str, object],
    error: type[Exception],
) -> None:
    request: dict[str, object] = {
        "case_id": CASE,
        "file_name": "a.dd",
        "length": 10,
        "declared_sha256": "ab" * 32,
        **changes,
    }
    with pytest.raises(error):
        uploads.create_upload(database, officer, settings, **request)  # type: ignore[arg-type]


def test_empty_file_is_complete_at_once(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 0)
    assert view.status == UploadStatus.COMPLETE
    with pytest.raises(ConflictError):
        uploads.open_chunk(database, officer, settings, view.upload_id, offset=0, content_length=0)


def test_new_upload_is_refused_if_open_uploads_could_fill_the_disk(
    database: Database,
    officer: RequestContext,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(uploads.shutil, "disk_usage", lambda _path: SimpleNamespace(free=500))
    first = open_upload(database, officer, settings, 300)
    with pytest.raises(InsufficientStorageError):
        open_upload(database, officer, settings, 300)

    # Bytes already received no longer count as still expected.
    send(database, officer, settings, first.upload_id, 0, b"x" * 100)
    monkeypatch.setattr(uploads.shutil, "disk_usage", lambda _path: SimpleNamespace(free=400))
    open_upload(database, officer, settings, 200)


def test_another_user_cannot_see_or_touch_an_upload(
    database: Database,
    officer: RequestContext,
    settings: Settings,
    admin_ctx: RequestContext,
    create_user: CreateUser,
) -> None:
    view = open_upload(database, officer, settings, 10)
    create_user("officer.two")
    cases.assign_role(
        database, admin_ctx, case_id=CASE, username="officer.two", role=Role.SEIZING_OFFICER
    )
    other = RequestContext(actor=Actor("officer.two", False), clock=officer.clock)

    for ctx in (other, admin_ctx):
        with pytest.raises(NotFoundError):
            uploads.get_upload(database, ctx, view.upload_id)
        with pytest.raises(NotFoundError):
            uploads.open_chunk(database, ctx, settings, view.upload_id, offset=0, content_length=1)
        with pytest.raises(NotFoundError):
            uploads.cancel_upload(database, ctx, settings, view.upload_id)
    # The refusals left the upload usable by its owner.
    assert send(database, officer, settings, view.upload_id, 0, b"x") == 1


@pytest.mark.parametrize("upload_id", ["", "../../etc/passwd", "short", "a" * 65, "bad id!" * 4])
def test_malformed_upload_ids_are_not_found(
    database: Database, officer: RequestContext, settings: Settings, upload_id: str
) -> None:
    with pytest.raises(NotFoundError):
        uploads.get_upload(database, officer, upload_id)
    with pytest.raises(NotFoundError):
        uploads.open_chunk(database, officer, settings, upload_id, offset=0, content_length=1)


def test_chunk_must_start_at_the_confirmed_offset(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 200)
    with pytest.raises(ConflictError, match="continues at byte 0"):
        uploads.open_chunk(
            database, officer, settings, view.upload_id, offset=50, content_length=10
        )
    # The refused chunk released the upload for the next attempt.
    assert send(database, officer, settings, view.upload_id, 0, b"x" * 10) == 10


def test_chunk_size_limits(database: Database, officer: RequestContext, settings: Settings) -> None:
    view = open_upload(database, officer, settings, 150)
    with pytest.raises(TooLargeError, match="at most 100 bytes"):
        uploads.open_chunk(
            database, officer, settings, view.upload_id, offset=0, content_length=101
        )

    send(database, officer, settings, view.upload_id, 0, b"x" * 100)
    with pytest.raises(TooLargeError, match="past the declared length"):
        uploads.open_chunk(
            database, officer, settings, view.upload_id, offset=100, content_length=51
        )

    writer = uploads.open_chunk(
        database, officer, settings, view.upload_id, offset=100, content_length=10
    )
    with pytest.raises(TooLargeError, match="Content-Length"):
        writer.write(b"y" * 11)
    assert writer.finish(database, officer.clock, settings) == 100


def test_interrupted_chunk_keeps_the_bytes_that_arrived(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    data = bytes(range(100))
    view = open_upload(database, officer, settings, len(data))
    writer = uploads.open_chunk(
        database, officer, settings, view.upload_id, offset=0, content_length=100
    )
    writer.write(data[:40])  # the client went away here
    assert writer.finish(database, officer.clock, settings) == 40

    assert uploads.get_upload(database, officer, view.upload_id).received_bytes == 40
    send(database, officer, settings, view.upload_id, 40, data[40:])
    assert uploads.staged_path(settings, view.upload_id).read_bytes() == data


def test_bytes_past_the_confirmed_offset_are_dropped_on_resume(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 20)
    send(database, officer, settings, view.upload_id, 0, b"a" * 10)
    # A crash after writing but before recording the offset leaves stray bytes.
    with uploads.staged_path(settings, view.upload_id).open("ab") as staged:
        staged.write(b"stray")

    send(database, officer, settings, view.upload_id, 10, b"b" * 10)
    assert uploads.staged_path(settings, view.upload_id).read_bytes() == b"a" * 10 + b"b" * 10


def test_one_writer_per_upload(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 20)
    first = uploads.open_chunk(
        database, officer, settings, view.upload_id, offset=0, content_length=10
    )
    with pytest.raises(ConflictError, match="being written"):
        uploads.open_chunk(database, officer, settings, view.upload_id, offset=0, content_length=10)
    first.write(b"x" * 10)
    assert first.finish(database, officer.clock, settings) == 10
    assert send(database, officer, settings, view.upload_id, 10, b"y" * 10) == 20


def test_finish_refuses_if_the_stored_offset_moved(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 20)
    writer = uploads.open_chunk(
        database, officer, settings, view.upload_id, offset=0, content_length=10
    )
    writer.write(b"x" * 10)
    # Stands in for a second backend process that recorded its own chunk.
    with database.scope() as session:
        session.execute(
            update(UploadSession)
            .where(UploadSession.upload_id == view.upload_id)
            .values(received_bytes=5)
        )
    with pytest.raises(ConflictError, match="offset changed"):
        writer.finish(database, officer.clock, settings)
    # The writer was released even though finish failed.
    uploads.open_chunk(database, officer, settings, view.upload_id, offset=5, content_length=1)


def test_finish_twice_is_a_programming_error(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 5)
    writer = uploads.open_chunk(
        database, officer, settings, view.upload_id, offset=0, content_length=5
    )
    writer.write(b"x" * 5)
    writer.finish(database, officer.clock, settings)
    with pytest.raises(RuntimeError):
        writer.finish(database, officer.clock, settings)


def test_each_chunk_extends_the_expiry(
    database: Database, officer: RequestContext, settings: Settings, fixed_clock: FixedClock
) -> None:
    view = open_upload(database, officer, settings, 20)
    fixed_clock.advance(TTL_SECONDS - 10)
    send(database, officer, settings, view.upload_id, 0, b"x" * 10)
    fixed_clock.advance(TTL_SECONDS - 10)
    assert uploads.get_upload(database, officer, view.upload_id).received_bytes == 10


def test_expired_upload_is_gone_and_cleanup_deletes_its_bytes(
    database: Database, officer: RequestContext, settings: Settings, fixed_clock: FixedClock
) -> None:
    view = open_upload(database, officer, settings, 20)
    staged = uploads.staged_path(settings, view.upload_id)
    fixed_clock.advance(TTL_SECONDS)

    with pytest.raises(NotFoundError):
        uploads.get_upload(database, officer, view.upload_id)
    assert uploads.purge_expired(database, settings, fixed_clock) == 1
    assert not staged.exists()
    assert uploads.purge_expired(database, settings, fixed_clock) == 0


def test_opening_an_upload_purges_expired_ones(
    database: Database, officer: RequestContext, settings: Settings, fixed_clock: FixedClock
) -> None:
    old = open_upload(database, officer, settings, 20)
    fixed_clock.advance(TTL_SECONDS)
    open_upload(database, officer, settings, 20)
    assert not uploads.staged_path(settings, old.upload_id).exists()


def test_failed_create_leaves_no_staging_file(
    database: Database,
    officer: RequestContext,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(_row: object) -> None:
        raise RuntimeError("database went away")

    monkeypatch.setattr(uploads, "_view", fail)
    with pytest.raises(RuntimeError):
        open_upload(database, officer, settings, 20)
    assert list(settings.upload_dir.iterdir()) == []


def test_refused_create_keeps_expired_files_until_their_rows_go(
    database: Database,
    officer: RequestContext,
    settings: Settings,
    fixed_clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    old = open_upload(database, officer, settings, 20)
    fixed_clock.advance(TTL_SECONDS)
    monkeypatch.setattr(uploads.shutil, "disk_usage", lambda _path: SimpleNamespace(free=0))
    with pytest.raises(InsufficientStorageError):
        open_upload(database, officer, settings, 20)
    # The purge inside the refused create was rolled back, so the file stays.
    assert uploads.staged_path(settings, old.upload_id).exists()
    assert uploads.purge_expired(database, settings, fixed_clock) == 1
    assert not uploads.staged_path(settings, old.upload_id).exists()


def test_cleanup_skips_an_upload_with_a_chunk_in_progress(
    database: Database, officer: RequestContext, settings: Settings, fixed_clock: FixedClock
) -> None:
    view = open_upload(database, officer, settings, 20)
    writer = uploads.open_chunk(
        database, officer, settings, view.upload_id, offset=0, content_length=10
    )
    fixed_clock.advance(TTL_SECONDS)
    assert uploads.purge_expired(database, settings, fixed_clock) == 0
    writer.write(b"x" * 10)
    assert writer.finish(database, officer.clock, settings) == 10
    assert uploads.get_upload(database, officer, view.upload_id).received_bytes == 10


def test_cleanup_in_another_process_spares_a_chunk_in_progress(
    database: Database,
    officer: RequestContext,
    settings: Settings,
    fixed_clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    view = open_upload(database, officer, settings, 20)
    fixed_clock.advance(TTL_SECONDS - 5)
    writer = uploads.open_chunk(
        database, officer, settings, view.upload_id, offset=0, content_length=10
    )
    # The chunk is still arriving after the session's original expiry time.
    fixed_clock.advance(60)
    # The cleanup command runs in its own process and cannot see this writer.
    monkeypatch.setattr(uploads, "_writers", set())
    assert uploads.purge_expired(database, settings, fixed_clock) == 0
    assert uploads.staged_path(settings, view.upload_id).exists()

    writer.write(b"x" * 10)
    assert writer.finish(database, officer.clock, settings) == 10
    assert uploads.get_upload(database, officer, view.upload_id).received_bytes == 10


def test_cancel_deletes_the_upload_and_its_bytes(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 20)
    send(database, officer, settings, view.upload_id, 0, b"x" * 10)
    uploads.cancel_upload(database, officer, settings, view.upload_id)

    assert not uploads.staged_path(settings, view.upload_id).exists()
    with pytest.raises(NotFoundError):
        uploads.get_upload(database, officer, view.upload_id)


def test_intake_claims_a_finished_upload_once(
    database: Database, officer: RequestContext, settings: Settings, fixed_clock: FixedClock
) -> None:
    view = uploads.create_upload(
        database,
        officer,
        settings,
        case_id=CASE,
        file_name="phone.img",
        length=4,
        declared_sha256="ab" * 32,
    )
    with database.scope() as session, pytest.raises(ConflictError, match="receiving"):
        uploads.claim_completed_upload(session, officer, settings, view.upload_id)

    send(database, officer, settings, view.upload_id, 0, b"data")
    with database.scope() as session:
        claimed = uploads.claim_completed_upload(session, officer, settings, view.upload_id)
    assert claimed.case_id == CASE
    assert claimed.owner == "officer.one"
    assert claimed.file_name == "phone.img"
    assert claimed.declared_sha256 == "ab" * 32
    assert claimed.staged_path.read_bytes() == b"data"

    with database.scope() as session, pytest.raises(ConflictError, match="consumed"):
        uploads.claim_completed_upload(session, officer, settings, view.upload_id)
    with pytest.raises(NotFoundError):
        uploads.cancel_upload(database, officer, settings, view.upload_id)
    # Cleanup never touches a claimed upload; intake owns its file now.
    fixed_clock.advance(TTL_SECONDS)
    assert uploads.purge_expired(database, settings, fixed_clock) == 0


def test_claim_is_undone_if_intake_fails(
    database: Database, officer: RequestContext, settings: Settings
) -> None:
    view = open_upload(database, officer, settings, 4)
    send(database, officer, settings, view.upload_id, 0, b"data")

    class IntakeFailedError(Exception):
        pass

    with pytest.raises(IntakeFailedError), database.scope() as session:
        uploads.claim_completed_upload(session, officer, settings, view.upload_id)
        raise IntakeFailedError

    assert uploads.get_upload(database, officer, view.upload_id).status == UploadStatus.COMPLETE


def test_only_the_owner_can_claim(
    database: Database, officer: RequestContext, settings: Settings, fixed_clock: FixedClock
) -> None:
    view = open_upload(database, officer, settings, 4)
    send(database, officer, settings, view.upload_id, 0, b"data")
    other = RequestContext(actor=Actor("investigator.one", False), clock=fixed_clock)
    with database.scope() as session, pytest.raises(NotFoundError):
        uploads.claim_completed_upload(session, other, settings, view.upload_id)


def test_staged_path_is_built_from_the_upload_id_only(settings: Settings) -> None:
    assert uploads.staged_path(settings, "abcdefghijklmnop") == (
        settings.upload_dir / "abcdefghijklmnop.part"
    )
