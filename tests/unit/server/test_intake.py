"""Tests for evidence intake: registering a finished upload as a certified item.

Owner: Adel Alrashdi (@adel14saad), task ADL-2
Design: A4 sections 3.2 and 3.4, view 08, docs/uploads.md
"""

import hashlib
import logging
import re
import stat
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from eviseal.core import codec, ext4
from eviseal.core.clock import FixedClock, format_timestamp
from eviseal.core.errors import (
    AuthorizationError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    StorageError,
)
from eviseal.core.keys import KeyRole
from eviseal.core.records import (
    Coverage,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    FileEntry,
    FileType,
    IntakeCertificate,
    Role,
)
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import EvidenceItem, EvidenceItemVersion
from eviseal.server.db.session import Database
from eviseal.server.services import cases, custody_log, indexing, intake, release, uploads
from eviseal.server.services.context import Actor, RequestContext
from eviseal.server.services.uploads import UploadStatus
from eviseal.server.signing import server_key
from eviseal.server.storage.evidence_store import (
    FileEvidenceStore,
    StoredOriginal,
    open_evidence_store,
)
from support.accounts import CreateUser

CASE = "case-001"
CONTENT = b"synthetic disk image bytes\n" * 20
ITEM_ID = re.compile(r"^item-[0-9a-f]{12}$")


@pytest.fixture
def settings(server_settings: Settings) -> Settings:
    """Small upload limits so tests stay fast, and no free-space margin."""
    return server_settings.model_copy(
        update={
            "upload_max_bytes": 10_000,
            "upload_chunk_max_bytes": 10_000,
            "upload_free_space_margin_bytes": 0,
        }
    )


def as_user(clock: FixedClock, username: str) -> RequestContext:
    return RequestContext(actor=Actor(username=username), clock=clock)


@pytest.fixture
def officer(fixed_clock: FixedClock, case_with_team: str) -> RequestContext:
    """The seizing officer on case-001."""
    return as_user(fixed_clock, "officer.one")


def finished_upload(
    database: Database,
    ctx: RequestContext,
    settings: Settings,
    content: bytes = CONTENT,
    *,
    case_id: str = CASE,
    declared_sha256: str | None = None,
    file_name: str = "disk image.dd",
) -> str:
    """Open an upload, send every byte and return its ID."""
    view = uploads.create_upload(
        database,
        ctx,
        settings,
        case_id=case_id,
        file_name=file_name,
        length=len(content),
        declared_sha256=declared_sha256,
    )
    if content:
        writer = uploads.open_chunk(
            database, ctx, settings, view.upload_id, offset=0, content_length=len(content)
        )
        writer.write(content)
        writer.finish(database, ctx.clock, settings)
    return view.upload_id


def register(
    database: Database,
    settings: Settings,
    ctx: RequestContext,
    upload_id: str,
    details: str | None = None,
) -> intake.IntakeResult:
    return intake.register_item(
        database,
        settings,
        ctx,
        case_id=CASE,
        upload_id=upload_id,
        acquisition_details=details,
    )


def log_of(database: Database, case_id: str = CASE) -> list[CustodyEntry]:
    with database.scope() as session:
        return custody_log.case_log(session, case_id)


def item_count(database: Database) -> int:
    with database.scope() as session:
        return session.scalar(select(func.count()).select_from(EvidenceItem)) or 0


def store_of(settings: Settings) -> FileEvidenceStore:
    return open_evidence_store(settings)


def stored_originals(settings: Settings) -> list[Path]:
    root = store_of(settings).root / "originals"
    return [path for path in root.rglob("*") if path.is_file()] if root.exists() else []


# ---------------------------------------------------------------------------
# Registering
# ---------------------------------------------------------------------------


def test_intake_stores_hashes_and_certifies(
    database: Database, settings: Settings, officer: RequestContext, fixed_clock: FixedClock
) -> None:
    upload_id = finished_upload(database, officer, settings)

    result = register(database, settings, officer, upload_id, "Imaged with a write blocker.")

    digest = hashlib.sha256(CONTENT).hexdigest()
    item = result.item
    assert ITEM_ID.fullmatch(item.item_id)
    assert (item.case_id, item.version, item.size, item.sha256) == (CASE, 1, len(CONTENT), digest)
    assert item.file_name == "disk image.dd"
    assert item.officer == "officer.one"
    assert item.coverage == Coverage.OPAQUE
    assert item.acquisition_details == "Imaged with a write blocker."

    certificate = result.certificate
    assert (certificate.case_id, certificate.item_id, certificate.version) == (
        CASE,
        item.item_id,
        1,
    )
    assert (certificate.size, certificate.sha256) == (len(CONTENT), digest)
    assert certificate.file_name == "disk image.dd"
    assert certificate.officer == "officer.one"
    assert certificate.intake_time == format_timestamp(fixed_clock.now())
    assert certificate.coverage == Coverage.OPAQUE
    assert (certificate.profile, certificate.leaf_count, certificate.merkle_root) == (
        None,
        None,
        None,
    )


def test_the_certificate_verifies_with_the_system_key(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    result = register(database, settings, officer, finished_upload(database, officer, settings))

    key = server_key(settings, KeyRole.SYSTEM).verification_key()
    assert codec.verify(result.certificate, key).status == CheckStatus.VERIFIED
    # The stored copy is the exact signed bytes, and release reads it back.
    with database.scope() as session:
        row = session.get(EvidenceItemVersion, (CASE, result.item.item_id, 1))
        assert row is not None
        assert row.certificate_json.encode() == codec.canonicalize(result.certificate)
        assert codec.parse_record(row.certificate_json.encode(), IntakeCertificate) == (
            result.certificate
        )
        assert release.stored_certificate(session, settings, CASE, result.item.item_id, 1) == (
            result.certificate
        )


def test_the_original_is_stored_read_only_and_the_staged_file_is_gone(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    upload_id = finished_upload(database, officer, settings)
    staged = uploads.staged_path(settings, upload_id)

    result = register(database, settings, officer, upload_id)

    original = store_of(settings).original_path(CASE, result.item.item_id, 1)
    assert original.read_bytes() == CONTENT
    assert not original.stat().st_mode & stat.S_IWUSR
    assert not staged.exists()
    with database.scope() as session:
        row = session.get(EvidenceItemVersion, (CASE, result.item.item_id, 1))
        assert row is not None
        assert row.storage_ref == f"originals/{CASE}/{result.item.item_id}-v1"
        assert row.upload_id == upload_id


def test_the_upload_is_consumed(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    upload_id = finished_upload(database, officer, settings)
    register(database, settings, officer, upload_id)

    assert uploads.get_upload(database, officer, upload_id).status == UploadStatus.CONSUMED
    with pytest.raises(ConflictError, match="consumed"):
        register(database, settings, officer, upload_id)


def test_intake_is_logged_with_the_hash(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    result = register(database, settings, officer, finished_upload(database, officer, settings))

    entry = log_of(database)[-1]
    assert entry.action == CustodyAction.INTAKE
    assert entry.result == CustodyResult.SUCCESS
    assert entry.actor == "officer.one"
    assert (entry.item_id, entry.version) == (result.item.item_id, 1)
    assert entry.details == {
        intake.SHA256_DETAIL: result.item.sha256,
        intake.COVERAGE_DETAIL: "opaque",
    }


def test_an_empty_file_can_be_registered(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    result = register(
        database, settings, officer, finished_upload(database, officer, settings, b"")
    )

    assert result.item.size == 0
    assert result.item.sha256 == hashlib.sha256(b"").hexdigest()


def test_item_ids_are_lowercase_random_and_never_from_the_file_name(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    ids = {
        register(
            database,
            settings,
            officer,
            finished_upload(database, officer, settings, file_name="EVIDENCE-A.DD"),
        ).item.item_id
        for _ in range(3)
    }

    assert len(ids) == 3
    for item_id in ids:
        assert ITEM_ID.fullmatch(item_id)
        assert item_id == item_id.lower()
        assert "evidence" not in item_id


def test_new_item_id_format() -> None:
    assert ITEM_ID.fullmatch(intake.new_item_id())


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("username", "reason"),
    [("investigator.one", "role"), ("leader.one", "role"), ("outsider.one", "not_assigned")],
)
def test_only_a_seizing_officer_may_register(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    create_user: CreateUser,
    fixed_clock: FixedClock,
    username: str,
    reason: str,
) -> None:
    create_user("outsider.one")
    upload_id = finished_upload(database, officer, settings)

    with pytest.raises(AuthorizationError):
        register(database, settings, as_user(fixed_clock, username), upload_id)

    entry = log_of(database)[-1]
    assert (entry.action, entry.result, entry.actor) == (
        CustodyAction.INTAKE,
        CustodyResult.DENIED,
        username,
    )
    assert entry.details == {"denial_reason": reason}
    assert entry.item_id is None
    # The officer's upload is untouched and can still be registered.
    assert uploads.get_upload(database, officer, upload_id).status == UploadStatus.COMPLETE
    assert item_count(database) == 0


def test_an_unknown_case_is_refused_without_a_log(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    upload_id = finished_upload(database, officer, settings)

    with pytest.raises(AuthorizationError):
        intake.register_item(database, settings, officer, case_id="case-999", upload_id=upload_id)

    assert uploads.get_upload(database, officer, upload_id).status == UploadStatus.COMPLETE


def test_another_officers_upload_is_not_found(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    create_user: CreateUser,
    admin_ctx: RequestContext,
    fixed_clock: FixedClock,
) -> None:
    create_user("officer.two")
    cases.assign_role(
        database, admin_ctx, case_id=CASE, username="officer.two", role=Role.SEIZING_OFFICER
    )
    upload_id = finished_upload(database, officer, settings)

    with pytest.raises(NotFoundError):
        register(database, settings, as_user(fixed_clock, "officer.two"), upload_id)

    assert uploads.get_upload(database, officer, upload_id).status == UploadStatus.COMPLETE


def test_an_upload_for_another_case_is_not_found(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    admin_ctx: RequestContext,
) -> None:
    cases.create_case(database, admin_ctx, case_id="case-002", title="Second case")
    cases.assign_role(
        database, admin_ctx, case_id="case-002", username="officer.one", role=Role.SEIZING_OFFICER
    )
    upload_id = finished_upload(database, officer, settings, case_id="case-002")

    with pytest.raises(NotFoundError):
        register(database, settings, officer, upload_id)

    assert uploads.get_upload(database, officer, upload_id).status == UploadStatus.COMPLETE


def test_an_unfinished_upload_is_a_conflict(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    view = uploads.create_upload(
        database,
        officer,
        settings,
        case_id=CASE,
        file_name="disk.dd",
        length=10,
        declared_sha256=None,
    )

    with pytest.raises(ConflictError, match="receiving"):
        register(database, settings, officer, view.upload_id)


@pytest.mark.parametrize("upload_id", ["", "short", "../../etc/passwd", "x" * 65])
def test_a_malformed_upload_id_is_not_found(
    database: Database, settings: Settings, officer: RequestContext, upload_id: str
) -> None:
    with pytest.raises(NotFoundError):
        register(database, settings, officer, upload_id)


def test_a_malformed_case_id_is_refused(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    with pytest.raises(InvalidRequestError):
        intake.register_item(database, settings, officer, case_id="../x", upload_id="a" * 32)


# ---------------------------------------------------------------------------
# Hash and length checks
# ---------------------------------------------------------------------------


def test_a_declared_sha256_that_differs_is_refused_and_logged(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    upload_id = finished_upload(database, officer, settings, declared_sha256="ab" * 32)

    with pytest.raises(InvalidRequestError, match="SHA-256"):
        register(database, settings, officer, upload_id)

    entry = log_of(database)[-1]
    assert (entry.action, entry.result) == (CustodyAction.INTAKE, CustodyResult.FAILED)
    assert entry.details == {"failure": "sha256_mismatch"}
    assert item_count(database) == 0
    assert stored_originals(settings) == []
    # Nothing was taken: the officer can cancel the upload.
    assert uploads.get_upload(database, officer, upload_id).status == UploadStatus.COMPLETE
    assert uploads.staged_path(settings, upload_id).read_bytes() == CONTENT


def test_a_matching_declared_sha256_is_accepted(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    digest = hashlib.sha256(CONTENT).hexdigest()
    upload_id = finished_upload(database, officer, settings, declared_sha256=digest)

    assert register(database, settings, officer, upload_id).item.sha256 == digest


def test_staged_bytes_of_the_wrong_length_are_refused_and_logged(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    upload_id = finished_upload(database, officer, settings)
    staged = uploads.staged_path(settings, upload_id)
    staged.chmod(0o600)
    staged.write_bytes(CONTENT + b"extra")

    with pytest.raises(InvalidRequestError, match="bytes"):
        register(database, settings, officer, upload_id)

    assert log_of(database)[-1].details == {"failure": "length_mismatch"}
    assert item_count(database) == 0


def test_a_commit_that_fails_after_storing_logs_the_orphan(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    upload_id = finished_upload(database, officer, settings)
    store_original = FileEvidenceStore.store_original
    commit = Session.commit
    placed: list[str] = []

    class CommitFailedError(Exception):
        pass

    def store_and_note(self: FileEvidenceStore, *args: Any, **kwargs: Any) -> StoredOriginal:
        stored = store_original(self, *args, **kwargs)
        placed.append(stored.storage_ref)
        return stored

    def fail_after_storing(self: Session) -> None:
        if placed:
            raise CommitFailedError
        commit(self)

    monkeypatch.setattr(FileEvidenceStore, "store_original", store_and_note)
    monkeypatch.setattr(Session, "commit", fail_after_storing)

    with caplog.at_level(logging.ERROR), pytest.raises(CommitFailedError):
        register(database, settings, officer, upload_id)

    monkeypatch.undo()
    # The original stays in the store, read-only, with no row naming it.
    assert item_count(database) == 0
    assert len(stored_originals(settings)) == 1
    assert placed[0] in caplog.text
    assert "orphan" in caplog.text
    # The retry gets a new item ID, so it can never collide with the orphan.
    retry = register(database, settings, officer, finished_upload(database, officer, settings))
    assert retry.item.item_id not in placed[0]


# ---------------------------------------------------------------------------
# Acquisition details
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("", None),
        ("   \n ", None),
        ("  Seized at the scene.  ", "Seized at the scene."),
        ("Line one\r\nLine two\rLine three", "Line one\nLine two\nLine three"),
        ("Tab\tseparated", "Tab\tseparated"),
        ("x" * intake.ACQUISITION_DETAILS_MAX_BYTES, "x" * intake.ACQUISITION_DETAILS_MAX_BYTES),
    ],
)
def test_acquisition_details_are_trimmed(value: str | None, expected: str | None) -> None:
    assert intake.clean_acquisition_details(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("x" * (intake.ACQUISITION_DETAILS_MAX_BYTES + 1), id="too-long"),
        # 1366 three-byte characters are 4098 bytes in UTF-8.
        pytest.param(chr(0x30A2) * 1366, id="utf8-bytes"),
        pytest.param("nul" + chr(0), id="nul"),
        pytest.param("bell" + chr(7), id="control"),
        pytest.param("c1" + chr(0x85) + "x", id="c1"),
        pytest.param("hidden" + chr(0x202E) + "txt", id="bidi-override"),
        pytest.param("hidden" + chr(0x2066) + "txt", id="bidi-isolate"),
    ],
)
def test_bad_acquisition_details_are_refused(value: str) -> None:
    with pytest.raises(InvalidRequestError):
        intake.clean_acquisition_details(value)


def test_bad_acquisition_details_stop_intake_before_the_upload_is_claimed(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    upload_id = finished_upload(database, officer, settings)

    with pytest.raises(InvalidRequestError):
        register(database, settings, officer, upload_id, "x" * 5000)

    assert uploads.get_upload(database, officer, upload_id).status == UploadStatus.COMPLETE


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("username", ["officer.one", "investigator.one", "leader.one"])
def test_the_case_team_can_list_items(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    fixed_clock: FixedClock,
    username: str,
) -> None:
    first = register(database, settings, officer, finished_upload(database, officer, settings))
    fixed_clock.advance(60)
    second = register(
        database, settings, officer, finished_upload(database, officer, settings, b"second")
    )

    listed = intake.list_items(database, as_user(fixed_clock, username), CASE)

    assert listed == [first.item, second.item]


def test_an_empty_case_lists_nothing(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    assert intake.list_items(database, officer, CASE) == []


def test_someone_off_the_case_cannot_list(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    create_user: CreateUser,
    fixed_clock: FixedClock,
    admin_ctx: RequestContext,
) -> None:
    create_user("outsider.one")

    with pytest.raises(AuthorizationError, match="not assigned"):
        intake.list_items(database, as_user(fixed_clock, "outsider.one"), CASE)
    with pytest.raises(AuthorizationError):
        intake.list_items(database, admin_ctx, CASE)


@pytest.mark.parametrize("username", ["officer.one", "investigator.one", "leader.one"])
def test_the_case_team_can_open_an_item_version(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    fixed_clock: FixedClock,
    username: str,
) -> None:
    registered = register(database, settings, officer, finished_upload(database, officer, settings))

    detail = intake.get_item_version(
        database, settings, as_user(fixed_clock, username), CASE, registered.item.item_id, 1
    )

    assert detail.item == registered.item
    assert detail.certificate == registered.certificate


def test_opening_an_item_off_the_case_is_refused(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    create_user: CreateUser,
    fixed_clock: FixedClock,
    admin_ctx: RequestContext,
) -> None:
    registered = register(database, settings, officer, finished_upload(database, officer, settings))
    create_user("outsider.one")

    for ctx in (as_user(fixed_clock, "outsider.one"), admin_ctx):
        with pytest.raises(AuthorizationError):
            intake.get_item_version(database, settings, ctx, CASE, registered.item.item_id, 1)


def test_an_unknown_item_version_is_not_found(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    registered = register(database, settings, officer, finished_upload(database, officer, settings))

    with pytest.raises(NotFoundError):
        intake.get_item_version(database, settings, officer, CASE, registered.item.item_id, 2)
    with pytest.raises(NotFoundError):
        intake.get_item_version(database, settings, officer, CASE, "item-0000000000ff", 1)


@pytest.mark.parametrize(
    "tamper",
    [
        pytest.param(lambda text: text.replace('"size":', '"size":1'), id="edited-value"),
        pytest.param(lambda text: text[:-1], id="malformed"),
    ],
)
def test_a_certificate_edited_in_the_database_is_not_served(
    database: Database, settings: Settings, officer: RequestContext, tamper: Any
) -> None:
    registered = register(database, settings, officer, finished_upload(database, officer, settings))
    key = (CASE, registered.item.item_id, 1)
    with database.scope() as session:
        row = session.get(EvidenceItemVersion, key)
        assert row is not None
        tampered = tamper(row.certificate_json)
        assert tampered != row.certificate_json
        row.certificate_json = tampered

    with pytest.raises(StorageError):
        intake.get_item_version(database, settings, officer, CASE, registered.item.item_id, 1)


@pytest.mark.parametrize(("item_id", "version"), [("-not-an-id", 1), ("item-0000000000ff", 0)])
def test_a_malformed_item_or_version_is_refused(
    database: Database, settings: Settings, officer: RequestContext, item_id: str, version: int
) -> None:
    with pytest.raises(InvalidRequestError):
        intake.get_item_version(database, settings, officer, CASE, item_id, version)


# --- indexing after intake (ADL-3) -------------------------------------------

SYNTHETIC_IMAGE = (
    Path(__file__).resolve().parents[3] / "fixtures" / "generated" / "ext4" / "synthetic-8mib.ext4"
)


def indexed_as(coverage: Coverage) -> indexing.IndexResult:
    files = (
        FileEntry(
            path="notes.txt",
            inode=12,
            type=FileType.REGULAR,
            size=5,
            sha256="ab" * 32,
            link_target=None,
        ),
    )
    return indexing.IndexResult(
        coverage=coverage,
        profile=ext4.RAW_EXT4_PROFILE,
        leaf_count=1,
        merkle_root=ext4.root(files),
        files=files,
    )


@pytest.mark.parametrize("coverage", [Coverage.COMPLETE, Coverage.INCOMPLETE])
def test_an_indexed_image_gets_a_signed_inventory_and_an_index_entry(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    monkeypatch: pytest.MonkeyPatch,
    coverage: Coverage,
) -> None:
    monkeypatch.setattr(indexing, "index_staged", lambda *args, **kwargs: indexed_as(coverage))

    result = register(database, settings, officer, finished_upload(database, officer, settings))

    assert result.item.coverage == coverage.value
    certificate = result.certificate
    assert certificate.coverage is coverage
    assert (certificate.profile, certificate.leaf_count) == (ext4.RAW_EXT4_PROFILE, 1)
    inventory = result.inventory
    assert inventory is not None
    assert (inventory.item_id, inventory.image_sha256) == (result.item.item_id, result.item.sha256)
    assert inventory.merkle_root == certificate.merkle_root
    key = server_key(settings, KeyRole.SYSTEM).verification_key()
    assert codec.verify(inventory, key).status is CheckStatus.VERIFIED
    intake_entry, index_entry = log_of(database)[-2:]
    assert intake_entry.action == CustodyAction.INTAKE
    assert index_entry.action == CustodyAction.INDEX
    assert index_entry.result == CustodyResult.SUCCESS
    assert index_entry.details == {
        indexing.COVERAGE_DETAIL: coverage.value,
        indexing.LEAF_COUNT_DETAIL: 1,
        indexing.MERKLE_ROOT_DETAIL: inventory.merkle_root,
    }
    [listed] = intake.list_items(database, officer, CASE)
    assert listed.coverage == coverage.value


def test_a_failure_keeping_the_inventory_registers_nothing(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    upload_id = finished_upload(database, officer, settings)
    monkeypatch.setattr(
        indexing, "index_staged", lambda *args, **kwargs: indexed_as(Coverage.COMPLETE)
    )

    def no_room(*args: Any, **kwargs: Any) -> None:
        raise StorageError("The inventory could not be saved.")

    monkeypatch.setattr(indexing, "save_inventory", no_room)
    entries_before = len(log_of(database))

    with pytest.raises(StorageError):
        register(database, settings, officer, upload_id)

    # The inventory is kept in the same unit of work as the item, so a failure
    # rolls everything back: no item, no stored original, no log entries, and
    # the upload can be registered again.
    assert item_count(database) == 0
    assert stored_originals(settings) == []
    assert len(log_of(database)) == entries_before
    monkeypatch.undo()
    retry = register(database, settings, officer, upload_id)
    assert retry.item.coverage == "opaque"


def test_a_file_that_is_not_ext4_stays_opaque_with_no_index_entry(
    database: Database, settings: Settings, officer: RequestContext
) -> None:
    result = register(database, settings, officer, finished_upload(database, officer, settings))

    assert result.item.coverage == "opaque"
    assert result.inventory is None
    assert log_of(database)[-1].action == CustodyAction.INTAKE


def test_indexing_that_cannot_copy_still_registers_the_item(
    database: Database,
    settings: Settings,
    officer: RequestContext,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(ext4, "is_raw_ext4", lambda image: True)

    def no_copy(source: Path, target: Path, *, size: int, sha256: str) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(indexing, "_copy_checked", no_copy)

    with caplog.at_level(logging.ERROR):
        result = register(database, settings, officer, finished_upload(database, officer, settings))

    assert result.item.coverage == "opaque"
    assert result.certificate.merkle_root is None
    assert result.inventory is None
    assert "Indexing did not run" in caplog.text


@pytest.mark.needs_sleuthkit
def test_the_synthetic_ext4_image_is_registered_complete(
    database: Database, server_settings: Settings, officer: RequestContext
) -> None:
    if not SYNTHETIC_IMAGE.is_file():
        pytest.skip("Build the synthetic ext4 image first (fixtures/README.md).")
    content = SYNTHETIC_IMAGE.read_bytes()
    settings = server_settings.model_copy(update={"upload_free_space_margin_bytes": 0})

    result = register(
        database, settings, officer, finished_upload(database, officer, settings, content)
    )

    assert result.item.coverage == "complete"
    assert result.inventory is not None
    assert result.inventory.leaf_count == len(result.inventory.files) > 0
