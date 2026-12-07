"""Tests for the filesystem evidence store: originals, working copies and export paths.

Owner: Adel Alrashdi (@adel14saad), task ADL-1
Design: A4 views 12 and 13, docs/security.md (uploads and evidence storage)
"""

import hashlib
import os
import stat
from pathlib import Path, PurePosixPath

import pytest

from eviseal.core.errors import ConflictError, InvalidRequestError, StorageError
from eviseal.server.config import Settings
from eviseal.server.storage import evidence_store
from eviseal.server.storage.evidence_store import (
    EvidenceStore,
    FileEvidenceStore,
    open_evidence_store,
)

CASE = "case-001"
ITEM = "item-001"
CONTENT = bytes(range(256)) * 40  # 10 KiB, several values per byte position
DIGEST = hashlib.sha256(CONTENT).hexdigest()
OTHER_DIGEST = hashlib.sha256(b"other bytes").hexdigest()


@pytest.fixture
def store(tmp_path: Path) -> FileEvidenceStore:
    return FileEvidenceStore(tmp_path / "evidence")


@pytest.fixture
def staged(tmp_path: Path) -> Path:
    """A finished upload in a staging folder beside the store, as uploads.py leaves it."""
    folder = tmp_path / "uploads"
    folder.mkdir()
    path = folder / "upload.part"
    path.write_bytes(CONTENT)
    return path


def _store_one(store: FileEvidenceStore, staged: Path) -> Path:
    store.store_original(staged, CASE, ITEM, 1, size=len(CONTENT), sha256=DIGEST)
    return store.original_path(CASE, ITEM, 1)


def _is_read_only(path: Path) -> bool:
    return not path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)


def _force_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make hard links fail, as they do across filesystems."""

    def refuse(self: Path, target: Path) -> None:
        raise OSError(18, "Invalid cross-device link")

    monkeypatch.setattr(Path, "hardlink_to", refuse)


# ---------------------------------------------------------------------------
# Storing originals
# ---------------------------------------------------------------------------


def test_store_original_moves_the_upload_and_returns_what_it_stored(
    store: FileEvidenceStore, staged: Path
) -> None:
    stored = store.store_original(staged, CASE, ITEM, 1, size=len(CONTENT), sha256=DIGEST)

    path = store.original_path(CASE, ITEM, 1)
    assert path.read_bytes() == CONTENT
    assert not staged.exists()
    assert stored.size == len(CONTENT)
    assert stored.sha256 == DIGEST
    assert (stored.case_id, stored.item_id, stored.version) == (CASE, ITEM, 1)
    assert stored.storage_ref == f"originals/{CASE}/{ITEM}-v1"


def test_store_original_copies_when_hard_links_fail(
    store: FileEvidenceStore, staged: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force_copy(monkeypatch)

    path = _store_one(store, staged)

    assert path.read_bytes() == CONTENT
    assert not staged.exists()
    assert _is_read_only(path)


def test_stored_original_is_read_only(store: FileEvidenceStore, staged: Path) -> None:
    path = _store_one(store, staged)

    assert _is_read_only(path)
    with pytest.raises(PermissionError):
        path.open("r+b")


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_stored_original_and_its_folders_are_private(
    store: FileEvidenceStore, staged: Path
) -> None:
    path = _store_one(store, staged)

    assert stat.S_IMODE(path.stat().st_mode) == 0o400
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_store_original_refuses_to_replace_an_existing_original(
    store: FileEvidenceStore, staged: Path, tmp_path: Path
) -> None:
    path = _store_one(store, staged)
    second = tmp_path / "second.part"
    second.write_bytes(b"replacement")

    with pytest.raises(ConflictError, match="already stored"):
        store.store_original(
            second,
            CASE,
            ITEM,
            1,
            size=len(b"replacement"),
            sha256=hashlib.sha256(b"replacement").hexdigest(),
        )

    assert path.read_bytes() == CONTENT
    assert second.exists()


def test_store_original_refuses_to_replace_when_copying(
    store: FileEvidenceStore, staged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _store_one(store, staged)
    _force_copy(monkeypatch)
    second = tmp_path / "second.part"
    second.write_bytes(CONTENT)

    with pytest.raises(ConflictError):
        store.store_original(second, CASE, ITEM, 1, size=len(CONTENT), sha256=DIGEST)

    assert path.read_bytes() == CONTENT
    assert second.exists()


@pytest.mark.parametrize(
    ("size", "sha256"),
    [
        pytest.param(len(CONTENT), OTHER_DIGEST, id="wrong digest"),
        pytest.param(len(CONTENT) - 1, DIGEST, id="file longer than expected"),
        pytest.param(len(CONTENT) + 1, DIGEST, id="file shorter than expected"),
    ],
)
@pytest.mark.parametrize("copy", [False, True], ids=["link", "copy"])
def test_store_original_refuses_a_mismatch_and_keeps_the_upload(
    store: FileEvidenceStore,
    staged: Path,
    monkeypatch: pytest.MonkeyPatch,
    size: int,
    sha256: str,
    copy: bool,
) -> None:
    if copy:
        _force_copy(monkeypatch)

    with pytest.raises(StorageError):
        store.store_original(staged, CASE, ITEM, 1, size=size, sha256=sha256)

    # Nothing is left in the store, and the upload can be claimed again.
    assert not store.original_path(CASE, ITEM, 1).exists()
    assert staged.read_bytes() == CONTENT


def test_store_original_refuses_a_missing_upload(store: FileEvidenceStore, tmp_path: Path) -> None:
    with pytest.raises(StorageError):
        store.store_original(
            tmp_path / "missing.part", CASE, ITEM, 1, size=len(CONTENT), sha256=DIGEST
        )

    assert not store.original_path(CASE, ITEM, 1).exists()


def test_store_original_handles_an_empty_file(store: FileEvidenceStore, tmp_path: Path) -> None:
    empty = tmp_path / "empty.part"
    empty.write_bytes(b"")

    stored = store.store_original(
        empty, CASE, ITEM, 1, size=0, sha256=hashlib.sha256(b"").hexdigest()
    )

    assert stored.size == 0
    assert store.original_path(CASE, ITEM, 1).read_bytes() == b""


def test_store_original_keeps_versions_and_cases_apart(
    store: FileEvidenceStore, tmp_path: Path
) -> None:
    for case_id, version in [(CASE, 1), (CASE, 2), ("case-002", 1)]:
        source = tmp_path / f"{case_id}-{version}.part"
        content = f"{case_id} v{version}".encode()
        source.write_bytes(content)
        store.store_original(
            source,
            case_id,
            ITEM,
            version,
            size=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
        )

    assert store.original_path(CASE, ITEM, 2).read_bytes() == f"{CASE} v2".encode()
    assert store.original_path("case-002", ITEM, 1).read_bytes() == b"case-002 v1"


def test_store_original_does_not_read_the_whole_file_at_once(
    store: FileEvidenceStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Three chunks of the default size, read through digest_stream and
    # copyfileobj only. A read with no size, or a larger one, fails the test.
    chunk = evidence_store.codec.DEFAULT_CHUNK_SIZE
    content = os.urandom(3 * chunk + 1)
    source = tmp_path / "large.part"
    source.write_bytes(content)
    _force_copy(monkeypatch)
    real_open = Path.open
    sizes: list[int] = []

    def tracking_open(self: Path, mode: str = "r", *args: object, **kwargs: object) -> object:
        handle = real_open(self, mode, *args, **kwargs)  # type: ignore[call-overload]
        if "r" not in mode or "b" not in mode:
            return handle
        real_read = handle.read

        def read(size: int = -1) -> bytes:
            assert 0 < size <= chunk, "read the whole file at once"
            sizes.append(size)
            return bytes(real_read(size))

        handle.read = read
        return handle

    monkeypatch.setattr(Path, "open", tracking_open)

    store.store_original(
        source, CASE, ITEM, 1, size=len(content), sha256=hashlib.sha256(content).hexdigest()
    )

    assert sizes


# ---------------------------------------------------------------------------
# Reading and checking originals
# ---------------------------------------------------------------------------


def test_open_original_is_read_only(store: FileEvidenceStore, staged: Path) -> None:
    _store_one(store, staged)

    with store.open_original(CASE, ITEM, 1) as handle:
        assert handle.read() == CONTENT
        assert not handle.writable()


def test_open_original_refuses_a_missing_original(store: FileEvidenceStore) -> None:
    with pytest.raises(StorageError) as caught:
        store.open_original(CASE, ITEM, 1)

    # Messages name IDs, never internal paths.
    assert str(store.root) not in str(caught.value)


def test_verify_original_accepts_an_unchanged_original(
    store: FileEvidenceStore, staged: Path
) -> None:
    _store_one(store, staged)

    store.verify_original(CASE, ITEM, 1, size=len(CONTENT), sha256=DIGEST)


def test_verify_original_detects_a_changed_original(store: FileEvidenceStore, staged: Path) -> None:
    path = _store_one(store, staged)
    # Simulate tampering outside eviSeal, which must lift the read-only flag first.
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    path.write_bytes(b"X" + CONTENT[1:])

    with pytest.raises(StorageError, match="does not match") as caught:
        store.verify_original(CASE, ITEM, 1, size=len(CONTENT), sha256=DIGEST)

    assert str(store.root) not in str(caught.value)


def test_verify_original_refuses_a_missing_original(store: FileEvidenceStore) -> None:
    with pytest.raises(StorageError):
        store.verify_original(CASE, ITEM, 1, size=len(CONTENT), sha256=DIGEST)


# ---------------------------------------------------------------------------
# Working copies
# ---------------------------------------------------------------------------


def test_create_working_copy_copies_and_leaves_the_original(
    store: FileEvidenceStore, staged: Path
) -> None:
    original = _store_one(store, staged)

    copy = store.create_working_copy(CASE, ITEM, 1, "release-001", size=len(CONTENT), sha256=DIGEST)

    assert copy == store.root / "working" / CASE / "release-001"
    assert copy.read_bytes() == CONTENT
    assert original.read_bytes() == CONTENT
    assert _is_read_only(original)
    assert not _is_read_only(copy)


def test_create_working_copy_refuses_to_overwrite(store: FileEvidenceStore, staged: Path) -> None:
    _store_one(store, staged)
    copy = store.create_working_copy(CASE, ITEM, 1, "release-001", size=len(CONTENT), sha256=DIGEST)
    copy.write_bytes(b"edited by the investigator")

    with pytest.raises(ConflictError):
        store.create_working_copy(CASE, ITEM, 1, "release-001", size=len(CONTENT), sha256=DIGEST)

    assert copy.read_bytes() == b"edited by the investigator"


def test_create_working_copy_refuses_a_changed_original(
    store: FileEvidenceStore, staged: Path
) -> None:
    _store_one(store, staged)

    with pytest.raises(StorageError):
        store.create_working_copy(
            CASE, ITEM, 1, "release-001", size=len(CONTENT), sha256=OTHER_DIGEST
        )

    assert not (store.root / "working" / CASE / "release-001").exists()


def test_create_working_copy_refuses_a_missing_original(store: FileEvidenceStore) -> None:
    with pytest.raises(StorageError):
        store.create_working_copy(CASE, ITEM, 1, "release-001", size=len(CONTENT), sha256=DIGEST)

    assert not (store.root / "working" / CASE / "release-001").exists()


# ---------------------------------------------------------------------------
# Export paths
# ---------------------------------------------------------------------------


def test_new_export_path_is_under_exports_and_new(store: FileEvidenceStore) -> None:
    path = store.new_export_path(CASE, "transfer-001")

    assert path == store.root / "exports" / CASE / "transfer-001.zip"
    assert path.parent.is_dir()
    assert not path.exists()


def test_new_export_path_refuses_an_existing_export(store: FileEvidenceStore) -> None:
    path = store.new_export_path(CASE, "transfer-001")
    path.write_bytes(b"PK finished export")

    with pytest.raises(ConflictError, match="never overwritten"):
        store.new_export_path(CASE, "transfer-001")

    assert path.read_bytes() == b"PK finished export"


def test_an_export_cannot_be_written_twice(store: FileEvidenceStore) -> None:
    # The package builder opens the path exclusively, so a second writer that
    # got the same path before the first finished still cannot replace it.
    path = store.new_export_path(CASE, "transfer-001")
    with path.open("xb") as first:
        first.write(b"PK first")

    with pytest.raises(FileExistsError), path.open("xb"):
        pass

    assert path.read_bytes() == b"PK first"


# ---------------------------------------------------------------------------
# IDs and paths
# ---------------------------------------------------------------------------

UNSAFE_IDS = [
    pytest.param("../escape", id="parent folder"),
    pytest.param("..", id="dots only"),
    pytest.param("a/b", id="forward slash"),
    pytest.param("a\\b", id="backslash"),
    pytest.param("C:evil", id="drive letter"),
    pytest.param("/etc/passwd", id="absolute"),
    pytest.param("", id="empty"),
    pytest.param("CON", id="Windows device name"),
    pytest.param("name.", id="trailing dot"),
    pytest.param("a" * 129, id="too long"),
    pytest.param("caf" + chr(0xE9), id="non-ASCII"),
]


@pytest.mark.parametrize("bad_id", UNSAFE_IDS)
def test_every_method_refuses_an_unsafe_id_before_touching_the_disk(
    store: FileEvidenceStore, staged: Path, bad_id: str
) -> None:
    calls = [
        lambda: store.original_path(bad_id, ITEM, 1),
        lambda: store.original_path(CASE, bad_id, 1),
        lambda: store.store_original(staged, bad_id, ITEM, 1, size=len(CONTENT), sha256=DIGEST),
        lambda: store.open_original(CASE, bad_id, 1),
        lambda: store.verify_original(bad_id, ITEM, 1, size=len(CONTENT), sha256=DIGEST),
        lambda: store.create_working_copy(CASE, ITEM, 1, bad_id, size=len(CONTENT), sha256=DIGEST),
        lambda: store.new_export_path(CASE, bad_id),
        lambda: store.new_export_path(bad_id, "transfer-001"),
    ]
    for call in calls:
        with pytest.raises(InvalidRequestError):
            call()

    assert not store.root.exists()
    assert staged.read_bytes() == CONTENT


@pytest.mark.parametrize("version", [0, -1, True, 1.0, "1", 2**53])
def test_store_refuses_a_malformed_version(
    store: FileEvidenceStore, staged: Path, version: object
) -> None:
    with pytest.raises(InvalidRequestError):
        store.original_path(CASE, ITEM, version)  # type: ignore[arg-type]
    with pytest.raises(InvalidRequestError):
        store.store_original(staged, CASE, ITEM, version, size=len(CONTENT), sha256=DIGEST)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("size", "sha256"),
    [
        pytest.param(-1, DIGEST, id="negative size"),
        pytest.param(True, DIGEST, id="bool size"),
        pytest.param(len(CONTENT), DIGEST.upper(), id="uppercase digest"),
        pytest.param(len(CONTENT), DIGEST[:-1], id="short digest"),
        pytest.param(len(CONTENT), "g" * 64, id="not hex"),
    ],
)
def test_store_refuses_a_malformed_expected_value(
    store: FileEvidenceStore, staged: Path, size: int, sha256: str
) -> None:
    with pytest.raises(InvalidRequestError):
        store.store_original(staged, CASE, ITEM, 1, size=size, sha256=sha256)

    assert staged.read_bytes() == CONTENT


def test_paths_stay_under_the_store_root(store: FileEvidenceStore) -> None:
    root = store.root.resolve()
    paths = [
        store.original_path(CASE, "a.b_c-d", 2**53 - 1),
        store.new_export_path(CASE, "transfer.1"),
    ]
    for path in paths:
        assert path.resolve().is_relative_to(root)


def test_storage_ref_uses_forward_slashes(store: FileEvidenceStore, staged: Path) -> None:
    stored = store.store_original(staged, CASE, ITEM, 3, size=len(CONTENT), sha256=DIGEST)

    assert "\\" not in stored.storage_ref
    assert PurePosixPath(stored.storage_ref).parts == ("originals", CASE, f"{ITEM}-v3")


# ---------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------


def test_open_evidence_store_uses_the_evidence_dir(server_settings: Settings) -> None:
    store: EvidenceStore = open_evidence_store(server_settings)

    assert isinstance(store, FileEvidenceStore)
    assert store.root == server_settings.evidence_dir


def test_a_working_copy_is_removed_even_when_read_only(
    store: FileEvidenceStore, staged: Path
) -> None:
    _store_one(store, staged)
    copy = store.create_working_copy(CASE, ITEM, 1, "copy-1", size=len(CONTENT), sha256=DIGEST)
    copy.chmod(stat.S_IRUSR)

    store.remove_working_copy(CASE, "copy-1")

    assert not copy.exists()
    assert store.original_path(CASE, ITEM, 1).read_bytes() == CONTENT


def test_removing_a_missing_working_copy_is_not_an_error(store: FileEvidenceStore) -> None:
    store.remove_working_copy(CASE, "never-made")


def test_removing_a_working_copy_checks_the_ids(store: FileEvidenceStore) -> None:
    with pytest.raises(InvalidRequestError):
        store.remove_working_copy(CASE, "../originals")
