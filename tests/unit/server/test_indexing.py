"""Tests for the indexing service: isolated copies, coverage and stored inventories.

Owner: Adel Alrashdi (@adel14saad), task ADL-3
Design: A4 section 3.4, Appendix B.7, docs/records.md (intake certificate and inventory)
"""

import hashlib
import stat
from datetime import datetime
from pathlib import Path

import pytest

from eviseal.core import codec, ext4
from eviseal.core.errors import ConflictError, InvalidRequestError, UnsafeInputError
from eviseal.core.keys import KeyRole
from eviseal.core.records import Coverage, FileEntry, FileType, Inventory
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import EvidenceItem, EvidenceItemVersion, ItemInventory
from eviseal.server.db.session import Database
from eviseal.server.services import indexing
from eviseal.server.signing import server_key

CASE = "case-001"
ITEM = "item-001"
NOW = datetime.fromisoformat("2026-12-07T09:30:00+00:00")
CONTENT = b"not an ext4 image" * 100
DIGEST = hashlib.sha256(CONTENT).hexdigest()
SYNTHETIC_IMAGE = (
    Path(__file__).resolve().parents[3] / "fixtures" / "generated" / "ext4" / "synthetic-8mib.ext4"
)


def entry(path: str, inode: int = 12) -> FileEntry:
    return FileEntry(
        path=path,
        inode=inode,
        type=FileType.REGULAR,
        size=1,
        sha256="ab" * 32,
        link_target=None,
    )


def staged_file(tmp_path: Path, content: bytes = CONTENT) -> Path:
    path = tmp_path / "upload.part"
    path.write_bytes(content)
    return path


def staged_settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=tmp_path / "data")


@pytest.fixture
def ext4_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A file that index_copy takes for an ext4 image."""
    monkeypatch.setattr(ext4, "is_raw_ext4", lambda image: True)
    path = tmp_path / "copy"
    path.write_bytes(b"x")
    return path


# --- index_copy and index_image ----------------------------------------------


def test_a_file_that_is_not_ext4_is_opaque(tmp_path: Path) -> None:
    path = tmp_path / "copy"
    path.write_bytes(CONTENT)

    assert indexing.index_copy(path) == indexing.IndexResult(Coverage.OPAQUE)


def test_missing_tools_leave_the_image_opaque(
    ext4_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing(image: Path, profile: str, *, time_limit: float) -> ext4.Listing:
        raise ext4.ToolsMissingError("The Sleuth Kit is not installed: fls.")

    monkeypatch.setattr(ext4, "enumerate_files", missing)

    assert indexing.index_copy(ext4_copy).coverage is Coverage.OPAQUE


def test_a_complete_listing_gives_the_values_to_bind(
    ext4_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = [entry("a.txt"), entry("b.txt", 13)]
    monkeypatch.setattr(
        ext4, "enumerate_files", lambda image, profile, *, time_limit: ext4.Listing(files, True)
    )

    result = indexing.index_copy(ext4_copy)

    assert result == indexing.IndexResult(
        coverage=Coverage.COMPLETE,
        profile=ext4.RAW_EXT4_PROFILE,
        leaf_count=2,
        merkle_root=ext4.root(files),
        files=tuple(files),
    )


def test_an_incomplete_listing_keeps_what_was_read(
    ext4_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    listing = ext4.Listing([entry("a.txt")], complete=False, problems=("icat ran out of time.",))
    monkeypatch.setattr(ext4, "enumerate_files", lambda image, profile, *, time_limit: listing)

    result = indexing.index_copy(ext4_copy)

    assert result.coverage is Coverage.INCOMPLETE
    assert result.leaf_count == 1


def test_an_image_with_too_many_files_is_incomplete_and_empty(
    ext4_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def too_many(image: Path, profile: str, *, time_limit: float) -> ext4.Listing:
        raise UnsafeInputError("The image has more than 100000 files.")

    monkeypatch.setattr(ext4, "enumerate_files", too_many)

    result = indexing.index_copy(ext4_copy)

    assert result.coverage is Coverage.INCOMPLETE
    assert (result.leaf_count, result.files) == (0, ())
    assert result.merkle_root == ext4.root([])


def test_the_tools_read_a_read_only_copy_that_is_deleted_afterwards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ext4, "is_raw_ext4", lambda image: True)
    source = staged_file(tmp_path)
    seen: list[Path] = []

    def look(image: Path, *, time_limit: float) -> indexing.IndexResult:
        seen.append(image)
        assert image != source
        assert image.read_bytes() == CONTENT
        assert not image.stat().st_mode & stat.S_IWUSR
        return indexing.OPAQUE

    monkeypatch.setattr(indexing, "index_copy", look)

    result = indexing.index_staged(
        source, staged_settings(tmp_path), size=len(CONTENT), sha256=DIGEST
    )

    assert result.coverage is Coverage.OPAQUE
    assert len(seen) == 1
    assert not seen[0].parent.exists()
    assert source.read_bytes() == CONTENT


def test_the_copy_is_deleted_when_indexing_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ext4, "is_raw_ext4", lambda image: True)
    seen: list[Path] = []

    def fail(image: Path, *, time_limit: float) -> indexing.IndexResult:
        seen.append(image)
        raise RuntimeError("boom")

    monkeypatch.setattr(indexing, "index_copy", fail)

    with pytest.raises(RuntimeError):
        indexing.index_staged(
            staged_file(tmp_path), staged_settings(tmp_path), size=len(CONTENT), sha256=DIGEST
        )
    assert not seen[0].parent.exists()


def test_a_copy_that_does_not_match_is_not_indexed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ext4, "is_raw_ext4", lambda image: True)
    monkeypatch.setattr(indexing, "index_copy", lambda image, *, time_limit: pytest.fail())
    settings = staged_settings(tmp_path)

    result = indexing.index_staged(
        staged_file(tmp_path), settings, size=len(CONTENT), sha256="00" * 32
    )

    assert result == indexing.OPAQUE
    assert list((settings.data_dir / indexing.INDEXING_DIR).iterdir()) == []


def test_a_file_that_is_not_ext4_is_never_copied(tmp_path: Path) -> None:
    settings = staged_settings(tmp_path)

    result = indexing.index_staged(
        staged_file(tmp_path), settings, size=len(CONTENT), sha256=DIGEST
    )

    assert result == indexing.OPAQUE
    assert not (settings.data_dir / indexing.INDEXING_DIR).exists()


@pytest.mark.needs_sleuthkit
def test_the_synthetic_image_is_indexed_complete(tmp_path: Path) -> None:
    if not SYNTHETIC_IMAGE.is_file():
        pytest.skip("Build the synthetic ext4 image first (fixtures/README.md).")
    content = SYNTHETIC_IMAGE.read_bytes()

    result = indexing.index_staged(
        staged_file(tmp_path, content),
        staged_settings(tmp_path),
        size=len(content),
        sha256=hashlib.sha256(content).hexdigest(),
    )

    assert result.coverage is Coverage.COMPLETE
    assert result.leaf_count == len(result.files) > 0


# --- signed inventories ------------------------------------------------------


@pytest.fixture
def indexed_version(database: Database, case_with_team: str) -> None:
    """An item version for an inventory to point at."""
    with database.scope() as session:
        session.add(EvidenceItem(case_id=CASE, item_id=ITEM, created_at=NOW))
        session.flush()
        session.add(
            EvidenceItemVersion(
                case_id=CASE,
                item_id=ITEM,
                version=1,
                file_name="disk.ext4",
                size=len(CONTENT),
                sha256=DIGEST,
                officer="officer.one",
                intake_time=NOW,
                coverage="opaque",
                profile=None,
                leaf_count=None,
                merkle_root=None,
                certificate_json="{}",
                storage_ref=f"originals/{CASE}/{ITEM}-v1",
                acquisition_details=None,
                upload_id=None,
            )
        )


def complete_result() -> indexing.IndexResult:
    files = (entry("a.txt"), entry("b.txt", 13))
    return indexing.IndexResult(
        coverage=Coverage.COMPLETE,
        profile=ext4.RAW_EXT4_PROFILE,
        leaf_count=2,
        merkle_root=ext4.root(files),
        files=files,
    )


def test_an_inventory_is_signed_stored_and_read_back(
    database: Database, server_settings: Settings, indexed_version: None
) -> None:
    key = server_key(server_settings, KeyRole.SYSTEM)
    inventory = indexing.build_inventory(CASE, ITEM, 1, DIGEST, complete_result(), key)

    with database.scope() as session:
        indexing.save_inventory(session, inventory, Coverage.COMPLETE, NOW)

    with database.scope() as session:
        loaded = indexing.load_inventory(session, CASE, ITEM, 1)
        row = session.get(ItemInventory, (CASE, ITEM, 1))
        assert row is not None
        assert row.coverage == "complete"
        assert row.leaf_count == 2
        assert row.inventory_json.encode("utf-8") == codec.canonicalize(inventory)
    assert loaded == inventory
    assert codec.verify(loaded, key.verification_key()).status is CheckStatus.VERIFIED


def test_a_version_has_one_inventory(
    database: Database, server_settings: Settings, indexed_version: None
) -> None:
    key = server_key(server_settings, KeyRole.SYSTEM)
    inventory = indexing.build_inventory(CASE, ITEM, 1, DIGEST, complete_result(), key)
    with database.scope() as session:
        indexing.save_inventory(session, inventory, Coverage.COMPLETE, NOW)

    with pytest.raises(ConflictError), database.scope() as session:
        indexing.save_inventory(session, inventory, Coverage.COMPLETE, NOW)


def test_a_version_without_an_inventory_reads_as_none(
    database: Database, indexed_version: None
) -> None:
    with database.scope() as session:
        assert indexing.load_inventory(session, CASE, ITEM, 1) is None


def test_an_opaque_result_has_no_inventory(server_settings: Settings) -> None:
    key = server_key(server_settings, KeyRole.SYSTEM)

    with pytest.raises(InvalidRequestError):
        indexing.build_inventory(CASE, ITEM, 1, DIGEST, indexing.OPAQUE, key)


def test_the_inventory_names_the_image_and_profile(server_settings: Settings) -> None:
    key = server_key(server_settings, KeyRole.SYSTEM)

    inventory = indexing.build_inventory(CASE, ITEM, 1, DIGEST, complete_result(), key)

    assert isinstance(inventory, Inventory)
    assert (inventory.image_sha256, inventory.profile, inventory.leaf_count) == (
        DIGEST,
        ext4.RAW_EXT4_PROFILE,
        2,
    )
    assert inventory.signer_key_id == key.key_id
