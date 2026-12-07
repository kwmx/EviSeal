"""ext4 indexing at intake: list an image's files, then sign and keep its inventory.

Intake calls index_staged after hashing a finished upload and before signing
the certificate, inside the same unit of work:

    1. A file that does not start with an ext4 superblock is opaque and is
       never copied. Only the first 100 bytes of its superblock are read.
    2. The file is copied into its own folder under ``<data_dir>/indexing``.
       The copy is hashed as it is written and must match the size and
       SHA-256 intake measured, then it is made read-only. No tool ever reads
       the staged upload or a stored original.
    3. eviseal.core.ext4.enumerate_files lists the copy under raw-ext4-1 within
       a time limit. A tool error, a timeout or a path that could not be read
       makes coverage incomplete; it never fails the intake. If The Sleuth Kit
       is missing or the copy cannot be made, indexing does not run and the
       item is opaque.
    4. The copy and its folder are deleted whatever happened.

The intake certificate then binds the coverage, profile, leaf count and Merkle
root (A4 section 3.4). For an indexed image intake also signs the Inventory
with build_inventory, keeps it with save_inventory and logs an ``index``
entry. A receiver reads the coverage from the certificate, which is why the
values are bound there and not only in a later inventory: the Inventory record
has no coverage field, and image claims need it to tell I1a from I1b.

The case stays locked while the tools run. The time limit bounds that, and a
file that is not ext4 adds no time.

These functions do not check who is asking: intake has already checked that
the caller is a seizing officer on the case.

Owner: Adel Alrashdi (@adel14saad), task ADL-3
Design: A4 section 3.4, Appendix B.7, view 08, docs/records.md (raw-ext4-1 profile)
"""

import io
import logging
import shutil
import stat
import tempfile
from collections.abc import Buffer
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Final

from sqlalchemy.orm import Session

from eviseal.core import codec, ext4
from eviseal.core.constants import MAX_INVENTORY_BYTES
from eviseal.core.errors import (
    ConflictError,
    InvalidRequestError,
    StorageError,
    UnsafeInputError,
)
from eviseal.core.keys import SigningKey
from eviseal.core.records import Coverage, FileEntry, Inventory
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import ItemInventory

logger = logging.getLogger(__name__)

# Time allowed for listing one image, tools included.
INDEX_TIME_LIMIT_SECONDS: Final = ext4.LISTING_TIME_LIMIT_SECONDS
# Folder under Settings.data_dir for the copies the tools read.
INDEXING_DIR: Final = "indexing"
# Custody details of an index entry.
COVERAGE_DETAIL: Final = "coverage"
LEAF_COUNT_DETAIL: Final = "leaf_count"
MERKLE_ROOT_DETAIL: Final = "merkle_root"
_COPY_CHUNK: Final = 1024 * 1024


@dataclass(frozen=True)
class IndexResult:
    """What indexing found, in the fields the intake certificate binds.

    An opaque result has no profile, leaf count, root or files. Any other
    result has all four, even when the listing is incomplete.
    """

    coverage: Coverage
    profile: str | None = None
    leaf_count: int | None = None
    merkle_root: str | None = None
    files: tuple[FileEntry, ...] = ()


OPAQUE: Final = IndexResult(Coverage.OPAQUE)


def index_staged(
    source: Path,
    settings: Settings,
    *,
    size: int,
    sha256: str,
    time_limit: float = INDEX_TIME_LIMIT_SECONDS,
) -> IndexResult:
    """Index a file intake has hashed, from an isolated read-only copy.

    Args:
        source: The staged upload. It is only read.
        settings: Where the copy goes (``<data_dir>/indexing``).
        size: The length intake measured.
        sha256: The SHA-256 intake measured.
        time_limit: Seconds allowed for the listing.

    Returns:
        The coverage and, unless it is opaque, the values the certificate binds.
    """
    if not ext4.is_raw_ext4(source):
        return OPAQUE
    try:
        parent = settings.data_dir / INDEXING_DIR
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        folder = Path(tempfile.mkdtemp(dir=parent))
    except OSError:
        logger.error("Indexing did not run: no folder for the image copy.")
        return OPAQUE
    try:
        copy = folder / "image"
        try:
            _copy_checked(source, copy, size=size, sha256=sha256)
        except (OSError, StorageError) as exc:
            logger.error("Indexing did not run: %s", type(exc).__name__)
            return OPAQUE
        copy.chmod(stat.S_IRUSR)
        result = index_copy(copy, time_limit=time_limit)
    finally:
        _remove_folder(folder)
    logger.info("Indexed an image: %s, %s files.", result.coverage, result.leaf_count or 0)
    return result


def index_copy(image: Path, *, time_limit: float = INDEX_TIME_LIMIT_SECONDS) -> IndexResult:
    """Index an image copy that the caller has already isolated.

    Never pass a stored original: the tools read the file named here.
    """
    if not ext4.is_raw_ext4(image):
        return OPAQUE
    profile = ext4.RAW_EXT4_PROFILE
    try:
        listing = ext4.enumerate_files(image, profile, time_limit=time_limit)
    except ext4.ToolsMissingError as exc:
        logger.warning("Indexing did not run: %s", exc)
        return OPAQUE
    except UnsafeInputError as exc:
        logger.warning("Indexing stopped: %s", exc)
        listing = ext4.Listing([], complete=False, problems=(str(exc),))
    for problem in listing.problems:
        logger.warning("Indexing could not read part of an image: %s", problem)
    files = tuple(listing.entries)
    return IndexResult(
        coverage=Coverage.COMPLETE if listing.complete else Coverage.INCOMPLETE,
        profile=profile,
        leaf_count=len(files),
        merkle_root=ext4.root(files),
        files=files,
    )


def build_inventory(
    case_id: str,
    item_id: str,
    version: int,
    image_sha256: str,
    result: IndexResult,
    key: SigningKey,
) -> Inventory:
    """Return the Inventory record for ``result``, signed with the system key.

    Raises:
        InvalidRequestError: If ``result`` is opaque, which has no inventory.
        SigningError: If signing fails.
    """
    if result.profile is None or result.leaf_count is None or result.merkle_root is None:
        raise InvalidRequestError("An opaque item has no inventory.")
    inventory = Inventory(
        case_id=case_id,
        item_id=item_id,
        version=version,
        image_sha256=image_sha256,
        profile=result.profile,
        leaf_count=result.leaf_count,
        merkle_root=result.merkle_root,
        files=list(result.files),
        signer_key_id=key.key_id,
    )
    return codec.sign(inventory, key)


def save_inventory(
    session: Session, inventory: Inventory, coverage: Coverage, indexed_at: datetime
) -> ItemInventory:
    """Store a signed inventory for its item version, which has none yet.

    The row keeps the exact canonical bytes. An inventory larger than
    MAX_INVENTORY_BYTES is still kept, with a warning: a receiver could not
    read it, so the package builder will refuse to export it.

    Raises:
        ConflictError: If the version already has an inventory. It is kept.
    """
    key = (inventory.case_id, inventory.item_id, inventory.version)
    if session.get(ItemInventory, key) is not None:
        raise ConflictError(
            f"Item {inventory.item_id} version {inventory.version} already has an inventory."
        )
    data = codec.canonicalize(inventory)
    if len(data) > MAX_INVENTORY_BYTES:
        logger.warning(
            "The inventory of item %s version %s is %s bytes, over the export limit.",
            inventory.item_id,
            inventory.version,
            len(data),
        )
    row = ItemInventory(
        case_id=inventory.case_id,
        item_id=inventory.item_id,
        version=inventory.version,
        coverage=coverage.value,
        profile=inventory.profile,
        leaf_count=inventory.leaf_count,
        merkle_root=inventory.merkle_root,
        indexed_at=indexed_at,
        inventory_json=data.decode("utf-8"),
    )
    session.add(row)
    session.flush()
    return row


def load_inventory(session: Session, case_id: str, item_id: str, version: int) -> Inventory | None:
    """Return the stored inventory of an item version, or None if it has none."""
    row = session.get(ItemInventory, (case_id, item_id, version))
    if row is None:
        return None
    return codec.parse_record(row.inventory_json.encode("utf-8"), Inventory)


def _copy_checked(source: Path, target: Path, *, size: int, sha256: str) -> None:
    """Copy ``source`` to a new file, hashing as it goes, and check the result.

    Raises:
        StorageError: If the copy differs from the size or SHA-256 given.
        OSError: If a file cannot be read or written.
    """
    with source.open("rb") as reader, target.open("xb") as writer:
        copied, length = codec.digest_stream(
            io.BufferedReader(_Copy(reader, writer), _COPY_CHUNK), chunk_size=_COPY_CHUNK
        )
    if length != size or copied != sha256:
        raise StorageError("The image copy does not match the file intake hashed.")


def _remove_folder(folder: Path) -> None:
    """Delete a copy folder, even with a read-only file inside."""
    try:
        for path in folder.iterdir():
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    shutil.rmtree(folder, ignore_errors=True)
    if folder.exists():
        logger.warning("Could not delete an image copy used for indexing.")


class _Copy(io.RawIOBase):
    """Read the source for hashing, writing every chunk to the copy as it goes."""

    def __init__(self, source: BinaryIO, target: BinaryIO) -> None:
        super().__init__()
        self._source = source
        self._target = target

    def readable(self) -> bool:
        """Return True: this is a read stream."""
        return True

    def readinto(self, buffer: Buffer, /) -> int:
        """Copy the next chunk of the source into ``buffer`` and the copy."""
        view = memoryview(buffer).cast("B")
        chunk = self._source.read(len(view))
        view[: len(chunk)] = chunk
        self._target.write(chunk)
        return len(chunk)
