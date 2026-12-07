"""ext4 indexing of stored images: list the files, then sign and keep the inventory.

index_image runs on one stored item version:

    1. A file that does not start with an ext4 superblock is opaque and is
       never copied. Only the first 100 bytes of its superblock are read.
    2. The store copies the original into the working area and checks the copy
       against the certificate's size and SHA-256. The copy is made read-only,
       and the original is never handed to a tool.
    3. eviseal.core.ext4.enumerate_files lists the copy under raw-ext4-1 within
       a time limit. A tool error, a timeout or a path that could not be read
       makes coverage incomplete; it never fails the intake. Without The
       Sleuth Kit indexing does not run and the item stays opaque.
    4. The copy is deleted whatever happened.

index_item is what intake calls once the item is committed. It runs
index_image and, unless the item is opaque, signs an Inventory record with the
system key, keeps it in the inventories table and logs an ``index`` custody
entry, all in one unit of work. The intake certificate stays as issued: it
says opaque, and the linked inventory carries the profile, leaf count and
Merkle root (docs/records.md, intake certificate and inventory). Indexing
after the commit keeps the case unlocked while the tools run.

These functions do not check who is asking: intake has already checked that
the caller is a seizing officer on the case.

Owner: Adel Alrashdi (@adel14saad), task ADL-3
Design: A4 section 3.4, Appendix B.7, view 08, docs/records.md (raw-ext4-1 profile)
"""

import logging
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final
from uuid import uuid4

from sqlalchemy.orm import Session

from eviseal.core import codec, ext4
from eviseal.core.constants import MAX_INVENTORY_BYTES
from eviseal.core.errors import (
    ConflictError,
    EvisealError,
    InvalidRequestError,
    UnsafeInputError,
)
from eviseal.core.keys import KeyRole, SigningKey
from eviseal.core.records import (
    Coverage,
    CustodyAction,
    CustodyResult,
    FileEntry,
    Inventory,
)
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import ItemInventory
from eviseal.server.db.session import Database
from eviseal.server.services import approvals, custody_log
from eviseal.server.services.context import RequestContext
from eviseal.server.signing import server_key
from eviseal.server.storage.evidence_store import EvidenceStore, open_evidence_store

logger = logging.getLogger(__name__)

# Time allowed for listing one image, tools included.
INDEX_TIME_LIMIT_SECONDS: Final = ext4.LISTING_TIME_LIMIT_SECONDS
# Custody details of an index entry.
COVERAGE_DETAIL: Final = "coverage"
LEAF_COUNT_DETAIL: Final = "leaf_count"
MERKLE_ROOT_DETAIL: Final = "merkle_root"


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


def index_item(
    db: Database,
    settings: Settings,
    ctx: RequestContext,
    *,
    case_id: str,
    item_id: str,
    version: int,
    size: int,
    sha256: str,
) -> tuple[Coverage, Inventory | None]:
    """Index a committed item version and keep its signed inventory.

    Called by intake after its commit. A failure here never undoes the
    intake: if the copy cannot be made the item stays opaque, and the error
    is logged by IDs only.

    Returns:
        The item's coverage, and its inventory unless it is opaque.

    Raises:
        StorageError: If the inventory or its custody entry cannot be saved.
        KeyMaterialError: If the system key cannot be loaded.
    """
    try:
        result = index_image(
            open_evidence_store(settings), case_id, item_id, version, size=size, sha256=sha256
        )
    except EvisealError as exc:
        logger.error(
            "Indexing did not run for case %s item %s version %s: %s",
            case_id,
            item_id,
            version,
            type(exc).__name__,
        )
        return Coverage.OPAQUE, None
    if result.coverage is Coverage.OPAQUE:
        return Coverage.OPAQUE, None
    with db.scope() as session:
        approvals.lock_case(session, case_id)
        inventory = build_inventory(
            case_id, item_id, version, sha256, result, server_key(settings, KeyRole.SYSTEM)
        )
        save_inventory(session, inventory, result.coverage, ctx.clock.now())
        custody_log.record(
            session,
            settings,
            custody_log.new_event(
                ctx,
                case_id=case_id,
                action=CustodyAction.INDEX,
                result=CustodyResult.SUCCESS,
                item_id=item_id,
                version=version,
                details={
                    COVERAGE_DETAIL: result.coverage.value,
                    LEAF_COUNT_DETAIL: inventory.leaf_count,
                    MERKLE_ROOT_DETAIL: inventory.merkle_root,
                },
            ),
        )
    return result.coverage, inventory


def index_image(
    store: EvidenceStore,
    case_id: str,
    item_id: str,
    version: int,
    *,
    size: int,
    sha256: str,
    time_limit: float = INDEX_TIME_LIMIT_SECONDS,
) -> IndexResult:
    """Index one stored item version from an isolated, read-only copy.

    Args:
        store: The evidence store that holds the original.
        case_id: The item's case.
        item_id: The item.
        version: The item version.
        size: The original's size from its certificate (or from intake).
        sha256: The original's SHA-256 from its certificate (or from intake).
        time_limit: Seconds allowed for the listing.

    Returns:
        The coverage and, unless it is opaque, the inventory values.

    Raises:
        InvalidRequestError: If an ID, the version, the size or the digest is
            malformed.
        StorageError: If the copy cannot be made or does not match.
    """
    if not ext4.is_raw_ext4(store.original_path(case_id, item_id, version)):
        return OPAQUE
    copy_id = f"index-{uuid4().hex}"
    copy = store.create_working_copy(case_id, item_id, version, copy_id, size=size, sha256=sha256)
    try:
        copy.chmod(stat.S_IRUSR)
        result = index_copy(copy, time_limit=time_limit)
    finally:
        store.remove_working_copy(case_id, copy_id)
    logger.info(
        "Indexed case %s item %s version %s: %s, %s files.",
        case_id,
        item_id,
        version,
        result.coverage,
        result.leaf_count or 0,
    )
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
