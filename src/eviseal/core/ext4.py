"""Ext4Inventory: file index of a raw ext4 image and checks of extraction claims.

This is the Ext4Inventory interface from A4 view 07. At intake the server lists
the files in a supported raw ext4 image and binds the profile, leaf count and
Merkle root to the item. On receipt the companion CLI rebuilds the same index
from the verified source image and checks a claimed extraction against it.

Profile rules (A4 Appendix B.7): one raw ext4 partition; list every path to an
allocated regular file or symbolic link; leave out deleted and carved files,
directories and virtual entries; one row per hard-link path; never follow a
symbolic link. fls lists paths and inodes and icat reads content without
mounting the image. Unreadable or ambiguous paths leave coverage unresolved.

The tree rules (ordering, leaf encoding, root) come from eviseal.core.merkle.

Scenarios: N3, I1a, I1b, I2, I3, I4.

Owner: Adel Alrashdi (@adel14saad), tasks ADL-3 and ADL-4
Design: A4 section 3.4, Appendix B.7 and view 07, docs/records.md (trees)
"""

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Final

from eviseal.core import merkle
from eviseal.core.errors import NotBuiltError, RecordFormatError
from eviseal.core.package import ObservedFile
from eviseal.core.records import ExtractionClaim, FileEntry, Inventory, RecordType
from eviseal.core.results import CheckResult

# Name of the one supported profile (docs/records.md, freeze decisions). A later
# profile gets a new name, so an inventory always says which rules built it.
RAW_EXT4_PROFILE: Final = "raw-ext4-1"

SUPPORTED_PROFILES: Final = frozenset({RAW_EXT4_PROFILE})

# Check name in a VerificationReport for check_claim (docs/records.md, checks in
# a report). The receiver's check catalogue imports it from here.
CLAIM_CHECK: Final = "image_claim"


def enumerate_files(image: Path, profile: str) -> list[FileEntry]:
    """List the in-scope files of a read-only image copy under ``profile``.

    Raises:
        UnsafeInputError: If the image breaks a size or time limit.
    """
    raise NotBuiltError("ADL-3", "ext4.enumerate_files")


def order(entries: Iterable[FileEntry], profile: str) -> list[FileEntry]:
    """Return ``entries`` in image tree order for ``profile`` (UTF-8 path bytes).

    raw-ext4-1 sorts with merkle.order_by_path, the same rule as the package
    tree. Hard links stay as separate rows, one per path. Duplicate paths are
    kept: ext4 cannot hold two entries with one path, so the indexer never
    makes them, and a claim check that finds them reports it.

    Raises:
        RecordFormatError: If ``profile`` is not supported, or a path is not
            valid UTF-8.
    """
    if profile not in SUPPORTED_PROFILES:
        raise RecordFormatError("The image profile is not supported.")
    return merkle.order_by_path(entries, lambda entry: entry.path)


def encode_entry(entry: FileEntry) -> bytes:
    """Return the leaf bytes of one inventory row: a file-entry TreeLeaf in JCS."""
    return merkle.encode_leaf(RecordType.FILE_ENTRY, entry)


def root(ordered_entries: Sequence[FileEntry]) -> str:
    """Return the Merkle root of rows already in image tree order.

    The caller orders the rows with ``order`` first. Hashing them in any other
    order gives a different root, so the order is bound by the signature on the
    certificate or inventory that holds the root. An empty image gives the root
    of an empty tree, the SHA-256 of no bytes.
    """
    return merkle.merkle_root([encode_entry(entry) for entry in ordered_entries])


def check_claim(claim: ExtractionClaim, inventory: Inventory, copy: ObservedFile) -> CheckResult:
    """Check a claimed extraction against a rebuilt, verified inventory.

    Failed when a complete inventory disproves the path, size or digest (I1a,
    I2, I3). Inconclusive when the claim falls outside the profile or coverage
    is unknown (I1b).
    """
    raise NotBuiltError("ADL-4", "ext4.check_claim")
