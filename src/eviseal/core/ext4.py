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

from eviseal.core.errors import NotBuiltError
from eviseal.core.package import ObservedFile
from eviseal.core.records import ExtractionClaim, FileEntry, Inventory
from eviseal.core.results import CheckResult

# Name of the one supported profile. Draft value; Adel freezes it with the schema.
RAW_EXT4_PROFILE: Final = "raw-ext4-1"


def enumerate_files(image: Path, profile: str) -> list[FileEntry]:
    """List the in-scope files of a read-only image copy under ``profile``.

    Raises:
        UnsafeInputError: If the image breaks a size or time limit.
    """
    raise NotBuiltError("ADL-3", "ext4.enumerate_files")


def order(entries: Iterable[FileEntry], profile: str) -> list[FileEntry]:
    """Return ``entries`` in image tree order for ``profile``."""
    raise NotBuiltError("ADL-3", "ext4.order")


def root(ordered_entries: Sequence[FileEntry]) -> str:
    """Return the Merkle root of rows already in image tree order."""
    raise NotBuiltError("ADL-3", "ext4.root")


def check_claim(claim: ExtractionClaim, inventory: Inventory, copy: ObservedFile) -> CheckResult:
    """Check a claimed extraction against a rebuilt, verified inventory.

    Failed when a complete inventory disproves the path, size or digest (I1a,
    I2, I3). Inconclusive when the claim falls outside the profile or coverage
    is unknown (I1b).
    """
    raise NotBuiltError("ADL-4", "ext4.check_claim")
