"""Inputs for image claim tests: the DFR-15 inventory, its certificate and claims.

DFR15_ROWS are the seven rows raw-ext4-1 lists for the NIST CFReDS DFR-15
partition (fixtures/dfr15.py builds it). They are written out here so the
claim checks run in CI, which has no Sleuth Kit. A needs_sleuthkit test in
tests/scenarios/test_image_claims.py checks them against a fresh listing.

Owner: Adel Alrashdi (@adel14saad), task ADL-4
Design: A4 Appendix B.7, docs/records.md (the raw-ext4-1 profile), docs/testing.md
"""

from dataclasses import dataclass

from eviseal.core import codec, ext4
from eviseal.core.keys import KeyRole, SigningKey, generate_signing_key
from eviseal.core.package import ObservedFile, exhibit_path
from eviseal.core.records import (
    Coverage,
    ExtractionClaim,
    FileEntry,
    FileType,
    IntakeCertificate,
    Inventory,
)

CASE_ID = "case-001"
ITEM_ID = "item-dfr15"
VERSION = 1
# SHA-256 of the DFR-15 partition (fixtures/dfr15.py).
DFR15_SHA256 = "ca7cfcffcbba74771c8a484d8bd6f920ad37e301692b060ac9ebae8bc7152e37"
DFR15_SIZE = 651_236 * 512
# The root of DFR15_ROWS, also pinned in tests/unit/core/test_ext4_listing.py.
DFR15_ROOT = "5f17cf7505040698712bbcedba3f5df80fda08c17e52ede0d831bf76eb1945a3"


def _regular(path: str, inode: int, sha256: str) -> FileEntry:
    return FileEntry(
        path=path, inode=inode, type=FileType.REGULAR, size=4096, sha256=sha256, link_target=None
    )


def _symlink(path: str, inode: int, target: str) -> FileEntry:
    return FileEntry(
        path=path,
        inode=inode,
        type=FileType.SYMLINK,
        size=len(target.encode("utf-8")),
        sha256=None,
        link_target=target,
    )


DFR15_ROWS: tuple[FileEntry, ...] = (
    _regular(
        ".hidden-X4.txt", 13, "a72d4ac2755d2411ef5b7b377cfae17d0f10ebe890eebd636a2c0280bd3701f7"
    ),
    _regular(
        "Canopus-X4.txt", 12, "174b3cf3fbe673e5634ac15eb7ab5cb1d81372305f3b6ed3be9ddf5d2c64aedd"
    ),
    _regular(
        "Canopus-hard-link-X4.txt",
        12,
        "174b3cf3fbe673e5634ac15eb7ab5cb1d81372305f3b6ed3be9ddf5d2c64aedd",
    ),
    _regular(
        "Lyra-dir-X4/Vega-FileInDir-X4",
        32642,
        "d23bf7956b858ae443132dfd216a2c9b006483170084a27b08892ee4b2619f12",
    ),
    _symlink("Lyra-sym-linkToDir-X4", 16, "Lyra-dir-X4"),
    _regular(
        "Mintaka-X4.txt", 14, "19ee057ffc1463e5d5e2fe219b6cd473b72e60d5accff5b5c1c01cce9c5f97cc"
    ),
    _symlink("Mintaka-symbolic-link-X4.txt", 15, "Mintaka-X4.txt"),
)


@dataclass(frozen=True)
class SignedImage:
    """A signed inventory of DFR-15 and the intake certificate that binds it."""

    inventory: Inventory
    certificate: IntakeCertificate


def system_key() -> SigningKey:
    return generate_signing_key("system-claims-test", KeyRole.SYSTEM)


def signed_image(
    key: SigningKey,
    *,
    coverage: Coverage = Coverage.COMPLETE,
    rows: tuple[FileEntry, ...] = DFR15_ROWS,
    profile: str = ext4.RAW_EXT4_PROFILE,
) -> SignedImage:
    """Sign an inventory of ``rows`` and a certificate with ``coverage`` that binds it."""
    tree_root = ext4.root(rows)
    inventory = codec.sign(
        Inventory(
            case_id=CASE_ID,
            item_id=ITEM_ID,
            version=VERSION,
            image_sha256=DFR15_SHA256,
            profile=profile,
            leaf_count=len(rows),
            merkle_root=tree_root,
            files=list(rows),
            signer_key_id=key.key_id,
        ),
        key,
    )
    certificate = codec.sign(
        IntakeCertificate(
            case_id=CASE_ID,
            item_id=ITEM_ID,
            version=VERSION,
            file_name="dfr-15-ext.dd",
            size=DFR15_SIZE,
            sha256=DFR15_SHA256,
            intake_time="2026-12-07T09:30:00Z",
            officer="officer.one",
            coverage=coverage,
            profile=profile,
            leaf_count=len(rows),
            merkle_root=tree_root,
            signer_key_id=key.key_id,
        ),
        key,
    )
    return SignedImage(inventory, certificate)


def claim_for(path: str, *, size: int = 4096, sha256: str) -> ExtractionClaim:
    """A claim that the exhibit came from ``path`` in DFR-15."""
    return ExtractionClaim(
        source_item_id=ITEM_ID, source_version=VERSION, path=path, size=size, sha256=sha256
    )


def exhibit_of(claim: ExtractionClaim) -> ObservedFile:
    """The exhibit as a verifier would measure it: the bytes the claim describes."""
    return ObservedFile(path=exhibit_path("item-extract", 1), size=claim.size, sha256=claim.sha256)
