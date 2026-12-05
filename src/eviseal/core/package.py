"""PackageInventory: the signed member list, count and root of an export ZIP.

This is the PackageInventory interface from A4 view 07. The server's package
builder lists every ZIP member except the manifest, orders and encodes the rows,
and binds member_count and package_root in the signed manifest. The companion
CLI measures the members it actually received and compares them with those
signed values.

This module also defines the ZIP layout from docs/records.md: the member
paths and the custody log format. The server's builder writes them and the
verifier reads them through the same functions, so the two ends cannot drift.

Split of work (A4 section 8):
    order, encode_member, root            Faisal, task FAI-7
    member paths, custody log encoding    Faisal, task FAI-7
    check_members                         Saeed, task SAE-3, built on order and root

Owner: Faisal Alhisan (@kwmx) and Saeed Alzahrani (@salza93)
Design: A4 section 3.4, Appendix A.2 and view 07, docs/records.md (ZIP layout)
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from eviseal.core import codec, merkle
from eviseal.core.errors import NotBuiltError, RecordFormatError
from eviseal.core.records import (
    IDENTIFIER_RULE,
    CustodyEntry,
    Manifest,
    PackageMember,
    RecordType,
    is_identifier,
)
from eviseal.core.results import CheckResult

# Path of the signed manifest inside every export ZIP. It is the only member
# left out of the package tree.
MANIFEST_PATH: Final = "manifest.json"
# The full case log from entry 1, one canonical signed entry per line.
CUSTODY_LOG_PATH: Final = "records/custody.jsonl"


@dataclass(frozen=True)
class ObservedFile:
    """Path, length and digest measured from bytes the verifier actually read.

    The CLI builds these from the screened ZIP. They are observations, never
    claims, so they come from hashing, not from any record in the ZIP.
    """

    path: str
    size: int
    sha256: str


def order(members: Iterable[PackageMember]) -> list[PackageMember]:
    """Return ``members`` in package tree order (UTF-8 path bytes).

    Duplicate paths are kept; the builder refuses them and the verifier
    reports them, each in its own way.

    Raises:
        RecordFormatError: If a path is not valid UTF-8.
    """
    return merkle.order_by_path(members, lambda member: member.path)


def encode_member(row: PackageMember) -> bytes:
    """Return the leaf bytes of one package row: a package-member TreeLeaf in JCS."""
    return merkle.encode_leaf(RecordType.PACKAGE_MEMBER, row)


def root(ordered_members: Sequence[PackageMember]) -> str:
    """Return the package_root of rows already in package tree order.

    The caller orders the rows with ``order`` first. Hashing rows in any other
    order gives a different root, which is the point: the order is signed too.
    """
    return merkle.merkle_root([encode_member(row) for row in ordered_members])


# ---------------------------------------------------------------------------
# ZIP layout (docs/records.md). Paths are built from validated IDs only, so a
# user-supplied file name never becomes a member name.
# ---------------------------------------------------------------------------


def exhibit_path(item_id: str, version: int) -> str:
    """Return the member path of an exhibit's bytes."""
    return f"exhibits/{_item_key(item_id, version)}"


def certificate_path(item_id: str, version: int) -> str:
    """Return the member path of an exhibit's intake certificate."""
    return f"records/certificates/{_item_key(item_id, version)}.json"


def inventory_path(item_id: str, version: int) -> str:
    """Return the member path of an image inventory."""
    return f"records/inventories/{_item_key(item_id, version)}.json"


def approval_path(approval_id: str) -> str:
    """Return the member path of a signed approval.

    Raises:
        RecordFormatError: If ``approval_id`` is not a valid identifier.
    """
    if not is_identifier(approval_id):
        raise RecordFormatError(f"Approval IDs use {IDENTIFIER_RULE}.")
    return f"records/approvals/{approval_id}.json"


def encode_custody_log(entries: Sequence[CustodyEntry]) -> bytes:
    """Return the custody log member: each entry's canonical bytes plus a newline.

    JCS escapes every control character inside strings, so an entry never
    contains a raw newline and each line holds exactly one entry.
    """
    return b"".join(codec.canonicalize(entry) + b"\n" for entry in entries)


def parse_custody_log(data: bytes) -> list[CustodyEntry]:
    """Read the custody log member back into entries, in file order.

    Only the format is checked here. Numbering, links and signatures are the
    verifier's checks (custody.check_chain), so a tampered log still reaches
    them and gets a reasoned result.

    Raises:
        RecordFormatError: If the member is empty, does not end with a newline,
            or a line is not one valid custody entry.
    """
    if not data.endswith(b"\n"):
        raise RecordFormatError(f"{CUSTODY_LOG_PATH} must end with a newline.")
    entries = []
    for number, line in enumerate(data[:-1].split(b"\n"), start=1):
        try:
            entries.append(codec.parse_record(line, CustodyEntry))
        except RecordFormatError as exc:
            raise RecordFormatError(f"Line {number} of {CUSTODY_LOG_PATH}: {exc}") from exc
    return entries


def check_members(observed: Sequence[ObservedFile], manifest: Manifest) -> CheckResult:
    """Compare the received members with the manifest's list, count and root.

    Fails on a missing, extra or changed member (T1, T2), and on a signed count
    or root that does not match the listed rows (A4 Appendix B.7, member list,
    count and root). In C3 the rows and root are recomputed to match, so only
    the manifest signature check catches it.
    """
    raise NotBuiltError("SAE-3", "package.check_members")


def _item_key(item_id: str, version: int) -> str:
    """Return ``<item_id>-v<version>`` after checking both parts.

    Raises:
        RecordFormatError: If the ID or version breaks the record rules.
    """
    if not is_identifier(item_id):
        raise RecordFormatError(f"Item IDs use {IDENTIFIER_RULE}.")
    if type(version) is not int or version < 1:
        raise RecordFormatError("Item versions are whole numbers from 1.")
    return f"{item_id}-v{version}"
