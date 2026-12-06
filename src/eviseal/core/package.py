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
    record_cap                            Saeed, task SAE-1, for the archive screen

Owner: Faisal Alhisan (@kwmx) and Saeed Alzahrani (@salza93)
Design: A4 section 3.4, Appendix A.2 and view 07, docs/records.md (ZIP layout)
"""

import hmac
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import pairwise
from typing import Final

from eviseal.core import codec, merkle
from eviseal.core.constants import (
    MAX_CUSTODY_LOG_BYTES,
    MAX_INVENTORY_BYTES,
    MAX_RECORD_MEMBER_BYTES,
)
from eviseal.core.errors import RecordFormatError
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
# Folders of the other record members.
CERTIFICATES_FOLDER: Final = "records/certificates/"
INVENTORIES_FOLDER: Final = "records/inventories/"
APPROVALS_FOLDER: Final = "records/approvals/"

# Check name in a VerificationReport for check_members (docs/records.md, checks
# in a report).
MEMBERS_CHECK: Final = "package_members"

# Longest member path quoted in a check message. CheckResult messages hold at
# most 500 characters, and a layout path is at most 172.
_MAX_QUOTED_PATH: Final = 200

# Check name in a VerificationReport for check_members (docs/records.md, checks
# in a report).
MEMBERS_CHECK: Final = "package_members"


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
    return f"{CERTIFICATES_FOLDER}{_item_key(item_id, version)}.json"


def inventory_path(item_id: str, version: int) -> str:
    """Return the member path of an image inventory."""
    return f"{INVENTORIES_FOLDER}{_item_key(item_id, version)}.json"


def approval_path(approval_id: str) -> str:
    """Return the member path of a signed approval.

    Raises:
        RecordFormatError: If ``approval_id`` is not a valid identifier.
    """
    if not is_identifier(approval_id):
        raise RecordFormatError(f"Approval IDs use {IDENTIFIER_RULE}.")
    return f"{APPROVALS_FOLDER}{approval_id}.json"


def record_cap(path: str) -> int | None:
    """Return the size cap for the record member at ``path``, or None if it has none.

    The receiver reads record members whole into memory, so each kind has a
    fixed cap in eviseal.core.constants. Exhibits and any other path are only
    streamed, so the receiver policy's zip_limits cover them instead.
    """
    if path == CUSTODY_LOG_PATH:
        return MAX_CUSTODY_LOG_BYTES
    if path.startswith(INVENTORIES_FOLDER):
        return MAX_INVENTORY_BYTES
    if path == MANIFEST_PATH or path.startswith((CERTIFICATES_FOLDER, APPROVALS_FOLDER)):
        return MAX_RECORD_MEMBER_BYTES
    return None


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

    ``observed`` holds one row per ZIP member, measured by the archive screen;
    the manifest's own row is skipped. The caller verifies the manifest first.

    Checks run in this order, and the first failure is returned (A4 Appendix
    B.7, member list, count and root):
        member_count     the signed count differs from the number of rows.
        package_root     the signed root differs from the root of the rows.
        duplicate_row    two rows name the same path.
        T2               a listed member did not arrive.
        T1               a listed member arrived with another size or digest.
        unlisted_member  a member arrived that no row lists.

    In C3 the rows and root are recomputed to match the changed exhibit, so
    this check passes and only the manifest signature catches it. P8 shows here
    as T1. P6 is not reported here until its trigger is agreed.
    """
    rows = manifest.members
    if manifest.member_count != len(rows):
        return CheckResult.failed(
            MEMBERS_CHECK,
            "member_count",
            f"The manifest signs a count of {manifest.member_count} but lists {len(rows)} rows.",
        )
    try:
        ordered = order(rows)
        computed_root = root(ordered)
    except RecordFormatError:
        return CheckResult.failed(
            MEMBERS_CHECK,
            "package_root",
            "A manifest row has a path that is not valid UTF-8, so the root cannot be computed.",
        )
    if not hmac.compare_digest(computed_root, manifest.package_root):
        return CheckResult.failed(
            MEMBERS_CHECK, "package_root", "The signed package root does not match the listed rows."
        )
    for earlier, later in pairwise(ordered):
        if earlier.path == later.path:
            return CheckResult.failed(
                MEMBERS_CHECK, "duplicate_row", f"The manifest lists {_label(later)} twice."
            )

    # Received members by path, with their 1-based position in ``observed``.
    received: dict[str, tuple[int, ObservedFile]] = {}
    unlisted: list[int] = []
    for position, member in enumerate(observed, start=1):
        if member.path == MANIFEST_PATH:
            continue
        if member.path in received:
            unlisted.append(position)
        else:
            received[member.path] = (position, member)
    for row in ordered:
        found = received.pop(row.path, None)
        if found is None:
            return CheckResult.failed(
                MEMBERS_CHECK, "T2", f"The ZIP has no member for {_label(row)}."
            )
        _, member = found
        if member.size != row.size or not hmac.compare_digest(member.sha256, row.sha256):
            return CheckResult.failed(
                MEMBERS_CHECK, "T1", f"The received {_label(row)} differs from the manifest."
            )
    unlisted.extend(position for position, _ in received.values())
    if unlisted:
        # The member's name is not authenticated, so only its position is quoted.
        return CheckResult.failed(
            MEMBERS_CHECK,
            "unlisted_member",
            f"ZIP member {min(unlisted)} is not listed in the manifest.",
        )
    return CheckResult.verified(
        MEMBERS_CHECK,
        f"All {len(ordered)} listed members arrived unchanged, and the signed count and root "
        "match.",
    )


def _label(row: PackageMember) -> str:
    """Name a manifest row in a message: an exhibit by item and version, a record by path."""
    if row.item_id is not None and row.version is not None:
        return f"exhibit {row.item_id} v{row.version}"
    if len(row.path) > _MAX_QUOTED_PATH:
        return f"member {row.path[:_MAX_QUOTED_PATH]}..."
    return f"member {row.path}"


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
