"""PackageInventory: the signed member list, count and root of an export ZIP.

This is the PackageInventory interface from A4 view 07. The server's package
builder lists every ZIP member except the manifest, orders and encodes the rows,
and binds member_count and package_root in the signed manifest. The companion
CLI measures the members it actually received and compares them with those
signed values.

Split of work (A4 section 8):
    order, encode_member, root  Faisal, task FAI-7
    check_members               Saeed, task SAE-3, built on order and root

Owner: Faisal Alhisan (@kwmx) and Saeed Alzahrani (@salza93)
Design: A4 section 3.4, Appendix A.2 and view 07, docs/records.md (ZIP layout)
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from eviseal.core.errors import NotBuiltError
from eviseal.core.records import Manifest, PackageMember
from eviseal.core.results import CheckResult

# Path of the signed manifest inside every export ZIP. It is the only member
# left out of the package tree. Draft value until the ZIP layout is frozen.
MANIFEST_PATH: Final = "manifest.json"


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
    """Return ``members`` in package tree order (UTF-8 path bytes)."""
    raise NotBuiltError("FAI-7", "package.order")


def encode_member(row: PackageMember) -> bytes:
    """Return the leaf bytes of one package row."""
    raise NotBuiltError("FAI-7", "package.encode_member")


def root(ordered_members: Sequence[PackageMember]) -> str:
    """Return the package_root of rows already in package tree order."""
    raise NotBuiltError("FAI-7", "package.root")


def check_members(observed: Sequence[ObservedFile], manifest: Manifest) -> CheckResult:
    """Compare the received members with the manifest's list, count and root.

    Fails on a missing, extra or changed member (T1, T2), and on a signed count
    or root that does not match the listed rows (A4 Appendix B.7, member list,
    count and root). In C3 the rows and root are recomputed to match, so only
    the manifest signature check catches it.
    """
    raise NotBuiltError("SAE-3", "package.check_members")
