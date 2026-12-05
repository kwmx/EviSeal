"""Merkle tree rules shared by the image inventory and the package tree.

Both trees follow RFC 9162 section 2.1.1. A leaf hash is SHA-256 of 0x00 plus the
leaf bytes, an internal node hash is SHA-256 of 0x01 plus both child hashes, and
an unbalanced tree splits at the largest power of two below the leaf count. The
root of an empty tree is SHA-256 of no bytes.

Rows are sorted by the raw UTF-8 bytes of their path before hashing (A4 view 07).
Each leaf is a TreeLeaf: the row wrapped with its own record type and schema,
then encoded with JCS. eviseal.core.package and eviseal.core.ext4 both call these
functions; neither keeps its own copy of the tree logic.

Owner: Faisal Alhisan (@kwmx), task FAI-1
Design: A4 Appendix A.2, RFC 9162 section 2.1.1, docs/records.md (trees)
"""

from collections.abc import Callable, Iterable, Sequence

from eviseal.core.errors import NotBuiltError
from eviseal.core.records import FileEntry, PackageMember, RecordType


def leaf_hash(leaf: bytes) -> bytes:
    """Return SHA-256(0x00 || leaf)."""
    raise NotBuiltError("FAI-1", "merkle.leaf_hash")


def node_hash(left: bytes, right: bytes) -> bytes:
    """Return SHA-256(0x01 || left || right)."""
    raise NotBuiltError("FAI-1", "merkle.node_hash")


def merkle_root(leaves: Sequence[bytes]) -> str:
    """Return the RFC 9162 tree head of ``leaves`` as lowercase hex.

    ``leaves`` must already be encoded and ordered. An empty sequence gives the
    SHA-256 of no bytes.
    """
    raise NotBuiltError("FAI-1", "merkle.merkle_root")


def order_by_path[T](rows: Iterable[T], path_of: Callable[[T], str]) -> list[T]:
    """Return ``rows`` sorted by the UTF-8 bytes of each row's path.

    For valid UTF-8, byte order equals Python's code-point order. Sorting on
    the encoded bytes still states the rule exactly for other implementations
    (some languages compare UTF-16 units, which orders characters outside the
    Basic Multilingual Plane differently), and it raises on a path that is not
    valid UTF-8, such as a surrogate-escaped file name, instead of sorting it
    silently. Always sort tree rows with this function. It does not remove
    duplicates; the callers decide whether a duplicate path is an error.
    """
    raise NotBuiltError("FAI-1", "merkle.order_by_path")


def encode_leaf(record_type: RecordType, row: FileEntry | PackageMember) -> bytes:
    """Wrap ``row`` in a TreeLeaf of ``record_type`` and return its JCS bytes.

    Raises:
        RecordFormatError: If ``record_type`` is not a tree leaf type.
    """
    raise NotBuiltError("FAI-1", "merkle.encode_leaf")
