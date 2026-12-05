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

import hashlib
from collections.abc import Callable, Iterable, Sequence

from pydantic import ValidationError

from eviseal.core.codec import canonicalize
from eviseal.core.constants import MERKLE_LEAF_PREFIX, MERKLE_NODE_PREFIX
from eviseal.core.errors import RecordFormatError
from eviseal.core.records import FileEntry, PackageMember, RecordType, TreeLeaf


def leaf_hash(leaf: bytes) -> bytes:
    """Return SHA-256(0x00 || leaf)."""
    return hashlib.sha256(MERKLE_LEAF_PREFIX + leaf).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """Return SHA-256(0x01 || left || right)."""
    return hashlib.sha256(MERKLE_NODE_PREFIX + left + right).digest()


def merkle_root(leaves: Sequence[bytes]) -> str:
    """Return the RFC 9162 tree head of ``leaves`` as lowercase hex.

    ``leaves`` must already be encoded and ordered. An empty sequence gives the
    SHA-256 of no bytes.
    """
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    return _subtree_hash([leaf_hash(leaf) for leaf in leaves]).hex()


def order_by_path[T](rows: Iterable[T], path_of: Callable[[T], str]) -> list[T]:
    """Return ``rows`` sorted by the UTF-8 bytes of each row's path.

    For valid UTF-8, byte order equals Python's code-point order. Sorting on
    the encoded bytes still states the rule exactly for other implementations
    (some languages compare UTF-16 units, which orders characters outside the
    Basic Multilingual Plane differently), and it raises on a path that is not
    valid UTF-8, such as a surrogate-escaped file name, instead of sorting it
    silently. Always sort tree rows with this function. It does not remove
    duplicates; the callers decide whether a duplicate path is an error.

    Raises:
        RecordFormatError: If a path cannot be encoded as UTF-8.
    """

    def sort_key(row: T) -> bytes:
        path = path_of(row)
        try:
            return path.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise RecordFormatError(f"The path {path!r} is not valid UTF-8.") from exc

    return sorted(rows, key=sort_key)


def encode_leaf(record_type: RecordType, row: FileEntry | PackageMember) -> bytes:
    """Wrap ``row`` in a TreeLeaf of ``record_type`` and return its JCS bytes.

    Raises:
        RecordFormatError: If ``record_type`` is not a tree leaf type, or does
            not match the kind of row.
    """
    try:
        leaf = TreeLeaf.model_validate({"type": record_type, "row": row})
    except ValidationError as exc:
        raise RecordFormatError(
            f"Cannot encode a {type(row).__name__} as a {record_type} leaf."
        ) from exc
    return canonicalize(leaf)


def _subtree_hash(hashes: Sequence[bytes]) -> bytes:
    """Return the tree hash of leaf hashes that are already computed.

    RFC 9162 splits n > 1 leaves at k, the largest power of two smaller than n,
    and hashes the left k leaves and the remaining n - k as two subtrees.
    """
    if len(hashes) == 1:
        return hashes[0]
    split = 1 << ((len(hashes) - 1).bit_length() - 1)
    return node_hash(_subtree_hash(hashes[:split]), _subtree_hash(hashes[split:]))
