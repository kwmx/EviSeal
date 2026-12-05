"""Tests for the RFC 9162 Merkle tree functions.

The roots below are the Certificate Transparency reference values for the
standard eight test leaves, so they check the tree shape, the 0x00 and 0x01
prefixes and the split rule against an outside source.

Owner: Faisal Alhisan (@kwmx)
Design: docs/records.md (Merkle trees), RFC 9162 section 2.1.1
"""

import hashlib

import pytest

from eviseal.core.errors import RecordFormatError
from eviseal.core.merkle import encode_leaf, leaf_hash, merkle_root, node_hash, order_by_path
from eviseal.core.records import FileEntry, FileType, PackageMember, RecordType

CT_LEAVES = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    bytes(range(0x50, 0x58)),
    bytes(range(0x60, 0x70)),
]
CT_ROOTS = {
    0: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    4: "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    5: "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    6: "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}


@pytest.mark.parametrize("count", sorted(CT_ROOTS))
def test_roots_match_certificate_transparency_vectors(count: int) -> None:
    assert merkle_root(CT_LEAVES[:count]) == CT_ROOTS[count]


def test_two_leaf_root_by_hand() -> None:
    left = hashlib.sha256(b"\x00" + b"a").digest()
    right = hashlib.sha256(b"\x00" + b"b").digest()
    expected = hashlib.sha256(b"\x01" + left + right).hexdigest()
    assert merkle_root([b"a", b"b"]) == expected
    assert node_hash(leaf_hash(b"a"), leaf_hash(b"b")).hex() == expected


def test_order_by_path_uses_utf8_bytes() -> None:
    fullwidth_a, emoji = chr(0xFF21), chr(0x1F600)
    paths = ["b", emoji, "a", fullwidth_a, "B"]
    assert order_by_path(paths, lambda p: p) == ["B", "a", "b", fullwidth_a, emoji]


def test_order_by_path_keeps_duplicates_for_callers() -> None:
    assert order_by_path(["x", "x"], lambda p: p) == ["x", "x"]


def test_order_by_path_refuses_invalid_utf8() -> None:
    with pytest.raises(RecordFormatError, match="not valid UTF-8"):
        order_by_path(["ok", "bad" + chr(0xDCFF)], lambda p: p)


def file_entry(path: str = "home/a.txt") -> FileEntry:
    return FileEntry(
        path=path, inode=12, type=FileType.REGULAR, size=5, sha256="a" * 64, link_target=None
    )


def package_member(path: str = "exhibits/item-001-v1") -> PackageMember:
    return PackageMember(
        path=path,
        size=5,
        sha256="a" * 64,
        item_id=None,
        version=None,
        request_id=None,
        approval_id=None,
        approved_investigator=None,
        claim=None,
    )


def test_encode_leaf_wraps_row_with_type_and_schema() -> None:
    leaf = encode_leaf(RecordType.FILE_ENTRY, file_entry())
    assert leaf.startswith(b'{"row":{')
    assert b'"schema":"eviseal-0.1","type":"eviseal.file-entry"}' in leaf


def test_leaf_types_keep_the_two_trees_apart() -> None:
    # The same path and digest in each tree still encode to different leaves.
    image_leaf = encode_leaf(RecordType.FILE_ENTRY, file_entry("same/path"))
    package_leaf = encode_leaf(RecordType.PACKAGE_MEMBER, package_member("same/path"))
    assert image_leaf != package_leaf


def test_encode_leaf_refuses_mismatched_type() -> None:
    with pytest.raises(RecordFormatError):
        encode_leaf(RecordType.FILE_ENTRY, package_member())
    with pytest.raises(RecordFormatError):
        encode_leaf(RecordType.MANIFEST, file_entry())
