"""Tests for the image inventory tree: ext4.order, ext4.encode_entry and ext4.root.

Owner: Adel Alrashdi (@adel14saad), task ADL-3
Design: A4 section 3.4 and Appendix A.2, docs/records.md (Merkle trees)
"""

import hashlib

import pytest
from pydantic import ValidationError

from eviseal.core import codec, ext4, merkle, package
from eviseal.core.errors import RecordFormatError
from eviseal.core.records import FileEntry, FileType, PackageMember, RecordType, TreeLeaf

PROFILE = ext4.RAW_EXT4_PROFILE
DIGEST = "ab" * 32
# U+FF5E (in the BMP) and U+1F600 (outside it) order differently in UTF-8 and UTF-16.
BMP_CHAR = chr(0xFF5E)
NON_BMP_CHAR = chr(0x1F600)

# The root of SAMPLE below, pinned so any change to ordering, leaf encoding or
# hashing shows up on every platform CI runs on. Change it only with a schema
# version change (docs/records.md, changing the format).
SAMPLE_ROOT = "d640577a2668f08c932837df694256954402f4ef00b4f7eac8b6539df4573119"


def regular(path: str, inode: int = 12, size: int = 4, sha256: str = DIGEST) -> FileEntry:
    return FileEntry(
        path=path, inode=inode, type=FileType.REGULAR, size=size, sha256=sha256, link_target=None
    )


def symlink(path: str, target: str, inode: int = 20) -> FileEntry:
    return FileEntry(
        path=path,
        inode=inode,
        type=FileType.SYMLINK,
        size=len(target.encode("utf-8")),
        sha256=None,
        link_target=target,
    )


# Shaped like the 8 MiB fixture: a hard link (two paths, inode 12), a symbolic
# link, a nested file and a name outside the BMP.
SAMPLE = [
    symlink("docs/latest", "notes.txt"),
    regular("notes.txt", inode=12),
    regular("docs/notes-link.txt", inode=12),
    regular(f"photos/{NON_BMP_CHAR}.jpg", inode=14, size=2048, sha256="cd" * 32),
    regular("lost+found/#13", inode=13, size=0, sha256=hashlib.sha256(b"").hexdigest()),
]


# ---------------------------------------------------------------------------
# order
# ---------------------------------------------------------------------------


def test_order_sorts_by_utf8_path_bytes() -> None:
    rows = [regular(f"a{NON_BMP_CHAR}"), regular(f"a{BMP_CHAR}"), regular("b"), regular("a")]

    ordered = ext4.order(rows, PROFILE)

    # U+FF5E sorts before U+1F600 in UTF-8; UTF-16 order would swap them.
    assert [row.path for row in ordered] == ["a", f"a{BMP_CHAR}", f"a{NON_BMP_CHAR}", "b"]


def test_order_matches_the_package_tree_rule() -> None:
    paths = ["b/c", "b", "a/z", "A", f"a{NON_BMP_CHAR}", f"a{BMP_CHAR}", "a-b", "a.b"]
    members = [
        PackageMember(
            path=path,
            size=1,
            sha256=DIGEST,
            item_id=None,
            version=None,
            request_id=None,
            approval_id=None,
            approved_investigator=None,
            claim=None,
        )
        for path in paths
    ]

    image_order = [row.path for row in ext4.order([regular(path) for path in paths], PROFILE)]

    assert image_order == [member.path for member in package.order(members)]


def test_order_keeps_one_row_per_hard_link_path() -> None:
    ordered = ext4.order(SAMPLE, PROFILE)

    hard_links = [row for row in ordered if row.inode == 12]
    assert [row.path for row in hard_links] == ["docs/notes-link.txt", "notes.txt"]


def test_order_does_not_change_or_drop_rows() -> None:
    ordered = ext4.order(SAMPLE, PROFILE)

    assert sorted(ordered, key=lambda row: row.path) == sorted(SAMPLE, key=lambda row: row.path)


def test_order_accepts_any_iterable() -> None:
    assert ext4.order(iter(SAMPLE), PROFILE) == ext4.order(list(SAMPLE), PROFILE)


@pytest.mark.parametrize("profile", ["raw-ext4-2", "", "RAW-EXT4-1", "raw-ntfs-1"])
def test_order_refuses_an_unsupported_profile(profile: str) -> None:
    with pytest.raises(RecordFormatError, match="not supported"):
        ext4.order(SAMPLE, profile)


def test_a_path_that_is_not_utf8_cannot_become_a_row() -> None:
    # A surrogate escape is how Python carries a raw byte that is not UTF-8.
    # raw-ext4-1 leaves such files out and marks coverage incomplete; the
    # FileEntry model refuses one, so it can never be signed.
    with pytest.raises(ValidationError):
        regular("bad" + chr(0xDCFF))


def test_order_refuses_a_path_that_is_not_utf8() -> None:
    # Defence in depth for a row built without validation.
    bad = FileEntry.model_construct(**{**regular("x").model_dump(), "path": "bad" + chr(0xDCFF)})

    with pytest.raises(RecordFormatError, match="not valid UTF-8"):
        ext4.order([regular("good"), bad], PROFILE)


# ---------------------------------------------------------------------------
# encode_entry and root
# ---------------------------------------------------------------------------


def test_encode_entry_wraps_the_row_as_a_file_entry_leaf() -> None:
    entry = regular("notes.txt")

    assert ext4.encode_entry(entry) == merkle.encode_leaf(RecordType.FILE_ENTRY, entry)
    assert b'"type":"eviseal.file-entry"' in ext4.encode_entry(entry)


def test_an_image_row_and_a_package_row_never_share_a_leaf() -> None:
    entry = regular("notes.txt")
    member = PackageMember(
        path="notes.txt",
        size=entry.size,
        sha256=DIGEST,
        item_id=None,
        version=None,
        request_id=None,
        approval_id=None,
        approved_investigator=None,
        claim=None,
    )

    assert ext4.encode_entry(entry) != package.encode_member(member)


def test_root_hashes_the_ordered_leaves() -> None:
    ordered = ext4.order(SAMPLE, PROFILE)

    expected = merkle.merkle_root([merkle.encode_leaf(RecordType.FILE_ENTRY, r) for r in ordered])
    assert ext4.root(ordered) == expected


def test_root_of_the_sample_is_pinned() -> None:
    assert ext4.root(ext4.order(SAMPLE, PROFILE)) == SAMPLE_ROOT


def test_root_is_the_same_for_any_input_order() -> None:
    forward = ext4.root(ext4.order(SAMPLE, PROFILE))
    backward = ext4.root(ext4.order(reversed(SAMPLE), PROFILE))

    assert forward == backward


def test_root_depends_on_row_order() -> None:
    ordered = ext4.order(SAMPLE, PROFILE)

    assert ext4.root(ordered) != ext4.root(list(reversed(ordered)))


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"path": "notes.TXT"}, id="path"),
        pytest.param({"inode": 99}, id="inode"),
        pytest.param({"size": 5}, id="size"),
        pytest.param({"sha256": "ef" * 32}, id="digest"),
    ],
)
def test_root_changes_when_any_field_of_a_row_changes(change: dict[str, object]) -> None:
    ordered = ext4.order(SAMPLE, PROFILE)
    changed = [row.model_copy(update=change) if row.path == "notes.txt" else row for row in ordered]

    assert ext4.root(ext4.order(changed, PROFILE)) != ext4.root(ordered)


def test_root_changes_when_a_row_is_removed_or_added() -> None:
    ordered = ext4.order(SAMPLE, PROFILE)

    assert ext4.root(ordered[:-1]) != ext4.root(ordered)
    assert ext4.root(ext4.order([*SAMPLE, regular("extra")], PROFILE)) != ext4.root(ordered)


def test_root_of_an_empty_image_is_the_empty_tree_root() -> None:
    assert ext4.root([]) == hashlib.sha256(b"").hexdigest()


def test_root_of_one_row_is_its_leaf_hash() -> None:
    entry = regular("only.txt")

    assert ext4.root([entry]) == merkle.leaf_hash(ext4.encode_entry(entry)).hex()


def test_leaf_bytes_are_canonical_json_that_parses_back() -> None:
    entry = symlink("docs/latest", "notes.txt")
    leaf = ext4.encode_entry(entry)

    parsed = codec.parse_record(leaf, TreeLeaf)
    assert parsed.row == entry
    assert codec.canonicalize(parsed) == leaf
