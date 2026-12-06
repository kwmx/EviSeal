"""Tests for the package tree functions and the ZIP layout in eviseal.core.package.

Owner: Faisal Alhisan (@kwmx), task FAI-7
Design: A4 Appendix A.2, docs/records.md (Merkle trees, ZIP layout)
"""

import hashlib
import json

import pytest

from eviseal.core import codec, custody, merkle, package
from eviseal.core.constants import MAX_RECORD_MEMBER_BYTES, MAX_SAFE_INTEGER
from eviseal.core.custody import CustodyEvent
from eviseal.core.errors import RecordFormatError
from eviseal.core.keys import KeyRole
from eviseal.core.records import (
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    FileEntry,
    FileType,
    LogExcerpt,
    Manifest,
    PackageMember,
    RecordType,
)
from support.transfers import CASE_ID, seeded_key

DIGEST = "ab" * 32
# U+FF5E (in the BMP) and U+1F600 (outside it) order differently in UTF-8 and UTF-16.
BMP_CHAR = chr(0xFF5E)
NON_BMP_CHAR = chr(0x1F600)


def member(path: str, size: int = 1) -> PackageMember:
    return PackageMember(
        path=path,
        size=size,
        sha256=DIGEST,
        item_id=None,
        version=None,
        request_id=None,
        approval_id=None,
        approved_investigator=None,
        claim=None,
    )


def test_order_sorts_by_utf8_path_bytes() -> None:
    # The BMP character sorts first in UTF-8 bytes but last in UTF-16 units.
    rows = [member("records/z"), member(f"exhibits/{NON_BMP_CHAR}"), member(f"exhibits/{BMP_CHAR}")]
    assert [row.path for row in package.order(rows)] == [
        f"exhibits/{BMP_CHAR}",
        f"exhibits/{NON_BMP_CHAR}",
        "records/z",
    ]


def test_encode_member_wraps_the_row_as_a_typed_leaf() -> None:
    leaf = json.loads(package.encode_member(member("exhibits/a")))
    assert leaf["type"] == RecordType.PACKAGE_MEMBER
    assert leaf["schema"] == "eviseal-0.1"
    assert leaf["row"]["path"] == "exhibits/a"


def test_package_and_image_leaves_never_collide() -> None:
    row = member("same/path")
    image_row = FileEntry(
        path="same/path", inode=1, type=FileType.REGULAR, size=1, sha256=DIGEST, link_target=None
    )
    assert package.encode_member(row) != merkle.encode_leaf(RecordType.FILE_ENTRY, image_row)


def test_root_follows_rfc_9162_over_the_encoded_rows() -> None:
    rows = package.order([member("c"), member("a"), member("b")])
    leaves = [hashlib.sha256(b"\x00" + package.encode_member(row)).digest() for row in rows]
    left = hashlib.sha256(b"\x01" + leaves[0] + leaves[1]).digest()
    expected = hashlib.sha256(b"\x01" + left + leaves[2]).hexdigest()
    assert package.root(rows) == expected


def test_root_depends_on_row_order() -> None:
    rows = [member("a"), member("b")]
    assert package.root(rows) != package.root(list(reversed(rows)))


def test_empty_root_is_the_digest_of_nothing() -> None:
    assert package.root([]) == hashlib.sha256(b"").hexdigest()


def test_member_paths_follow_the_layout() -> None:
    assert package.exhibit_path("item-001", 2) == "exhibits/item-001-v2"
    assert package.certificate_path("item-001", 2) == "records/certificates/item-001-v2.json"
    assert package.inventory_path("item-001", 2) == "records/inventories/item-001-v2.json"
    assert package.approval_path("approval-7") == "records/approvals/approval-7.json"
    assert package.CUSTODY_LOG_PATH == "records/custody.jsonl"
    assert package.MANIFEST_PATH == "manifest.json"


@pytest.mark.parametrize("item_id", ["../etc", "a/b", "", "CON", "item 1"])
def test_member_paths_refuse_unsafe_ids(item_id: str) -> None:
    with pytest.raises(RecordFormatError):
        package.exhibit_path(item_id, 1)
    with pytest.raises(RecordFormatError):
        package.approval_path(item_id)


@pytest.mark.parametrize("version", [0, -1, True])
def test_member_paths_refuse_bad_versions(version: int) -> None:
    with pytest.raises(RecordFormatError):
        package.certificate_path("item-001", version)


def custody_log(length: int) -> list[CustodyEntry]:
    key = seeded_key("system-test", KeyRole.SYSTEM)
    log: list[CustodyEntry] = []
    for minute in range(length):
        event = CustodyEvent(
            case_id=CASE_ID,
            time=f"2026-12-08T09:{minute:02d}:00Z",
            actor="officer.one",
            action=CustodyAction.INTAKE,
            result=CustodyResult.SUCCESS,
            details={"note": "line\nbreak"},  # JCS escapes it, so lines stay whole
        )
        log.append(custody.append(log, event, key))
    return log


def test_a_manifest_at_the_default_entry_limit_fits_its_cap() -> None:
    # 1,000 members is the receiver's default max_entries (docs/security.md). With
    # every ID at its longest and no image claim, the signed manifest must still
    # fit MAX_RECORD_MEMBER_BYTES, or a valid export would fail the screen with S3.
    longest_id = "a" * 128
    row = PackageMember(
        path=package.certificate_path(longest_id, MAX_SAFE_INTEGER),
        size=MAX_SAFE_INTEGER,
        sha256=DIGEST,
        item_id=longest_id,
        version=MAX_SAFE_INTEGER,
        request_id=longest_id,
        approval_id=longest_id,
        approved_investigator=longest_id,
        claim=None,
    )
    manifest = Manifest(
        signer_key_id=longest_id,
        signature="cd" * 64,
        sender=longest_id,
        recipient=longest_id,
        export_actor=longest_id,
        case_id=longest_id,
        transfer_id=longest_id,
        policy_version=longest_id,
        members=[row] * 999,
        member_count=999,
        package_root=DIGEST,
        log_excerpt=LogExcerpt(last_entry=MAX_SAFE_INTEGER, last_entry_hash=DIGEST),
    )
    assert len(codec.canonicalize(manifest)) <= MAX_RECORD_MEMBER_BYTES


def test_custody_log_round_trips_one_entry_per_line() -> None:
    log = custody_log(3)
    data = package.encode_custody_log(log)
    assert data.count(b"\n") == 3
    assert data.splitlines()[0] == codec.canonicalize(log[0])
    assert package.parse_custody_log(data) == log


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "end with a newline"),
        (b"{}", "end with a newline"),
        (b"\n", "Line 1"),
        (b"not json\n", "Line 1"),
    ],
)
def test_parse_custody_log_refuses_bad_members(data: bytes, message: str) -> None:
    with pytest.raises(RecordFormatError, match=message):
        package.parse_custody_log(data)


def test_parse_custody_log_names_the_bad_line() -> None:
    good = package.encode_custody_log(custody_log(1))
    with pytest.raises(RecordFormatError, match="Line 2"):
        package.parse_custody_log(good + b'{"type": "eviseal.custody-entry"}\n')
