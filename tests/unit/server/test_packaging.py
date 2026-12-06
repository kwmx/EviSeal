"""Tests for the package builder and the N1 transfer it produces.

The N1 checks here use only what exists today: signatures (codec), the package
tree (core.package) and the custody record format. Saeed's check_chain and
check_members join the integration test once SAE-3 lands.

Owner: Faisal Alhisan (@kwmx), task FAI-7
Design: A4 section 3.4, Appendix A.2, docs/records.md (ZIP layout)
"""

import stat
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from eviseal.core import codec, custody, package
from eviseal.core.constants import ZERO_HASH
from eviseal.core.errors import (
    ConflictError,
    InvalidRequestError,
    SigningError,
    StorageError,
)
from eviseal.core.keys import KeyRole
from eviseal.core.records import (
    Approval,
    ExtractionClaim,
    IntakeCertificate,
    Inventory,
    Manifest,
)
from eviseal.core.results import CheckStatus
from eviseal.server.services import packaging
from eviseal.server.services.packaging import build_package
from support.transfers import (
    APPROVAL_ID,
    CASE_ID,
    EXHIBIT_BYTES,
    INVESTIGATOR,
    ITEM_ID,
    REQUEST_ID,
    N1Transfer,
    build_n1,
    seeded_key,
)

# A4: ZIP bytes minus payload must stay within 64 KiB for the performance runs.
OVERHEAD_BUDGET = 64 * 1024
# The N1 ZIP's SHA-256. CI builds it on Linux and Windows with Python 3.12 and
# 3.14, so a platform or version that writes different bytes fails here. If a
# deliberate format change moves it, update this value in the same pull request.
N1_ZIP_SHA256 = "c648571263dfca7bb6f4bb0aede9e58f05af5dd9b1312ef7890fd59709b15063"


@pytest.fixture
def n1(tmp_path: Path) -> N1Transfer:
    return build_n1(tmp_path)


def read_members(zip_path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(zip_path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist()}


# ---------------------------------------------------------------------------
# The N1 transfer
# ---------------------------------------------------------------------------


def test_manifest_is_signed_and_the_only_member_outside_the_tree(n1: N1Transfer) -> None:
    members = read_members(n1.zip_path)
    manifest = codec.parse_record(members.pop(package.MANIFEST_PATH), Manifest)
    assert manifest == n1.package.manifest
    assert codec.verify_with_ring(manifest, n1.trusted_keys).status is CheckStatus.VERIFIED

    # Every other member has exactly one row, and the row describes its bytes.
    assert sorted(members) == sorted(row.path for row in manifest.members)
    for row in manifest.members:
        assert row.size == len(members[row.path])
        assert row.sha256 == codec.digest_bytes(members[row.path])
    assert manifest.member_count == len(manifest.members) == 4
    assert manifest.members == package.order(manifest.members)
    assert manifest.package_root == package.root(manifest.members)


def test_exhibit_row_names_its_item_request_and_grant(n1: N1Transfer) -> None:
    rows = {row.path: row for row in n1.package.manifest.members}
    exhibit = rows[package.exhibit_path(ITEM_ID, 1)]
    assert (exhibit.item_id, exhibit.version) == (ITEM_ID, 1)
    assert (exhibit.request_id, exhibit.approval_id) == (REQUEST_ID, APPROVAL_ID)
    assert exhibit.approved_investigator == INVESTIGATOR
    assert exhibit.claim is None
    # Record rows name nothing beyond their bytes.
    record = rows[package.CUSTODY_LOG_PATH]
    assert (record.item_id, record.request_id, record.approval_id) == (None, None, None)


def test_carried_records_verify_and_match_the_inputs(n1: N1Transfer) -> None:
    members = read_members(n1.zip_path)
    assert members[package.exhibit_path(ITEM_ID, 1)] == EXHIBIT_BYTES

    certificate = codec.parse_record(
        members[package.certificate_path(ITEM_ID, 1)], IntakeCertificate
    )
    approval = codec.parse_record(members[package.approval_path(APPROVAL_ID)], Approval)
    log = package.parse_custody_log(members[package.CUSTODY_LOG_PATH])
    assert (certificate, approval, log) == (n1.certificate, n1.approval, n1.custody_log)
    for record in (certificate, approval, *log):
        assert codec.verify_with_ring(record, n1.trusted_keys).status is CheckStatus.VERIFIED


def test_log_excerpt_signs_the_tip_of_the_carried_log(n1: N1Transfer) -> None:
    log = n1.custody_log
    excerpt = n1.package.manifest.log_excerpt
    assert (excerpt.first_entry, excerpt.last_entry) == (1, len(log))
    assert excerpt.last_entry_hash == custody.entry_hash(log[-1])
    # The links the receiver's check_chain will follow (SAE-3).
    previous = ZERO_HASH
    for number, entry in enumerate(log, start=1):
        assert (entry.entry_number, entry.previous_entry_hash) == (number, previous)
        previous = custody.entry_hash(entry)
    assert log[-1].action == "export"


def test_checkpoint_vouches_for_the_export_event(n1: N1Transfer) -> None:
    assert codec.verify_with_ring(n1.checkpoint, n1.trusted_keys).status is CheckStatus.VERIFIED
    excerpt = n1.package.manifest.log_excerpt
    assert (n1.checkpoint.entry_number, n1.checkpoint.entry_hash) == (
        excerpt.last_entry,
        excerpt.last_entry_hash,
    )


def test_zip_has_only_plain_stored_files_and_the_manifest_last(n1: N1Transfer) -> None:
    with zipfile.ZipFile(n1.zip_path) as archive:
        infos = archive.infolist()
    assert infos[-1].filename == package.MANIFEST_PATH
    for info in infos:
        assert not info.is_dir()
        assert info.flag_bits & 0x1 == 0  # not encrypted
        assert info.compress_type == zipfile.ZIP_STORED
        assert stat.S_ISREG(info.external_attr >> 16)  # not a link
        assert info.create_system == 3
        assert info.date_time == (1980, 1, 1, 0, 0, 0)


def test_reported_hash_and_length_describe_the_finished_file(n1: N1Transfer) -> None:
    data = n1.zip_path.read_bytes()
    assert (n1.package.sha256, n1.package.length) == (codec.digest_bytes(data), len(data))
    assert n1.package.payload_bytes == len(EXHIBIT_BYTES)


def test_same_inputs_build_the_same_zip_bytes(n1: N1Transfer, tmp_path: Path) -> None:
    again = build_package(n1.request, n1.system_key, tmp_path / "again.zip")
    assert again.sha256 == n1.package.sha256


def test_n1_zip_bytes_are_the_same_on_every_platform(n1: N1Transfer) -> None:
    assert n1.package.sha256 == N1_ZIP_SHA256


def test_zip_overhead_stays_within_the_budget(n1: N1Transfer) -> None:
    assert n1.package.length - n1.package.payload_bytes <= OVERHEAD_BUDGET


def test_approval_changes_reach_the_signed_grant(tmp_path: Path) -> None:
    transfer = build_n1(tmp_path, approval_changes={"approver": INVESTIGATOR})
    assert transfer.approval.approver == INVESTIGATOR
    assert codec.verify_with_ring(transfer.approval, transfer.trusted_keys).status is (
        CheckStatus.VERIFIED
    )


# ---------------------------------------------------------------------------
# Optional members
# ---------------------------------------------------------------------------


def test_inventory_and_claim_are_carried_when_given(n1: N1Transfer, tmp_path: Path) -> None:
    inventory = codec.sign(
        Inventory(
            signer_key_id=n1.system_key.key_id,
            case_id=CASE_ID,
            item_id="image-001",
            version=1,
            image_sha256="cd" * 32,
            profile="raw-ext4-1",
            leaf_count=0,
            merkle_root=package.root([]),
            files=[],
        ),
        n1.system_key,
    )
    claim = ExtractionClaim(
        source_item_id="image-001",
        source_version=1,
        path="home/user/notes.txt",
        size=len(EXHIBIT_BYTES),
        sha256=codec.digest_bytes(EXHIBIT_BYTES),
    )
    exhibit = replace(n1.request.exhibits[0], claim=claim)
    request = replace(n1.request, exhibits=[exhibit], inventories=[inventory])
    built = build_package(request, n1.system_key, tmp_path / "claim.zip")

    rows = {row.path: row for row in built.manifest.members}
    assert rows[package.exhibit_path(ITEM_ID, 1)].claim == claim
    stored = read_members(built.path)[package.inventory_path("image-001", 1)]
    assert codec.parse_record(stored, Inventory) == inventory


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


def test_records_signed_by_a_retained_older_key_still_qualify(
    n1: N1Transfer, tmp_path: Path
) -> None:
    new_key = seeded_key("system-2027", KeyRole.SYSTEM)
    with pytest.raises(InvalidRequestError, match="does not verify"):
        build_package(n1.request, new_key, tmp_path / "rotated.zip")
    ring = {**n1.trusted_keys, new_key.key_id: new_key.verification_key()}
    built = build_package(n1.request, new_key, tmp_path / "rotated.zip", record_keys=ring)
    assert built.manifest.signer_key_id == "system-2027"


def test_existing_file_is_never_overwritten(n1: N1Transfer) -> None:
    before = n1.zip_path.read_bytes()
    with pytest.raises(ConflictError):
        build_package(n1.request, n1.system_key, n1.zip_path)
    assert n1.zip_path.read_bytes() == before


@pytest.mark.parametrize(
    "stored",
    [
        b"x" + EXHIBIT_BYTES[1:],  # one byte changed
        EXHIBIT_BYTES[:-1],  # shorter
        EXHIBIT_BYTES + b"x",  # longer
    ],
)
def test_changed_exhibit_stops_the_build_and_leaves_no_file(
    n1: N1Transfer, tmp_path: Path, stored: bytes
) -> None:
    n1.exhibit_source.write_bytes(stored)
    out = tmp_path / "changed.zip"
    with pytest.raises(StorageError, match="no longer matches"):
        build_package(n1.request, n1.system_key, out)
    assert not out.exists()


def test_missing_exhibit_stops_the_build(n1: N1Transfer, tmp_path: Path) -> None:
    n1.exhibit_source.unlink()
    out = tmp_path / "missing.zip"
    with pytest.raises(StorageError, match="cannot be read"):
        build_package(n1.request, n1.system_key, out)
    assert not out.exists()


def test_a_key_that_cannot_sign_manifests_writes_nothing(n1: N1Transfer, tmp_path: Path) -> None:
    out = tmp_path / "wrong-key.zip"
    with pytest.raises(SigningError):
        build_package(
            n1.request, seeded_key("cp", KeyRole.CHECKPOINT), out, record_keys=n1.trusted_keys
        )
    assert not out.exists()


def other_case(
    record: IntakeCertificate | Approval, n1: N1Transfer, **changes: object
) -> IntakeCertificate | Approval:
    """Re-sign ``record`` as if it came from case-002."""
    data = record.model_dump(mode="json", by_alias=True) | {"case_id": "case-002", **changes}
    return codec.sign(type(record).model_validate(data), n1.system_key)


def refusal_cases(n1: N1Transfer) -> dict[str, dict[str, object]]:
    """Inputs that each break one rule, keyed by the expected message."""
    exhibit = n1.request.exhibits[0]
    log = n1.custody_log
    unsigned = n1.certificate.model_copy(update={"signature": None})
    other_item = codec.sign(n1.approval.model_copy(update={"item_id": "item-999"}), n1.system_key)
    # Another approval ID, but its member name equals N1's ignoring case (S2 at a receiver).
    case_twin = codec.sign(
        n1.approval.model_copy(update={"approval_id": APPROVAL_ID.upper()}), n1.system_key
    )
    return {
        "at least one exhibit": {"exhibits": []},
        "cannot be empty": {"custody_log": []},
        "without gaps": {"custody_log": [log[0], log[2]]},
        "this custody entry belongs to another case": {
            "custody_log": [
                codec.sign(entry.model_copy(update={"case_id": "case-002"}), n1.system_key)
                for entry in log
            ]
        },
        "this intake certificate is unsigned": {
            "exhibits": [replace(exhibit, certificate=unsigned)]
        },
        "this intake certificate belongs to another case": {
            "exhibits": [replace(exhibit, certificate=other_case(n1.certificate, n1))]
        },
        "this approval belongs to another case": {
            "approvals": [n1.approval, other_case(n1.approval, n1, approval_id="approval-002")],
        },
        "this approval is unsigned or its signature does not verify": {
            "approvals": [n1.approval.model_copy(update={"approver": "investigator.one"})]
        },
        "this custody entry is unsigned": {
            "custody_log": [*log[:-1], log[-1].model_copy(update={"actor": "officer.one"})]
        },
        "does not carry": {"exhibits": [replace(exhibit, approval_id="approval-999")]},
        "another item or version": {"approvals": [other_item]},
        "only once": {"approvals": [n1.approval, n1.approval]},
        "share one ZIP path": {"exhibits": [exhibit, exhibit]},
        "differ only in case": {"approvals": [n1.approval, case_twin]},
        "check transfer_id": {"transfer_id": "../escape"},
    }


@pytest.mark.parametrize(
    "message",
    [
        "at least one exhibit",
        "cannot be empty",
        "without gaps",
        "this custody entry belongs to another case",
        "this intake certificate is unsigned",
        "this intake certificate belongs to another case",
        "this approval belongs to another case",
        "this approval is unsigned or its signature does not verify",
        "this custody entry is unsigned",
        "does not carry",
        "another item or version",
        "only once",
        "share one ZIP path",
        "differ only in case",
        "check transfer_id",
    ],
)
def test_inconsistent_inputs_are_refused_before_writing(
    n1: N1Transfer, tmp_path: Path, message: str
) -> None:
    request = replace(n1.request, **refusal_cases(n1)[message])  # type: ignore[arg-type]
    out = tmp_path / "refused.zip"
    with pytest.raises(InvalidRequestError, match=f"(?i){message}"):
        build_package(request, n1.system_key, out)
    assert not out.exists()


# ---------------------------------------------------------------------------
# Receiver size limits. The real caps are MiB-sized, so these tests lower them
# to sizes around N1's members: certificate 546, approval 471, log 2,157 and
# manifest 1,617 bytes.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cap", "size", "message"),
    [
        ("MAX_CUSTODY_LOG_BYTES", 2_000, "case log takes 2,157 bytes"),
        ("MAX_RECORD_MEMBER_BYTES", 500, "intake certificate of item-001 v1 takes 546 bytes"),
        ("MAX_RECORD_MEMBER_BYTES", 1_000, "split the export"),
    ],
)
def test_a_record_member_over_its_cap_is_refused_before_writing(
    n1: N1Transfer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cap: str,
    size: int,
    message: str,
) -> None:
    monkeypatch.setattr(packaging, cap, size)
    out = tmp_path / "too-large.zip"
    with pytest.raises(InvalidRequestError, match=f"(?i){message}"):
        build_package(n1.request, n1.system_key, out)
    assert not out.exists()


def test_an_inventory_over_its_cap_is_refused(
    n1: N1Transfer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inventory = codec.sign(
        Inventory(
            signer_key_id=n1.system_key.key_id,
            case_id=CASE_ID,
            item_id="image-001",
            version=1,
            image_sha256="cd" * 32,
            profile="raw-ext4-1",
            leaf_count=0,
            merkle_root=package.root([]),
            files=[],
        ),
        n1.system_key,
    )
    monkeypatch.setattr(packaging, "MAX_INVENTORY_BYTES", 100)
    out = tmp_path / "too-large.zip"
    with pytest.raises(InvalidRequestError, match="inventory of image-001 v1"):
        build_package(replace(n1.request, inventories=[inventory]), n1.system_key, out)
    assert not out.exists()


def test_a_member_exactly_at_its_cap_is_built(
    n1: N1Transfer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        packaging, "MAX_CUSTODY_LOG_BYTES", len(package.encode_custody_log(n1.custody_log))
    )
    built = build_package(n1.request, n1.system_key, tmp_path / "at-cap.zip")
    assert built.sha256 == N1_ZIP_SHA256
