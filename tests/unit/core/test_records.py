"""Tests for the draft record models in eviseal.core.records.

They pin down the rules every model must follow: strict types, no floats, safe
integer range, explicit nulls, JSON names from aliases, and shape checks only.

Owner: Faisal Alhisan (@kwmx)
Design: docs/records.md
"""

import json

import pytest
from pydantic import ValidationError

from eviseal.core.constants import MAX_SAFE_INTEGER, SCHEMA_VERSION, ZERO_HASH
from eviseal.core.records import (
    Approval,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    FileEntry,
    FileType,
    GrantAction,
    IntakeCertificate,
    LogExcerpt,
    Manifest,
    PackageMember,
    RecordType,
    Role,
    TreeLeaf,
    TypedRecord,
)

DIGEST = "a" * 64
OTHER_DIGEST = "b" * 64


def certificate_fields(**overrides: object) -> dict[str, object]:
    """Valid IntakeCertificate fields, with any field replaced by ``overrides``."""
    fields: dict[str, object] = {
        "signer_key_id": "system-2026",
        "case_id": "case-001",
        "item_id": "item-001",
        "version": 1,
        "file_name": "exhibit.bin",
        "size": 31,
        "sha256": DIGEST,
        "intake_time": "2026-12-12T09:30:00Z",
        "officer": "officer.one",
        "coverage": "opaque",
        "profile": None,
        "leaf_count": None,
        "merkle_root": None,
    }
    fields.update(overrides)
    return fields


def package_member(path: str = "exhibits/item-001/v1/exhibit.bin") -> PackageMember:
    """A plain package row with no exhibit links."""
    return PackageMember(
        path=path,
        size=31,
        sha256=DIGEST,
        item_id=None,
        version=None,
        request_id=None,
        approval_id=None,
        approved_investigator=None,
        claim=None,
    )


def test_schema_literal_matches_constant() -> None:
    assert TypedRecord.model_fields["schema_version"].default == SCHEMA_VERSION


def test_json_uses_aliases_and_explicit_nulls() -> None:
    data = json.loads(IntakeCertificate(**certificate_fields()).model_dump_json())
    assert data["type"] == RecordType.INTAKE_CERTIFICATE
    assert data["schema"] == SCHEMA_VERSION
    assert "record_type" not in data
    assert "schema_version" not in data
    # Optional fields stay in the JSON as null so every record has the same keys.
    assert data["profile"] is None
    assert data["signature"] is None


def test_json_round_trip() -> None:
    record = IntakeCertificate(**certificate_fields())
    assert IntakeCertificate.model_validate_json(record.model_dump_json()) == record


@pytest.mark.parametrize(
    "overrides",
    [
        {"size": 31.0},  # floats are never allowed
        {"version": True},  # a bool is not an integer here
        {"size": MAX_SAFE_INTEGER + 1},  # outside the JSON-safe range
        {"size": -1},  # sizes are never negative
        {"version": 0},  # versions start at 1
        {"sha256": DIGEST.upper()},  # digests are lowercase hex
        {"intake_time": "2026-12-12T09:30:00+00:00"},  # one timestamp form only
        {"intake_time": "2026-12-12T09:30:00.5Z"},  # whole seconds only
        {"intake_time": "2026-12-12T09:30:0\u0661Z"},  # ASCII digits only (no Arabic-Indic)
        {"case_id": "../etc"},  # IDs use a narrow, path-safe alphabet
        {"case_id": "case:001"},  # no colons, which Windows forbids in file names
        {"case_id": "case-001."},  # IDs end with a letter or digit
        {"case_id": "CON"},  # Windows device names are refused
        {"case_id": "nul.backup"},  # also with an extension, in any case
        {"file_name": 42},  # numbers never slip into text fields
        {"unexpected": "field"},  # unknown fields are rejected
    ],
)
def test_certificate_rejects_bad_shapes(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        IntakeCertificate(**certificate_fields(**overrides))


def test_identifiers_accept_dotted_account_names() -> None:
    record = IntakeCertificate(**certificate_fields(officer="officer.one", case_id="C1"))
    assert record.officer == "officer.one"


def test_python_field_names_are_not_accepted_as_input() -> None:
    # A ZIP must not be able to supply "record_type" or "schema_version" in
    # place of the JSON names "type" and "schema".
    data = json.loads(IntakeCertificate(**certificate_fields()).model_dump_json())
    data["record_type"] = data.pop("type")
    with pytest.raises(ValidationError):
        IntakeCertificate.model_validate(data)


def test_nullable_fields_must_be_given() -> None:
    fields = certificate_fields()
    del fields["profile"]
    with pytest.raises(ValidationError):
        IntakeCertificate(**fields)


def test_record_type_cannot_be_swapped() -> None:
    data = json.loads(IntakeCertificate(**certificate_fields()).model_dump_json())
    data["type"] = RecordType.MANIFEST
    with pytest.raises(ValidationError):
        IntakeCertificate.model_validate(data)


def test_manifest_accepts_wrong_count_for_verifier_to_reject() -> None:
    # Shape checks only: a wrong signed count is a Reject the verifier must
    # explain, so the model has to let it through.
    manifest = Manifest(
        signer_key_id="system-2026",
        sender="central-server",
        recipient="receiving-team",
        export_actor="investigator.one",
        case_id="case-001",
        transfer_id="transfer-001",
        policy_version="pilot-1",
        members=[package_member()],
        member_count=5,
        package_root=DIGEST,
        log_excerpt=LogExcerpt(last_entry=3, last_entry_hash=OTHER_DIGEST),
    )
    assert manifest.member_count != len(manifest.members)


def test_log_excerpt_always_starts_at_entry_one() -> None:
    with pytest.raises(ValidationError):
        LogExcerpt(first_entry=2, last_entry=3, last_entry_hash=DIGEST)


def test_approval_accepts_self_approval_for_verifier_to_reject() -> None:
    approval = Approval(
        signer_key_id="system-2026",
        approval_id="approval-001",
        request_id="request-001",
        case_id="case-001",
        item_id="item-001",
        version=1,
        requester="leader.one",
        approver="leader.one",
        approver_role=Role.LEADER,
        permitted_action=GrantAction.EXPORT,
        time="2026-12-12T09:30:00Z",
    )
    assert approval.approver == approval.requester


def test_custody_entry_details_allow_only_scalars() -> None:
    fields: dict[str, object] = {
        "signer_key_id": "system-2026",
        "case_id": "case-001",
        "entry_number": 1,
        "previous_entry_hash": ZERO_HASH,
        "time": "2026-12-12T09:30:00Z",
        "actor": "officer.one",
        "action": CustodyAction.INTAKE,
        "result": CustodyResult.SUCCESS,
        "item_id": "item-001",
        "version": 1,
        "request_id": None,
        "details": {"approval_id": None, "note_count": 2, "indexed": False},
    }
    assert CustodyEntry(**fields).details["note_count"] == 2

    fields["details"] = {"nested": {"not": "allowed"}}
    with pytest.raises(ValidationError):
        CustodyEntry(**fields)


def test_tree_leaf_wraps_file_entry() -> None:
    entry = FileEntry(
        path="home/user/a.txt",
        inode=12,
        type=FileType.REGULAR,
        size=5,
        sha256=DIGEST,
        link_target=None,
    )
    leaf = TreeLeaf(type=RecordType.FILE_ENTRY, row=entry)
    data = json.loads(leaf.model_dump_json())
    assert data["type"] == RecordType.FILE_ENTRY
    assert data["row"]["type"] == FileType.REGULAR


def test_tree_leaf_rejects_non_leaf_type() -> None:
    with pytest.raises(ValidationError):
        TreeLeaf(type=RecordType.MANIFEST, row=package_member())


def test_tree_leaf_type_must_match_row() -> None:
    # A file-entry leaf wrapping a package row would let the two trees share
    # leaf encodings.
    with pytest.raises(ValidationError, match="must wrap a FileEntry"):
        TreeLeaf(type=RecordType.FILE_ENTRY, row=package_member())
