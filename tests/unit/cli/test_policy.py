"""Tests for the receiver policy loader, key ring and roster.

Every refusal here is an input error (exit 2): the run must stop before the
ZIP is frozen. Each test starts from the example policy and changes one thing.

Owner: Saeed Alzahrani (@salza93), task SAE-2
Design: A4 view 03 and section A.4, docs/records.md (checks in a report)
"""

import json
import re
from pathlib import Path
from typing import Any

import pytest

from eviseal.cli.policy import (
    CATALOGUE,
    MANDATORY_CHECKS,
    MAX_POLICY_BYTES,
    ReceiverPolicy,
    build_roster,
    load_key_ring,
    load_policy,
)
from eviseal.cli.screen import DEFAULT_ZIP_LIMITS
from eviseal.core import approval, ext4, package
from eviseal.core.errors import TooLargeError, UnsafeInputError
from eviseal.core.keys import KeyRole, save_public_key
from eviseal.core.records import ExtractionClaim, PackageMember
from support.policies import (
    CHECKPOINT_KEY_ID,
    SYSTEM_KEY_ID,
    ReceiverFiles,
    example_policy,
    write_receiver_files,
)
from support.transfers import seeded_key

DIGEST = "ab" * 32


@pytest.fixture
def files(tmp_path: Path) -> ReceiverFiles:
    return write_receiver_files(tmp_path)


def load_changed(files: ReceiverFiles, **changes: Any) -> ReceiverPolicy:
    """Write the example policy with ``changes`` applied, then load it."""
    policy = example_policy()
    policy.update(changes)
    files.write_policy(policy)
    return load_policy(files.policy_path)


# ---------------------------------------------------------------------------
# The example policy and the catalogue
# ---------------------------------------------------------------------------


def test_example_policy_loads_with_its_keys_and_roster(files: ReceiverFiles) -> None:
    policy = load_policy(files.policy_path)
    ring = load_key_ring(policy, files.policy_path)
    assert set(ring) == {SYSTEM_KEY_ID, CHECKPOINT_KEY_ID}
    assert ring[SYSTEM_KEY_ID].roles == {KeyRole.SYSTEM}
    assert ring[CHECKPOINT_KEY_ID].roles == {KeyRole.CHECKPOINT}
    assert policy.zip_limits == DEFAULT_ZIP_LIMITS
    roster = build_roster(policy)
    assert roster.case_id == policy.case_id
    assert roster.leaders == {"leader.one"}
    assert roster.export_actors == {"investigator.one"}


def test_example_policy_requires_every_check() -> None:
    assert sorted(example_policy()["required_checks"]) == sorted(CATALOGUE)


def test_catalogue_matches_the_table_in_records_doc(repo_root: Path) -> None:
    # docs/records.md is the agreed list. The catalogue must follow its order
    # and its mandatory column, so a report and the doc never disagree.
    text = (repo_root / "docs" / "records.md").read_text(encoding="utf-8")
    section = text.split("### Checks in a report", 1)[1].split("\n#", 1)[0]
    rows = re.findall(r"^\| `([a-z_]+)` \| (Yes)? *\|", section, re.MULTILINE)
    assert tuple(name for name, _ in rows) == CATALOGUE
    assert {name for name, mandatory in rows if mandatory} == MANDATORY_CHECKS


# ---------------------------------------------------------------------------
# Required checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("left_out", sorted(MANDATORY_CHECKS))
def test_a_policy_without_a_mandatory_check_is_refused(files: ReceiverFiles, left_out: str) -> None:
    required = [name for name in CATALOGUE if name != left_out]
    with pytest.raises(UnsafeInputError, match=f"must require {left_out}"):
        load_changed(files, required_checks=required)


def test_optional_checks_may_be_left_out(files: ReceiverFiles) -> None:
    required = [name for name in CATALOGUE if name in MANDATORY_CHECKS]
    assert set(load_changed(files, required_checks=required).required_checks) == MANDATORY_CHECKS


@pytest.mark.parametrize(
    ("required", "message"),
    [
        ([*CATALOGUE, "package_root"], "unknown checks: package_root"),
        ([*CATALOGUE, "signature"], "twice in required_checks"),
        ([], "check required_checks"),
    ],
)
def test_bad_required_checks_are_refused(
    files: ReceiverFiles, required: list[str], message: str
) -> None:
    with pytest.raises(UnsafeInputError, match=message):
        load_changed(files, required_checks=required)


# ---------------------------------------------------------------------------
# The file itself
# ---------------------------------------------------------------------------


def test_a_missing_policy_file_is_an_input_error(tmp_path: Path) -> None:
    with pytest.raises(UnsafeInputError, match="Could not read the policy file"):
        load_policy(tmp_path / "absent.json")


def test_an_oversized_policy_file_is_refused_before_parsing(files: ReceiverFiles) -> None:
    files.policy_path.write_bytes(b" " * (MAX_POLICY_BYTES + 1))
    with pytest.raises(TooLargeError, match="limit"):
        load_policy(files.policy_path)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"not json", "not valid JSON"),
        (b'{"policy_version": "a", "policy_version": "b"}', "not valid JSON"),
        (b"[]", "invalid"),
        (b"{}", "check case_id"),
    ],
)
def test_a_malformed_policy_file_is_refused(
    files: ReceiverFiles, content: bytes, message: str
) -> None:
    files.policy_path.write_bytes(content)
    with pytest.raises(UnsafeInputError, match=message):
        load_policy(files.policy_path)


def test_an_unknown_field_is_refused(files: ReceiverFiles) -> None:
    with pytest.raises(UnsafeInputError, match="check trusted_zip_keys"):
        load_changed(files, trusted_zip_keys=[])


# ---------------------------------------------------------------------------
# ZIP limits and other values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("limit", sorted(DEFAULT_ZIP_LIMITS.model_dump()))
@pytest.mark.parametrize("value", [0, -1, "300", True, 2**53])
def test_each_zip_limit_must_be_a_positive_integer(
    files: ReceiverFiles, limit: str, value: object
) -> None:
    limits = DEFAULT_ZIP_LIMITS.model_dump() | {limit: value}
    with pytest.raises(UnsafeInputError, match=f"check zip_limits.{limit}"):
        load_changed(files, zip_limits=limits)


def test_a_policy_may_raise_the_zip_limits(files: ReceiverFiles) -> None:
    # A team receiving large images raises the defaults (docs/security.md).
    limits = DEFAULT_ZIP_LIMITS.model_dump() | {"max_archive_bytes": 64 * 1024**3}
    policy = load_changed(files, zip_limits=limits)
    assert policy.zip_limits.max_archive_bytes == 64 * 1024**3


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("items", [{"item_id": "item-001", "version": 1}] * 2, "twice in items"),
        ("profiles", ["raw-ext4-2"], "unknown image profiles: raw-ext4-2"),
        ("profiles", ["raw-ext4-1", "raw-ext4-1"], "twice in profiles"),
        ("max_checkpoint_age_s", -1, "check max_checkpoint_age_s"),
        ("case_id", "../case", "check case_id"),
    ],
)
def test_bad_values_are_refused(
    files: ReceiverFiles, field: str, value: object, message: str
) -> None:
    with pytest.raises(UnsafeInputError, match=re.escape(message)):
        load_changed(files, **{field: value})


def test_a_repeated_roster_name_is_refused(files: ReceiverFiles) -> None:
    roster = example_policy()["roster"] | {"leaders": ["leader.one", "leader.one"]}
    with pytest.raises(UnsafeInputError, match=re.escape("twice in roster.leaders")):
        load_changed(files, roster=roster)


# ---------------------------------------------------------------------------
# Trusted keys and roles
# ---------------------------------------------------------------------------


def trusted(key_id: str, roles: list[str]) -> dict[str, object]:
    return {"key_id": key_id, "file": f"keys/{key_id}.pub.json", "roles": roles}


@pytest.mark.parametrize(
    ("trusted_keys", "checkpoint_ids", "message"),
    [
        (
            [trusted(SYSTEM_KEY_ID, ["system", "checkpoint"])],
            [SYSTEM_KEY_ID],
            "checkpoints and another role",
        ),
        (
            [trusted(SYSTEM_KEY_ID, ["system", "receiver"])],
            [],
            "receiver role",
        ),
        (
            [trusted(CHECKPOINT_KEY_ID, ["checkpoint"])],
            [CHECKPOINT_KEY_ID],
            "no system key",
        ),
        (
            [trusted(SYSTEM_KEY_ID, ["system"]), trusted(CHECKPOINT_KEY_ID, ["checkpoint"])],
            [],
            "exactly the trusted keys with the checkpoint role",
        ),
        (
            [trusted(SYSTEM_KEY_ID, ["system"])],
            [SYSTEM_KEY_ID],
            "exactly the trusted keys with the checkpoint role",
        ),
        (
            [trusted(SYSTEM_KEY_ID, ["system"]), trusted(SYSTEM_KEY_ID, ["system"])],
            [],
            "twice in trusted_keys",
        ),
        (
            [trusted(SYSTEM_KEY_ID, ["system", "system"])],
            [],
            f"twice in the roles of key {SYSTEM_KEY_ID}",
        ),
        ([trusted(SYSTEM_KEY_ID, [])], [], "trusted_keys.0.roles"),
        ([trusted(SYSTEM_KEY_ID, ["admin"])], [], "trusted_keys.0.roles.0"),
    ],
)
def test_key_roles_that_break_the_rules_are_refused(
    files: ReceiverFiles,
    trusted_keys: list[dict[str, object]],
    checkpoint_ids: list[str],
    message: str,
) -> None:
    with pytest.raises(UnsafeInputError, match=re.escape(message)):
        load_changed(files, trusted_keys=trusted_keys, checkpoint_key_ids=checkpoint_ids)


def test_a_missing_key_file_is_an_input_error(files: ReceiverFiles) -> None:
    policy = load_policy(files.policy_path)
    (files.policy_path.parent / "keys" / f"{SYSTEM_KEY_ID}.pub.json").unlink()
    with pytest.raises(UnsafeInputError, match="Could not read the key file"):
        load_key_ring(policy, files.policy_path)


def test_a_key_file_cannot_grant_itself_a_role(files: ReceiverFiles) -> None:
    # Public key files carry no roles. One that tries is not a valid key file.
    path = files.policy_path.parent / "keys" / f"{SYSTEM_KEY_ID}.pub.json"
    content = json.loads(path.read_text(encoding="utf-8")) | {"roles": ["checkpoint"]}
    path.write_text(json.dumps(content), encoding="utf-8")
    policy = load_policy(files.policy_path)
    with pytest.raises(UnsafeInputError, match="not a valid eviSeal key file"):
        load_key_ring(policy, files.policy_path)


def test_a_key_file_holding_another_key_id_is_refused(files: ReceiverFiles) -> None:
    keys = files.policy_path.parent / "keys"
    (keys / f"{SYSTEM_KEY_ID}.pub.json").unlink()
    save_public_key(seeded_key("someone-else", KeyRole.SYSTEM), keys / f"{SYSTEM_KEY_ID}.pub.json")
    policy = load_policy(files.policy_path)
    with pytest.raises(UnsafeInputError, match=f"lists it as {SYSTEM_KEY_ID}"):
        load_key_ring(policy, files.policy_path)


def test_relative_key_paths_are_read_from_the_policy_folder(
    files: ReceiverFiles, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    policy = load_policy(files.policy_path)
    assert set(load_key_ring(policy, files.policy_path)) == {SYSTEM_KEY_ID, CHECKPOINT_KEY_ID}


# ---------------------------------------------------------------------------
# required_for
# ---------------------------------------------------------------------------


def exhibit_row(*, claim: ExtractionClaim | None = None) -> PackageMember:
    return PackageMember(
        path=package.exhibit_path("item-001", 1),
        size=1024,
        sha256=DIGEST,
        item_id="item-001",
        version=1,
        request_id="request-001",
        approval_id="approval-001",
        approved_investigator="investigator.one",
        claim=claim,
    )


def test_an_exhibit_row_needs_the_grant_checks(files: ReceiverFiles) -> None:
    policy = load_policy(files.policy_path)
    assert policy.required_for(exhibit_row()) == (
        approval.LEADER_CHECK,
        approval.REQUEST_CHECK,
        approval.ITEM_CHECK,
    )


def test_an_exhibit_row_with_a_claim_also_needs_the_image_claim_check(
    files: ReceiverFiles,
) -> None:
    claim = ExtractionClaim(
        source_item_id="image-001", source_version=1, path="home/notes.txt", size=10, sha256=DIGEST
    )
    policy = load_policy(files.policy_path)
    assert policy.required_for(exhibit_row(claim=claim))[-1] == ext4.CLAIM_CHECK


def test_a_record_member_row_needs_no_item_checks(files: ReceiverFiles) -> None:
    row = exhibit_row().model_copy(
        update={
            "path": package.CUSTODY_LOG_PATH,
            "item_id": None,
            "version": None,
            "request_id": None,
            "approval_id": None,
            "approved_investigator": None,
        }
    )
    assert load_policy(files.policy_path).required_for(row) == ()


def test_checks_the_policy_leaves_out_are_not_required_for_a_row(files: ReceiverFiles) -> None:
    required = [name for name in CATALOGUE if name != approval.LEADER_CHECK]
    policy = load_changed(files, required_checks=required)
    assert approval.LEADER_CHECK not in policy.required_for(exhibit_row())
