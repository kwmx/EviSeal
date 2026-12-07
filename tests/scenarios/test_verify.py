"""Receiver scenarios from the ZIP to the decision, through eviseal verify (A4 Appendix B).

Each test builds N1, applies the scenario's one change and runs run_verify
against a fresh store. The exit code and the report's decision must be the
scenario's expected outcome from evaluation/expected/scenarios.csv, and the
row of the check that owns the scenario (docs/records.md, "Checks in a
report") must carry its reason. The other scenario files test each owning
check on its own; this file tests the whole run.

Some inputs need a manifest that the lab key signs again after a change, as
A4 Appendix B.7 does for a wrong count and a wrong root: T7, C2 and P5 change
the custody log member, and A2 and A7 carry a grant that the package builder
refuses, so they come from a separately prepared signed lab ZIP (B.4).

V1 is checked at the receiver only. Its release half belongs to the server.

Owner: Saeed Alzahrani (@salza93), task SAE-7
Design: A4 view 05 and Appendix B, docs/records.md, docs/testing.md,
evaluation/expected/scenarios.csv
"""

import dataclasses
import json
import shutil
import zipfile
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any, Final

import pytest

from eviseal.cli.store import ReceiverStore
from eviseal.cli.verifier import RECEIVER_KEY_PASSPHRASE_ENV
from eviseal.core import codec, custody, package
from eviseal.core.clock import parse_timestamp
from eviseal.core.custody import CustodyEvent
from eviseal.core.keys import KeyRole, SigningKey
from eviseal.core.records import (
    Checkpoint,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    Manifest,
    Role,
    VerificationReport,
)
from eviseal.core.results import CheckStatus, Decision, ExitCode
from eviseal.server.services.packaging import build_package
from support.policies import (
    RECEIVER_PASSPHRASE,
    ReceiverFiles,
    trust_server_keys,
    write_receiver_files,
)
from support.receiver_runs import only_run, published, rewrite_zip, row, verify
from support.scenarios import expected_outcome
from support.stores import commit_run
from support.transfers import (
    APPROVAL_ID,
    CASE_ID,
    INVESTIGATOR,
    ITEM_ID,
    SENDER,
    TRANSFER_ID,
    VERSION,
    N1Transfer,
    build_n1,
    seeded_key,
)

STATUS_FOR: Final = {
    "Accept": CheckStatus.VERIFIED,
    "Hold": CheckStatus.INCONCLUSIVE,
    "Reject": CheckStatus.FAILED,
}
EXHIBIT: Final = package.exhibit_path(ITEM_ID, VERSION)
APPROVAL: Final = package.approval_path(APPROVAL_ID)
MAX_AGE: Final = 86_400
EARLIER_TRANSFER_ID: Final = "transfer-000"


def make_n1(tmp_path: Path, **options: Any) -> N1Transfer:
    folder = tmp_path / "n1"
    folder.mkdir()
    return build_n1(folder, **options)


@pytest.fixture
def n1(tmp_path: Path) -> N1Transfer:
    return make_n1(tmp_path)


@pytest.fixture
def files(tmp_path: Path, n1: N1Transfer, monkeypatch: pytest.MonkeyPatch) -> ReceiverFiles:
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    folder = tmp_path / "receiver"
    folder.mkdir()
    return trust_server_keys(write_receiver_files(folder), n1.system_key, n1.checkpoint_key)


@pytest.fixture
def store_dir(tmp_path: Path) -> Path:
    return tmp_path / "store"


@pytest.fixture
def checkpoint(tmp_path: Path, n1: N1Transfer) -> Path:
    return checkpoint_file(tmp_path, codec.canonicalize(n1.checkpoint))


def checkpoint_file(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "checkpoint.json"
    path.write_bytes(data)
    return path


def decided(
    scenario: str, exit_code: ExitCode, store_dir: Path, check: str, reason: str
) -> VerificationReport:
    """Assert the scenario's expected decision and the owning check's row; return the report."""
    expected = Decision(expected_outcome(scenario))
    report, _ = only_run(store_dir)
    assert (exit_code, report.decision) == (expected.exit_code, expected)
    result = row(report, check)
    assert (result.status, result.reason) == (STATUS_FOR[expected], reason), result.message
    return report


def lab_zip(
    n1: N1Transfer,
    target: Path,
    changes: Mapping[str, bytes | None] | None = None,
    *,
    rows: Mapping[str, Mapping[str, object]] | None = None,
    manifest: Mapping[str, object] | None = None,
    key: SigningKey | None,
) -> Path:
    """A copy of N1's ZIP with some members changed and the manifest rows to match.

    The rows, member count and package root are recomputed from the changed
    members. ``key`` signs the new manifest (A4 Appendix B.7); None keeps
    N1's old signature on it, as in C3.
    """
    changes = changes or {}
    members = []
    for member in n1.package.manifest.members:
        data = changes.get(member.path, b"")
        if member.path in changes and data is None:
            continue
        update: dict[str, object] = dict((rows or {}).get(member.path, {}))
        if member.path in changes and data is not None:
            update |= {"size": len(data), "sha256": codec.digest_bytes(data)}
        members.append(member.model_copy(update=update))
    ordered = package.order(members)
    rewritten = Manifest.model_validate(
        n1.package.manifest.model_copy(
            update={
                "members": ordered,
                "member_count": len(ordered),
                "package_root": package.root(ordered),
                **(manifest or {}),
            }
        ).model_dump(by_alias=True)
    )
    signed = rewritten if key is None else codec.sign(rewritten, key)
    return rewrite_zip(
        n1.zip_path, target, {**changes, package.MANIFEST_PATH: codec.canonicalize(signed)}
    )


def changed_exhibit(n1: N1Transfer) -> bytes:
    with zipfile.ZipFile(n1.zip_path) as archive:
        data = bytearray(archive.read(EXHIBIT))
    data[0] ^= 1
    return bytes(data)


def changed_log(n1: N1Transfer, number: int, **update: object) -> bytes:
    """N1's custody log member with one entry changed after signing."""
    entries = list(n1.custody_log)
    entries[number - 1] = entries[number - 1].model_copy(update=update)
    return package.encode_custody_log(entries)


def later_log(n1: N1Transfer, *, replace_tip: bool = False) -> list[CustodyEntry]:
    """N1's log with one more entry, or with its last entry replaced (a fork)."""
    base = n1.custody_log[:-1] if replace_tip else n1.custody_log
    event = CustodyEvent(
        case_id=CASE_ID,
        time="2026-12-08T09:35:00Z",
        actor=INVESTIGATOR,
        action=CustodyAction.EXPORT,
        result=CustodyResult.SUCCESS,
    )
    return [*base, custody.append(base, event, n1.system_key)]


def checkpoint_over(n1: N1Transfer, log: list[CustodyEntry]) -> Checkpoint:
    return custody.checkpoint(
        log, n1.checkpoint_key, issuer=SENDER, issue_time=n1.checkpoint.issue_time
    )


def change_policy(files: ReceiverFiles, **fields: object) -> None:
    policy = json.loads(files.policy_path.read_text(encoding="utf-8"))
    files.write_policy(policy | fields)


def add_member(n1: N1Transfer, target: Path, info: zipfile.ZipInfo, data: bytes) -> Path:
    shutil.copyfile(n1.zip_path, target)
    with zipfile.ZipFile(target, "a") as archive:
        archive.writestr(info, data)
    return target


# ---------------------------------------------------------------------------
# Valid transfers: N1, N2, V1
# ---------------------------------------------------------------------------


@pytest.mark.scenario("N1")
def test_n1_is_accepted(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    report = decided(
        "N1", verify(n1, files, store_dir, checkpoint), store_dir, "custody_chain", "ok"
    )
    assert all(result.status == CheckStatus.VERIFIED for result in report.checks)
    assert report.inapplicable_checks == ["image_claim"]


@pytest.mark.scenario("N2")
def test_n2_the_current_export_matches_the_trusted_checkpoint(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    exit_code = verify(n1, files, store_dir, checkpoint)
    decided("N2", exit_code, store_dir, "history", "ok")
    with ReceiverStore.open(store_dir) as store:
        assert store.case_state(CASE_ID).last_accepted == n1.checkpoint


@pytest.mark.scenario("V1")
def test_v1_the_assigned_leader_approved_this_export(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    report = decided(
        "V1", verify(n1, files, store_dir, checkpoint), store_dir, "approval_leader", "ok"
    )
    for check in ("approval_request", "approval_item", "export_actor"):
        assert (row(report, check).status, row(report, check).reason) == (
            CheckStatus.VERIFIED,
            "ok",
        )


# ---------------------------------------------------------------------------
# ZIP screening: S1 to S3
# ---------------------------------------------------------------------------


@pytest.mark.scenario("S1")
def test_s1_a_dot_dot_path(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    unsafe = add_member(n1, tmp_path / "s1.zip", zipfile.ZipInfo("../outside.txt"), b"escape")
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=unsafe)
    decided("S1", exit_code, store_dir, "archive_screen", "S1")


@pytest.mark.scenario("S2")
def test_s2_a_duplicate_member_name(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    with pytest.warns(UserWarning, match="Duplicate name"):
        unsafe = add_member(n1, tmp_path / "s2.zip", zipfile.ZipInfo(EXHIBIT), b"second copy")
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=unsafe)
    decided("S2", exit_code, store_dir, "archive_screen", "S2")


@pytest.mark.scenario("S3")
def test_s3_an_expansion_over_the_ratio(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    info = zipfile.ZipInfo("exhibits/bomb")
    info.compress_type = zipfile.ZIP_DEFLATED
    unsafe = add_member(n1, tmp_path / "s3.zip", info, bytes(4 * 1024 * 1024))
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=unsafe)
    decided("S3", exit_code, store_dir, "archive_screen", "S3")


# ---------------------------------------------------------------------------
# Members: T1, T2, P8
# ---------------------------------------------------------------------------


@pytest.mark.scenario("T1")
def test_t1_one_changed_bit_in_an_exhibit(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    tampered = rewrite_zip(n1.zip_path, tmp_path / "t1.zip", {EXHIBIT: changed_exhibit(n1)})
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=tampered)
    decided("T1", exit_code, store_dir, "package_members", "T1")


@pytest.mark.scenario("T2")
def test_t2_a_listed_member_is_missing(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    missing = rewrite_zip(n1.zip_path, tmp_path / "t2.zip", {EXHIBIT: None})
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=missing)
    decided("T2", exit_code, store_dir, "package_members", "T2")


@pytest.mark.scenario("P8")
def test_p8_an_exhibit_mismatch_and_no_trusted_checkpoint(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    tampered = rewrite_zip(n1.zip_path, tmp_path / "p8.zip", {EXHIBIT: changed_exhibit(n1)})
    report = decided(
        "P8", verify(n1, files, store_dir, zip_path=tampered), store_dir, "package_members", "T1"
    )
    assert (row(report, "history").status, row(report, "history").reason) == (
        CheckStatus.INCONCLUSIVE,
        "F0",
    )


# ---------------------------------------------------------------------------
# Manifest signature: T3 to T6, C1, C3
# ---------------------------------------------------------------------------


@pytest.mark.scenario("T3")
def test_t3_the_signature_fails_under_the_configured_key(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    impostor = dataclasses.replace(
        seeded_key("impostor", KeyRole.SYSTEM), key_id=n1.system_key.key_id
    )
    forged = lab_zip(n1, tmp_path / "t3.zip", key=impostor)
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=forged)
    decided("T3", exit_code, store_dir, "signature", "T3")


@pytest.mark.scenario("T4")
def test_t4_no_trusted_key_for_the_sender(
    n1: N1Transfer,
    store_dir: Path,
    checkpoint: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    folder = tmp_path / "other-receiver"
    folder.mkdir()
    other_keys = write_receiver_files(folder)  # pins other server keys than N1's
    exit_code = verify(n1, other_keys, store_dir, checkpoint)
    decided("T4", exit_code, store_dir, "signature", "T4")


@pytest.mark.scenario("T5")
def test_t5_the_signer_is_not_trusted_for_a_manifest(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    # The checkpoint key pair is pinned, but only for checkpoints.
    as_system = dataclasses.replace(n1.checkpoint_key, role=KeyRole.SYSTEM)
    wrong_role = lab_zip(n1, tmp_path / "t5.zip", key=as_system)
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=wrong_role)
    decided("T5", exit_code, store_dir, "signature", "T5")


@pytest.mark.scenario("T6")
def test_t6_the_case_id_edited_in_the_signed_manifest(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    edited = n1.package.manifest.model_copy(update={"case_id": "case-002"})
    target = rewrite_zip(
        n1.zip_path, tmp_path / "t6.zip", {package.MANIFEST_PATH: codec.canonicalize(edited)}
    )
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=target)
    decided("T6", exit_code, store_dir, "signature", "T3")


@pytest.mark.scenario("C1")
def test_c1_corrupted_signature_bytes(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    signature = n1.package.manifest.signature
    assert signature is not None
    corrupted = ("1" if signature[0] == "0" else "0") + signature[1:]
    edited = n1.package.manifest.model_copy(update={"signature": corrupted})
    target = rewrite_zip(
        n1.zip_path, tmp_path / "c1.zip", {package.MANIFEST_PATH: codec.canonicalize(edited)}
    )
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=target)
    decided("C1", exit_code, store_dir, "signature", "T3")


@pytest.mark.scenario("C3")
def test_c3_rows_and_root_recomputed_under_the_old_signature(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    rewritten = lab_zip(n1, tmp_path / "c3.zip", {EXHIBIT: changed_exhibit(n1)}, key=None)
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=rewritten)
    decided("C3", exit_code, store_dir, "signature", "T3")


# ---------------------------------------------------------------------------
# Custody chain: T7, C2, P5 (the lab key signs the manifest again)
# ---------------------------------------------------------------------------


@pytest.mark.scenario("T7")
def test_t7_the_last_custody_entry_removed(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    short = package.encode_custody_log(n1.custody_log[:-1])
    target = lab_zip(n1, tmp_path / "t7.zip", {package.CUSTODY_LOG_PATH: short}, key=n1.system_key)
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=target)
    decided("T7", exit_code, store_dir, "custody_chain", "T7")


@pytest.mark.scenario("C2")
def test_c2_an_altered_custody_entry(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    altered = changed_log(n1, 2, actor="someone.else")
    target = lab_zip(
        n1, tmp_path / "c2.zip", {package.CUSTODY_LOG_PATH: altered}, key=n1.system_key
    )
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=target)
    decided("C2", exit_code, store_dir, "custody_chain", "C2")


@pytest.mark.scenario("P5")
def test_p5_an_unsigned_intake_event(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    # Entry 1 of the N1 log is the intake event.
    unsigned = changed_log(n1, 1, signature=None)
    target = lab_zip(
        n1, tmp_path / "p5.zip", {package.CUSTODY_LOG_PATH: unsigned}, key=n1.system_key
    )
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=target)
    decided("P5", exit_code, store_dir, "custody_chain", "P5")


# ---------------------------------------------------------------------------
# Transfer context: P4, P7
# ---------------------------------------------------------------------------


@pytest.mark.scenario("P4")
def test_p4_a_package_for_another_case(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    change_policy(files, case_id="case-002")
    exit_code = verify(n1, files, store_dir, checkpoint)
    decided("P4", exit_code, store_dir, "transfer_context", "P4")


@pytest.mark.scenario("P7")
def test_p7_a_package_for_another_recipient(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    change_policy(files, recipient="another-team")
    exit_code = verify(n1, files, store_dir, checkpoint)
    decided("P7", exit_code, store_dir, "transfer_context", "P7")


# ---------------------------------------------------------------------------
# Freshness on first contact: F0 to F3, P1
# ---------------------------------------------------------------------------


@pytest.mark.scenario("F0")
def test_f0_no_checkpoint_on_first_contact(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path
) -> None:
    decided("F0", verify(n1, files, store_dir), store_dir, "history", "F0")


@pytest.mark.scenario("F1")
def test_f1_the_only_checkpoint_is_too_old(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    too_late = parse_timestamp(n1.checkpoint.issue_time) + timedelta(seconds=MAX_AGE + 1)
    exit_code = verify(n1, files, store_dir, checkpoint, now=too_late)
    decided("F1", exit_code, store_dir, "history", "F1")


@pytest.mark.scenario("F2")
def test_f2_the_only_checkpoint_is_unsigned(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    unsigned = checkpoint_file(
        tmp_path, codec.canonicalize(n1.checkpoint.model_copy(update={"signature": None}))
    )
    decided("F2", verify(n1, files, store_dir, unsigned), store_dir, "history", "F2")


@pytest.mark.scenario("F2")
def test_f2_the_only_checkpoint_has_an_unpinned_key(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    other = seeded_key("checkpoint-unpinned", KeyRole.CHECKPOINT)
    unpinned = custody.checkpoint(
        n1.custody_log, other, issuer=SENDER, issue_time=n1.checkpoint.issue_time
    )
    path = checkpoint_file(tmp_path, codec.canonicalize(unpinned))
    decided("F2", verify(n1, files, store_dir, path), store_dir, "history", "F2")


@pytest.mark.scenario("F3")
def test_f3_the_package_log_tip_is_offered(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    # The manifest's own tip, signed with the system key pair.
    package_tip = custody.checkpoint(
        n1.custody_log,
        seeded_key(n1.system_key.key_id, KeyRole.CHECKPOINT),
        issuer=SENDER,
        issue_time=n1.checkpoint.issue_time,
    )
    path = checkpoint_file(tmp_path, codec.canonicalize(package_tip))
    decided("F3", verify(n1, files, store_dir, path), store_dir, "history", "F3")


@pytest.mark.scenario("P1")
def test_p1_the_checkpoint_lies_beyond_the_log(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    beyond = checkpoint_file(tmp_path, codec.canonicalize(checkpoint_over(n1, later_log(n1))))
    decided("P1", verify(n1, files, store_dir, beyond), store_dir, "history", "P1")


# ---------------------------------------------------------------------------
# Freshness after a restart: F4, F5, P2a, P3
# ---------------------------------------------------------------------------


def trust_earlier(
    store_dir: Path, checkpoint: Checkpoint, decision: Decision = Decision.HOLD
) -> None:
    """Commit an earlier run of the same case and sender that trusted ``checkpoint``.

    It carries another transfer ID, so N1's run is not its X2 conflict. Each
    run_verify opens the store again, as after a restart.
    """
    with ReceiverStore.open(store_dir) as store:
        commit_run(
            store,
            b"earlier archive",
            decision,
            sender=SENDER,
            transfer_id=EARLIER_TRANSFER_ID,
            trusted=checkpoint,
        )


@pytest.mark.scenario("F4")
def test_f4_after_a_restart_the_checkpoint_is_older(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    trust_earlier(store_dir, checkpoint_over(n1, later_log(n1)))
    decided("F4", verify(n1, files, store_dir, checkpoint), store_dir, "history", "F4")


@pytest.mark.scenario("F5")
def test_f5_after_a_restart_the_checkpoint_conflicts_with_a_saved_hash(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    trust_earlier(store_dir, checkpoint_over(n1, later_log(n1, replace_tip=True)))
    decided("F5", verify(n1, files, store_dir, checkpoint), store_dir, "history", "F5")


@pytest.mark.scenario("P2a")
def test_p2a_an_older_export_misses_the_accepted_checkpoint(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    newer = checkpoint_over(n1, later_log(n1))
    trust_earlier(store_dir, newer, Decision.ACCEPT)
    path = checkpoint_file(tmp_path, codec.canonicalize(newer))
    decided("P2a", verify(n1, files, store_dir, path), store_dir, "history", "P2a")


@pytest.mark.scenario("P3")
def test_p3_no_checkpoint_and_the_saved_copy_is_too_old(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path
) -> None:
    trust_earlier(store_dir, n1.checkpoint)
    too_late = parse_timestamp(n1.checkpoint.issue_time) + timedelta(seconds=MAX_AGE + 1)
    decided("P3", verify(n1, files, store_dir, now=too_late), store_dir, "history", "P3")


# ---------------------------------------------------------------------------
# Approvals: A1, A2, A3r, A4 to A7
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("scenario", "changes", "check"),
    [
        pytest.param(
            "A1",
            {"requester": "someone.else"},
            "approval_request",
            id="A1",
            marks=pytest.mark.scenario("A1"),
        ),
        pytest.param(
            "A3r",
            {"permitted_action": GrantAction.ACCESS},
            "approval_item",
            id="A3r",
            marks=pytest.mark.scenario("A3r"),
        ),
        pytest.param(
            "A4",
            {"approver": INVESTIGATOR},
            "approval_leader",
            id="A4",
            marks=pytest.mark.scenario("A4"),
        ),
        pytest.param(
            "A5",
            {"approver_role": Role.INVESTIGATOR},
            "approval_leader",
            id="A5",
            marks=pytest.mark.scenario("A5"),
        ),
        pytest.param(
            "A6",
            {"approver": "leader.two"},
            "approval_leader",
            id="A6",
            marks=pytest.mark.scenario("A6"),
        ),
    ],
)
def test_a_faulty_signed_grant_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    store_dir: Path,
    scenario: str,
    changes: dict[str, object],
    check: str,
) -> None:
    faulty = make_n1(tmp_path, approval_changes=changes)
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    folder = tmp_path / "receiver"
    folder.mkdir()
    files = trust_server_keys(
        write_receiver_files(folder), faulty.system_key, faulty.checkpoint_key
    )
    path = checkpoint_file(tmp_path, codec.canonicalize(faulty.checkpoint))
    exit_code = verify(faulty, files, store_dir, path)
    decided(scenario, exit_code, store_dir, check, scenario)


@pytest.mark.scenario("A2")
def test_a2_an_exported_item_with_no_grant(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    no_grant = {"request_id": None, "approval_id": None, "approved_investigator": None}
    target = lab_zip(
        n1, tmp_path / "a2.zip", {APPROVAL: None}, rows={EXHIBIT: no_grant}, key=n1.system_key
    )
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=target)
    decided("A2", exit_code, store_dir, "approval_item", "A2")


@pytest.mark.scenario("A7")
def test_a7_the_grant_is_for_another_version(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    other_version = codec.sign(
        n1.approval.model_copy(update={"version": VERSION + 1}), n1.system_key
    )
    target = lab_zip(
        n1, tmp_path / "a7.zip", {APPROVAL: codec.canonicalize(other_version)}, key=n1.system_key
    )
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=target)
    decided("A7", exit_code, store_dir, "approval_request", "A7")


# ---------------------------------------------------------------------------
# Retries: X1, X2
# ---------------------------------------------------------------------------


@pytest.mark.scenario("X1")
def test_x1_the_same_archive_after_a_restart_gives_the_prior_result(
    n1: N1Transfer,
    files: ReceiverFiles,
    store_dir: Path,
    checkpoint: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert expected_outcome("X1") == "Prior result"
    first = verify(n1, files, store_dir, checkpoint)
    capsys.readouterr()
    # Each run opens the store again, as after a restart.
    assert verify(n1, files, store_dir, checkpoint) == first == ExitCode.ACCEPT
    assert "verified before" in capsys.readouterr().out
    assert len(published(store_dir)) == 1


@pytest.mark.scenario("X2")
def test_x2_another_archive_under_the_same_sender_and_transfer_id(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    assert expected_outcome("X2") == "Reject conflict"
    assert verify(n1, files, store_dir, checkpoint) == ExitCode.ACCEPT
    # Same sender and transfer ID, other bytes: the sender's declared policy version.
    request = dataclasses.replace(n1.request, policy_version="policy-2")
    other = build_package(request, n1.system_key, tmp_path / "x2.zip").path
    assert verify(n1, files, store_dir, checkpoint, zip_path=other) == ExitCode.REJECT
    reports = {receipt.archive_sha256: report for report, receipt in published(store_dir)}
    report = reports[codec.digest_bytes(other.read_bytes())]
    assert report.decision == Decision.REJECT
    context = row(report, "transfer_context")
    assert (context.status, context.reason) == (CheckStatus.FAILED, "X2")
    with ReceiverStore.open(store_dir) as store:
        record = store.find_transfer(SENDER, TRANSFER_ID)
        assert record is not None
        assert record.same_archive(codec.digest_bytes(n1.zip_path.read_bytes()))
