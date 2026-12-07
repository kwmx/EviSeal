"""Tests for run_verify: one ZIP from the screen to the published receipt.

Each test builds N1, writes receiver inputs that trust N1's server keys, and
runs eviseal verify against a fresh store with a fixed clock. The scenario
tests in tests/scenarios/test_verify.py check every scenario's decision;
these tests cover how a run ends: what is committed, what is published, and
what is left when the run stops early.

Owner: Saeed Alzahrani (@salza93), task SAE-3
Design: A4 views 05, 06 and 09, docs/records.md (checks in a report, CLI exit codes)
"""

import dataclasses
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest

from eviseal.cli import verifier
from eviseal.cli.history import MAX_CHECKPOINT_BYTES
from eviseal.cli.report import NOT_REACHED
from eviseal.cli.store import (
    INCOMING_FOLDER,
    PUBLISHED_FOLDER,
    RECEIPT_FILE,
    REPORT_FILE,
    ReceiverStore,
)
from eviseal.cli.verifier import RECEIVER_KEY_PASSPHRASE_ENV, run_verify
from eviseal.core import codec, package
from eviseal.core.clock import FixedClock, parse_timestamp
from eviseal.core.errors import SigningError, UnsafeInputError
from eviseal.core.records import Receipt, VerificationReport
from eviseal.core.results import CheckResult, CheckStatus, Decision, ExitCode
from eviseal.server.services.packaging import build_package
from support.policies import (
    RECEIVER_PASSPHRASE,
    ReceiverFiles,
    trust_server_keys,
    write_receiver_files,
)
from support.transfers import CASE_ID, SENDER, TRANSFER_ID, N1Transfer, build_n1


@pytest.fixture
def n1(tmp_path: Path) -> N1Transfer:
    folder = tmp_path / "n1"
    folder.mkdir()
    return build_n1(folder)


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
    path = tmp_path / "checkpoint.json"
    path.write_bytes(codec.canonicalize(n1.checkpoint))
    return path


def verify(
    n1: N1Transfer,
    files: ReceiverFiles,
    store_dir: Path,
    checkpoint: Path | None = None,
    *,
    zip_path: Path | None = None,
) -> ExitCode:
    now = parse_timestamp(n1.checkpoint.issue_time) + timedelta(minutes=5)
    return run_verify(
        zip_path or n1.zip_path,
        policy_path=files.policy_path,
        signing_key_path=files.signing_key_path,
        store_dir=store_dir,
        checkpoint_path=checkpoint,
        clock=FixedClock(now),
    )


def published(store_dir: Path) -> list[tuple[VerificationReport, Receipt]]:
    folder = store_dir / PUBLISHED_FOLDER
    runs = sorted(folder.iterdir()) if folder.exists() else []
    return [
        (
            codec.parse_record((run / REPORT_FILE).read_bytes(), VerificationReport),
            codec.parse_record((run / RECEIPT_FILE).read_bytes(), Receipt),
        )
        for run in runs
    ]


def only_run(store_dir: Path) -> tuple[VerificationReport, Receipt]:
    runs = published(store_dir)
    assert len(runs) == 1
    return runs[0]


def row(report: VerificationReport, check: str) -> CheckResult:
    rows = [result for result in report.checks if result.check == check]
    assert len(rows) == 1, rows
    return rows[0]


def rewrite_zip(source: Path, target: Path, changes: dict[str, bytes | None]) -> Path:
    """Copy a stored ZIP member by member, replacing or (with None) dropping some."""
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(target, "w") as new:
        for info in old.infolist():
            data = changes.get(info.filename, old.read(info))
            if data is not None:
                new.writestr(info, data)
    return target


def assert_nothing_kept(store_dir: Path) -> None:
    with ReceiverStore.open(store_dir) as store:
        assert store.attempt_ids() == []
    assert list((store_dir / INCOMING_FOLDER).iterdir()) == []
    assert published(store_dir) == []


# ---------------------------------------------------------------------------
# A full run
# ---------------------------------------------------------------------------


def test_n1_with_its_checkpoint_is_accepted_committed_and_published(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    assert verify(n1, files, store_dir, checkpoint) == ExitCode.ACCEPT
    report, receipt = only_run(store_dir)
    assert report.decision == Decision.ACCEPT
    assert all(result.status == CheckStatus.VERIFIED for result in report.checks)
    assert report.inapplicable_checks == ["image_claim"]
    assert report.checkpoint_sha256 == codec.record_digest(n1.checkpoint)
    assert (receipt.case_id, receipt.transfer_id) == (CASE_ID, TRANSFER_ID)
    assert receipt.report_sha256 == report.report_sha256
    with ReceiverStore.open(store_dir) as store:
        record = store.find_transfer(SENDER, TRANSFER_ID)
        assert record is not None and record.receipt == receipt
        assert store.case_state(CASE_ID).last_accepted == n1.checkpoint
    assert list((store_dir / INCOMING_FOLDER).iterdir()) == []


def test_n1_without_a_checkpoint_is_held_at_f0(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path
) -> None:
    assert verify(n1, files, store_dir) == ExitCode.HOLD
    report, _ = only_run(store_dir)
    assert row(report, "history").reason == "F0"
    assert report.checkpoint_sha256 is None


def test_a_checkpoint_file_over_the_cap_is_f2_and_the_run_goes_on(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    oversized = tmp_path / "big.json"
    oversized.write_bytes(b" " * (MAX_CHECKPOINT_BYTES + 1))
    assert verify(n1, files, store_dir, oversized) == ExitCode.HOLD
    report, _ = only_run(store_dir)
    assert row(report, "history").reason == "F2"


# ---------------------------------------------------------------------------
# Runs that stop early
# ---------------------------------------------------------------------------


def test_an_unsafe_zip_is_rejected_and_every_other_check_is_not_reached(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    unsafe = tmp_path / "unsafe.zip"
    unsafe.write_bytes(n1.zip_path.read_bytes() + b"junk")
    assert verify(n1, files, store_dir, zip_path=unsafe) == ExitCode.REJECT
    report, receipt = only_run(store_dir)
    assert (row(report, "archive_screen").status, row(report, "archive_screen").reason) == (
        CheckStatus.FAILED,
        "S1",
    )
    others = [result for result in report.checks if result.check != "archive_screen"]
    assert len(others) == 10
    assert {result.reason for result in others} == {NOT_REACHED}
    assert report.inapplicable_checks == []
    assert (receipt.case_id, receipt.transfer_id) == (None, None)


def test_an_untrusted_manifest_signer_authenticates_nothing(
    n1: N1Transfer, store_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    folder = tmp_path / "other-receiver"
    folder.mkdir()
    other_keys = write_receiver_files(folder)  # trusts other server keys than N1's
    assert verify(n1, other_keys, store_dir) == ExitCode.HOLD
    report, receipt = only_run(store_dir)
    assert row(report, "signature").reason == "T4"
    later = [
        result for result in report.checks if result.check not in {"archive_screen", "signature"}
    ]
    assert {result.reason for result in later} == {NOT_REACHED}
    assert all("the manifest signature" in result.message for result in later)
    assert (receipt.case_id, receipt.transfer_id) == (None, None)
    with ReceiverStore.open(store_dir) as store:
        assert store.find_transfer(SENDER, TRANSFER_ID) is None


def test_a_zip_without_a_manifest_is_an_input_error_and_keeps_nothing(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    broken = rewrite_zip(n1.zip_path, tmp_path / "broken.zip", {package.MANIFEST_PATH: None})
    with pytest.raises(UnsafeInputError, match=r"no manifest\.json"):
        verify(n1, files, store_dir, zip_path=broken)
    assert_nothing_kept(store_dir)


def test_a_failed_signing_commits_and_publishes_nothing(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_args: object, **_kwargs: object) -> Receipt:
        raise SigningError("The receiver key cannot sign.")

    monkeypatch.setattr(verifier, "sign_receipt", fail)
    with pytest.raises(SigningError):
        verify(n1, files, store_dir)
    assert_nothing_kept(store_dir)


def test_a_changed_exhibit_is_t1_and_history_still_runs(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, tmp_path: Path
) -> None:
    exhibit = next(row for row in n1.package.manifest.members if row.item_id is not None)
    with zipfile.ZipFile(n1.zip_path) as source:
        changed = bytearray(source.read(exhibit.path))
    changed[0] ^= 1
    tampered = rewrite_zip(n1.zip_path, tmp_path / "t1.zip", {exhibit.path: bytes(changed)})
    assert verify(n1, files, store_dir, zip_path=tampered) == ExitCode.REJECT
    report, _ = only_run(store_dir)
    assert row(report, "package_members").reason == "T1"
    # P8: the history row is the missing checkpoint, not not_reached.
    assert row(report, "history").reason == "F0"


# ---------------------------------------------------------------------------
# X1 and X2
# ---------------------------------------------------------------------------


def test_x1_the_same_archive_again_returns_the_saved_result(
    n1: N1Transfer,
    files: ReceiverFiles,
    store_dir: Path,
    checkpoint: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert verify(n1, files, store_dir, checkpoint) == ExitCode.ACCEPT
    assert verify(n1, files, store_dir) == ExitCode.ACCEPT
    assert "verified before" in capsys.readouterr().out
    assert len(published(store_dir)) == 1
    with ReceiverStore.open(store_dir) as store:
        assert len(store.attempt_ids()) == 1
    assert list((store_dir / INCOMING_FOLDER).iterdir()) == []


def test_x2_another_archive_under_a_held_transfer_is_rejected(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    assert verify(n1, files, store_dir, checkpoint) == ExitCode.ACCEPT
    # Same sender and transfer ID, other bytes: the sender's declared policy version.
    request = dataclasses.replace(n1.request, policy_version="policy-2")
    other = build_package(request, n1.system_key, tmp_path / "other.zip").path
    assert verify(n1, files, store_dir, checkpoint, zip_path=other) == ExitCode.REJECT
    reports = {receipt.archive_sha256: report for report, receipt in published(store_dir)}
    report = reports[codec.digest_bytes(other.read_bytes())]
    context = row(report, "transfer_context")
    assert (context.status, context.reason) == (CheckStatus.FAILED, "X2")
    with ReceiverStore.open(store_dir) as store:
        assert len(store.attempt_ids()) == 2
        record = store.find_transfer(SENDER, TRANSFER_ID)
        assert record is not None and record.same_archive(
            codec.digest_bytes(n1.zip_path.read_bytes())
        )
