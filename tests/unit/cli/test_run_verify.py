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
from pathlib import Path
from typing import Final

import pytest

from eviseal.cli import verifier
from eviseal.cli.history import MAX_CHECKPOINT_BYTES
from eviseal.cli.report import NOT_REACHED
from eviseal.cli.screen import Screened
from eviseal.cli.store import INCOMING_FOLDER, RECEIPT_FILE, REPORT_FILE, ReceiverStore
from eviseal.cli.verifier import RECEIVER_KEY_PASSPHRASE_ENV
from eviseal.core import codec, ext4, package
from eviseal.core.errors import SigningError, StorageError, UnsafeInputError
from eviseal.core.records import (
    FileEntry,
    FileType,
    IntakeCertificate,
    Manifest,
    Receipt,
)
from eviseal.core.results import CheckStatus, Decision, ExitCode
from eviseal.server.services.packaging import build_package
from support.image_claims import DFR15_ROWS, SignedImage, claim_for, signed_image
from support.policies import (
    RECEIVER_PASSPHRASE,
    ReceiverFiles,
    trust_server_keys,
    write_receiver_files,
)
from support.receiver_runs import only_run, published, rewrite_zip, row, verify
from support.transfers import (
    CASE_ID,
    EXHIBIT_BYTES,
    ITEM_ID,
    SENDER,
    TRANSFER_ID,
    VERSION,
    N1Transfer,
    build_n1,
)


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


@pytest.mark.parametrize(
    "path",
    [package.certificate_path(ITEM_ID, VERSION), package.CUSTODY_LOG_PATH],
    ids=["certificate", "custody-log"],
)
def test_a_record_member_changed_after_the_screen_is_a_storage_error(
    n1: N1Transfer,
    files: ReceiverFiles,
    store_dir: Path,
    checkpoint: Path,
    monkeypatch: pytest.MonkeyPatch,
    path: str,
) -> None:
    # The frozen copy sits in a writable incoming/ folder until the commit, so
    # the bytes read back after the screen may not be the ones it measured (#66).
    real_read_member = verifier.read_member

    def changed(screened: Screened, member: str) -> bytes | None:
        data = real_read_member(screened, member)
        if member != path or data is None:
            return data
        return data[:-1] + bytes([data[-1] ^ 1])

    monkeypatch.setattr(verifier, "read_member", changed)
    with pytest.raises(StorageError, match="changed after the screen"):
        verify(n1, files, store_dir, checkpoint)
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


def test_x1_after_a_failed_publish_writes_the_saved_report_and_receipt(
    n1: N1Transfer,
    files: ReceiverFiles,
    store_dir: Path,
    checkpoint: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*_args: object) -> Path:
        raise StorageError("The disk is full.")

    with monkeypatch.context() as patch:
        patch.setattr(ReceiverStore, "publish", fail)
        with pytest.raises(StorageError):
            verify(n1, files, store_dir, checkpoint)
    assert published(store_dir) == []  # committed, but nothing published

    assert verify(n1, files, store_dir) == ExitCode.ACCEPT
    with ReceiverStore.open(store_dir) as store:
        assert len(store.attempt_ids()) == 1
        record = store.find_transfer(SENDER, TRANSFER_ID)
    assert record is not None
    assert published(store_dir) == [(record.report, record.receipt)]


def test_x1_writes_only_the_missing_file(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path
) -> None:
    assert verify(n1, files, store_dir, checkpoint) == ExitCode.ACCEPT
    with ReceiverStore.open(store_dir) as store:
        record = store.find_transfer(SENDER, TRANSFER_ID)
        assert record is not None
        folder = store.published_folder(record.attempt_id)
    (folder / RECEIPT_FILE).unlink()
    # A file that is there is never overwritten, even if it was changed.
    (folder / REPORT_FILE).write_bytes(b"kept as it is")

    assert verify(n1, files, store_dir) == ExitCode.ACCEPT
    assert (folder / RECEIPT_FILE).read_bytes() == codec.canonicalize(record.receipt)
    assert (folder / REPORT_FILE).read_bytes() == b"kept as it is"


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


# ---------------------------------------------------------------------------
# Image claims (ADL-4, #64)
# ---------------------------------------------------------------------------

# A file in DFR-15's Lyra-dir-X4 folder holding N1's exhibit bytes, so N1's
# exhibit can be claimed from it.
EXTRACTED: Final = "Lyra-dir-X4/notes-X4.txt"


def source_image(n1: N1Transfer) -> SignedImage:
    """DFR-15's inventory and certificate with EXTRACTED added, signed with N1's system key."""
    extracted = FileEntry(
        path=EXTRACTED,
        inode=40_000,
        type=FileType.REGULAR,
        size=len(EXHIBIT_BYTES),
        sha256=codec.digest_bytes(EXHIBIT_BYTES),
        link_target=None,
    )
    rows = tuple(ext4.order([*DFR15_ROWS, extracted], ext4.RAW_EXT4_PROFILE))
    return signed_image(n1.system_key, rows=rows)


def claim_zip(n1: N1Transfer, image: SignedImage, path: str, target: Path) -> Path:
    """N1 with its exhibit claimed from ``path`` in the image, built by the package builder.

    The builder packs the image's inventory and intake certificate under the
    image's item (#64).
    """
    claim = claim_for(path, size=len(EXHIBIT_BYTES), sha256=codec.digest_bytes(EXHIBIT_BYTES))
    exhibit = dataclasses.replace(n1.request.exhibits[0], claim=claim)
    request = dataclasses.replace(
        n1.request,
        exhibits=[exhibit],
        inventories=[image.inventory],
        source_certificates=[image.certificate],
    )
    return build_package(request, n1.system_key, target).path


def without_source_certificate(
    n1: N1Transfer, source: Path, certificate: IntakeCertificate, target: Path
) -> Path:
    """A lab copy of ``source`` without the image's certificate, re-signed.

    The builder always packs it with a claim (#64), so this stands in for a
    sender that leaves it out. The manifest loses its row and gets a new count
    and root, and N1's system key signs it again.
    """
    path = package.certificate_path(certificate.item_id, certificate.version)
    with zipfile.ZipFile(source) as old:
        manifest = codec.parse_record(old.read(package.MANIFEST_PATH), Manifest)
        members = {info.filename: old.read(info) for info in old.infolist()}
    ordered = package.order(row for row in manifest.members if row.path != path)
    assert len(ordered) == len(manifest.members) - 1
    signed = codec.sign(
        Manifest.model_validate(
            manifest.model_copy(
                update={
                    "members": ordered,
                    "member_count": len(ordered),
                    "package_root": package.root(ordered),
                }
            ).model_dump(by_alias=True)
        ),
        n1.system_key,
    )
    with zipfile.ZipFile(target, "w") as new:
        for name in [row.path for row in ordered] + [package.MANIFEST_PATH]:
            body = codec.canonicalize(signed) if name == package.MANIFEST_PATH else members[name]
            new.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), body)
    return target


def test_a_claim_on_a_listed_path_reaches_check_claim_and_is_accepted(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    target = claim_zip(n1, source_image(n1), EXTRACTED, tmp_path / "claim.zip")
    assert verify(n1, files, store_dir, checkpoint, zip_path=target) == ExitCode.ACCEPT
    report, _ = only_run(store_dir)
    claim = row(report, "image_claim")
    assert (claim.status, claim.reason) == (CheckStatus.VERIFIED, "ok"), claim.message
    assert report.inapplicable_checks == []
    # The inventory, stored under the image's item, is one of the verified records.
    signed = [result.message for result in report.checks if result.check == "signature"]
    assert any("eviseal.inventory" in message for message in signed), signed


def test_an_unlisted_path_without_the_image_certificate_is_i1b(
    n1: N1Transfer, files: ReceiverFiles, store_dir: Path, checkpoint: Path, tmp_path: Path
) -> None:
    image = source_image(n1)
    built = claim_zip(n1, image, "Lyra-dir-X4/absent-X4.txt", tmp_path / "claim.zip")
    target = without_source_certificate(n1, built, image.certificate, tmp_path / "no-cert.zip")
    assert verify(n1, files, store_dir, checkpoint, zip_path=target) == ExitCode.HOLD
    claim = row(only_run(store_dir)[0], "image_claim")
    assert (claim.status, claim.reason) == (CheckStatus.INCONCLUSIVE, "I1b"), claim.message


@pytest.mark.parametrize(
    ("bytes_elsewhere", "reason"),
    [
        pytest.param(False, "I1a", id="bytes-nowhere-I1a"),
        pytest.param(True, "I3", id="bytes-at-another-path-I3"),
    ],
)
def test_with_the_image_certificate_an_unlisted_path_is_rejected(
    n1: N1Transfer,
    files: ReceiverFiles,
    store_dir: Path,
    checkpoint: Path,
    tmp_path: Path,
    bytes_elsewhere: bool,
    reason: str,
) -> None:
    image = source_image(n1) if bytes_elsewhere else signed_image(n1.system_key)
    target = claim_zip(n1, image, "Lyra-dir-X4/absent-X4.txt", tmp_path / "claim.zip")
    assert verify(n1, files, store_dir, checkpoint, zip_path=target) == ExitCode.REJECT
    claim = row(only_run(store_dir)[0], "image_claim")
    assert (claim.status, claim.reason) == (CheckStatus.FAILED, reason), claim.message
