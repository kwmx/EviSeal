"""Control runs: each switches off one part of an addition (A4 section 5.3, Appendix B.1).

A control shows that the part it switches off is what catches its scenario.
Each test first runs the pair with nothing switched off, which gives the
catalogue outcomes. It then switches the part off and runs the pair again:
the valid case must still pass, and the other case must show what A4 expects
when that part is missing.

| Addition         | Pair      | Switched off              | With the part off                    |
| ---------------- | --------- | ------------------------- | ------------------------------------ |
| Item approval    | V1, A7    | the version match         | a grant for another version passes   |
| Receiver policy  | N2, P2a   | checkpoint coverage       | the older export gets through        |
| Export action    | N1, A3r   | the export-action check   | the access-only item gets through    |
| Receipt          | R0, R3    | the archive binding       | the receipt can be reused            |
| Image inventory  | N3, I3    | the path check            | a wrong path with the bytes passes   |

A control is a monkeypatch inside one test, so it exists only in test code
and ends with the test. Nothing in src/ reads a setting for it, and no
deployed program can run with a part switched off (docs/testing.md,
"Controls"). Each patch wraps the real function and takes away one
comparison; every other comparison in that function still runs.

The export-action control needs its own A3r input. In the A3r scenario the
logged request asks for export, so the grant also fails the request match
(action_mismatch). Switching off only the export-action check would leave
that second failure, so the control uses a lab ZIP whose grant and logged
request both ask for access: A3r is then its only failure.

The image control runs N3 and I3 from lab ZIPs that also carry the source
image's intake certificate. Without it a path missing from the inventory is
I1b, and the package builder does not pack it yet (#64).

Owner: Saeed Alzahrani (@salza93), task SAE-7
Design: A4 section 5.3 and Appendix B.1, B.4, docs/testing.md (controls)
"""

import dataclasses
from pathlib import Path

import pytest

from eviseal.cli import check_receipt, verifier
from eviseal.cli.history import HISTORY_CHECK, HistoryResult
from eviseal.cli.main import main
from eviseal.cli.verifier import RECEIVER_KEY_PASSPHRASE_ENV
from eviseal.core import approval, codec, custody, ext4
from eviseal.core.custody import CustodyEvent
from eviseal.core.package import ObservedFile
from eviseal.core.records import (
    Approval,
    CustodyAction,
    CustodyEntry,
    ExtractionClaim,
    GrantAction,
    IntakeCertificate,
    Inventory,
    Receipt,
)
from eviseal.core.results import CheckResult, CheckStatus, Decision, ExitCode
from eviseal.server.services.packaging import build_package
from support.policies import (
    RECEIVER_PASSPHRASE,
    ReceiverFiles,
    trust_server_keys,
    write_receiver_files,
)
from support.receipts import ReceiptCase, write_receipt_case
from support.receiver_inputs import (
    APPROVAL,
    EXTRACTED,
    checkpoint_file,
    checkpoint_over,
    claim_zip,
    lab_zip,
    later_log,
    make_n1,
    source_image,
    trust_earlier,
    with_source_certificate,
)
from support.receiver_runs import only_run, row, verify
from support.scenarios import expected_outcome
from support.transfers import SENDER, VERSION, N1Transfer

# ---------------------------------------------------------------------------
# The controls
# ---------------------------------------------------------------------------


def switch_off_version_match(monkeypatch: pytest.MonkeyPatch) -> None:
    """Item approval: the grant's version is taken to be the one compared with."""
    real_request, real_item = approval.match_request, approval.match_item

    def match_request(grant: Approval, event: CustodyEntry) -> CheckResult:
        return real_request(grant.model_copy(update={"version": event.version}), event)

    def match_item(grant: Approval, item_id: str, version: int, action: GrantAction) -> CheckResult:
        return real_item(grant.model_copy(update={"version": version}), item_id, version, action)

    monkeypatch.setattr(approval, "match_request", match_request)
    monkeypatch.setattr(approval, "match_item", match_item)


def switch_off_checkpoint_coverage(monkeypatch: pytest.MonkeyPatch) -> None:
    """Receiver policy: a log that ends before the checkpoint (P1, P2a) is taken to cover it.

    P2a and P1 are the history check's last two steps, after the fork and
    freshness checks, so passing them skips only the coverage comparison.
    """
    real = verifier.check_history

    def check_history(*args: object, **kwargs: object) -> HistoryResult:
        result = real(*args, **kwargs)  # type: ignore[arg-type]
        if result.result.reason in {"P1", "P2a"}:
            covered = CheckResult.verified(HISTORY_CHECK, "Control: checkpoint coverage is off.")
            return dataclasses.replace(result, result=covered)
        return result

    monkeypatch.setattr(verifier, "check_history", check_history)


def switch_off_export_action(monkeypatch: pytest.MonkeyPatch) -> None:
    """Export action: the grant's action is taken to be the one the item needs."""
    real = approval.match_item

    def match_item(grant: Approval, item_id: str, version: int, action: GrantAction) -> CheckResult:
        return real(grant.model_copy(update={"permitted_action": action}), item_id, version, action)

    monkeypatch.setattr(approval, "match_item", match_item)


def switch_off_archive_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Receipt: the receipt's own archive is taken to be the archive given.

    Only eviseal check-receipt's reference to verify_binding is replaced, for
    this test. The signature, report and decision bindings still run.
    """
    real = check_receipt.verify_binding

    def verify_binding(
        receipt: Receipt, *, archive_sha256: str, archive_length: int, **rest: object
    ) -> CheckResult:
        return real(
            receipt,
            archive_sha256=receipt.archive_sha256,
            archive_length=receipt.archive_length,
            **rest,  # type: ignore[arg-type]
        )

    monkeypatch.setattr(check_receipt, "verify_binding", verify_binding)


def switch_off_path_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """Image inventory: the claimed bytes count wherever the inventory lists them.

    ext4.check_claim gets the claim on the first listed path with the claimed
    size and SHA-256, so the path never fails to match. The exhibit,
    inventory, certificate, profile and tree checks still run.
    """
    real = ext4.check_claim

    def check_claim(
        claim: ExtractionClaim,
        inventory: Inventory,
        copy: ObservedFile,
        certificate: IntakeCertificate | None = None,
    ) -> CheckResult:
        same_bytes = (
            entry.path
            for entry in inventory.files
            if (entry.size, entry.sha256) == (claim.size, claim.sha256)
        )
        path = next(same_bytes, claim.path)
        return real(claim.model_copy(update={"path": path}), inventory, copy, certificate)

    monkeypatch.setattr(ext4, "check_claim", check_claim)


# ---------------------------------------------------------------------------
# Running a receiver pair
# ---------------------------------------------------------------------------


def receiver_files(
    tmp_path: Path, n1: N1Transfer, monkeypatch: pytest.MonkeyPatch
) -> ReceiverFiles:
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    folder = tmp_path / "receiver"
    folder.mkdir()
    return trust_server_keys(write_receiver_files(folder), n1.system_key, n1.checkpoint_key)


def decision(
    n1: N1Transfer,
    files: ReceiverFiles,
    store_dir: Path,
    checkpoint: Path,
    zip_path: Path | None = None,
) -> Decision:
    """Run eviseal verify against ``store_dir`` and return the decision it published."""
    exit_code = verify(n1, files, store_dir, checkpoint, zip_path=zip_path)
    report, _ = only_run(store_dir)
    assert exit_code == report.decision.exit_code
    return report.decision


def own_checkpoint(tmp_path: Path, n1: N1Transfer) -> Path:
    return checkpoint_file(tmp_path, codec.canonicalize(n1.checkpoint))


# ---------------------------------------------------------------------------
# Item approval: V1 and A7
# ---------------------------------------------------------------------------


def test_with_the_version_match_off_a_grant_for_another_version_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    n1 = make_n1(tmp_path)
    files = receiver_files(tmp_path, n1, monkeypatch)
    checkpoint = own_checkpoint(tmp_path, n1)
    other_version = codec.sign(
        n1.approval.model_copy(update={"version": VERSION + 1}), n1.system_key
    )
    a7 = lab_zip(
        n1, tmp_path / "a7.zip", {APPROVAL: codec.canonicalize(other_version)}, key=n1.system_key
    )

    assert decision(n1, files, tmp_path / "v1", checkpoint) == Decision(expected_outcome("V1"))
    assert decision(n1, files, tmp_path / "a7", checkpoint, a7) == Decision(expected_outcome("A7"))

    switch_off_version_match(monkeypatch)
    assert decision(n1, files, tmp_path / "v1-off", checkpoint) == Decision.ACCEPT
    assert decision(n1, files, tmp_path / "a7-off", checkpoint, a7) == Decision.ACCEPT


# ---------------------------------------------------------------------------
# Receiver policy: N2 and P2a
# ---------------------------------------------------------------------------


def test_with_checkpoint_coverage_off_the_older_export_gets_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    n1 = make_n1(tmp_path)
    files = receiver_files(tmp_path, n1, monkeypatch)
    newer = checkpoint_over(n1, later_log(n1))
    newer_path = checkpoint_file(tmp_path, codec.canonicalize(newer))
    own = own_checkpoint(tmp_path / "n1", n1)

    def p2a(store_dir: Path) -> Decision:
        # An earlier run accepted a newer checkpoint; N1 is the older export.
        trust_earlier(store_dir, newer, Decision.ACCEPT)
        return decision(n1, files, store_dir, newer_path)

    assert decision(n1, files, tmp_path / "n2", own) == Decision(expected_outcome("N2"))
    assert p2a(tmp_path / "p2a") == Decision(expected_outcome("P2a"))

    switch_off_checkpoint_coverage(monkeypatch)
    assert decision(n1, files, tmp_path / "n2-off", own) == Decision.ACCEPT
    assert p2a(tmp_path / "p2a-off") == Decision.ACCEPT


# ---------------------------------------------------------------------------
# Export action: N1 and A3r
# ---------------------------------------------------------------------------


def access_only_transfer(tmp_path: Path) -> tuple[N1Transfer, Path, Path]:
    """A signed lab ZIP whose grant and logged request both ask for access (A4 B.4).

    N1's log is rebuilt with the request entry asking for access and signed
    with the system key, and the real package builder packs it with an
    access grant. Returns the transfer, the ZIP and a checkpoint at the
    rebuilt log's tip.
    """
    n1 = make_n1(tmp_path, approval_changes={"permitted_action": GrantAction.ACCESS})
    log: list[CustodyEntry] = []
    for entry in n1.custody_log:
        details = dict(entry.details)
        if entry.action == CustodyAction.REQUEST:
            details[approval.REQUESTED_ACTION_DETAIL] = GrantAction.ACCESS.value
        event = CustodyEvent(
            case_id=entry.case_id,
            time=entry.time,
            actor=entry.actor,
            action=entry.action,
            result=entry.result,
            item_id=entry.item_id,
            version=entry.version,
            request_id=entry.request_id,
            details=details,
        )
        log.append(custody.append(log, event, n1.system_key))
    request = dataclasses.replace(n1.request, custody_log=log)
    zip_path = build_package(request, n1.system_key, tmp_path / "a3r-access.zip").path
    tip = custody.checkpoint(
        log, n1.checkpoint_key, issuer=SENDER, issue_time=n1.checkpoint.issue_time
    )
    return n1, zip_path, checkpoint_file(tmp_path / "n1", codec.canonicalize(tip))


def test_with_the_export_action_check_off_the_access_only_item_gets_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    valid = make_n1(tmp_path / "valid")
    files = receiver_files(tmp_path, valid, monkeypatch)
    valid_checkpoint = own_checkpoint(tmp_path, valid)
    access, access_zip, access_checkpoint = access_only_transfer(tmp_path / "access")

    assert decision(valid, files, tmp_path / "n1", valid_checkpoint) == Decision(
        expected_outcome("N1")
    )
    store = tmp_path / "a3r"
    assert decision(access, files, store, access_checkpoint, access_zip) == Decision(
        expected_outcome("A3r")
    )
    # A3r is this input's only failure, so one switch is enough.
    report, _ = only_run(store)
    failed = [result for result in report.checks if result.status != CheckStatus.VERIFIED]
    assert [(result.check, result.reason) for result in failed] == [("approval_item", "A3r")]

    switch_off_export_action(monkeypatch)
    assert decision(valid, files, tmp_path / "n1-off", valid_checkpoint) == Decision.ACCEPT
    assert (
        decision(access, files, tmp_path / "a3r-off", access_checkpoint, access_zip)
        == Decision.ACCEPT
    )
    report, _ = only_run(tmp_path / "a3r-off")
    assert row(report, "approval_item").status == CheckStatus.VERIFIED


# ---------------------------------------------------------------------------
# Receipt: R0 and R3
# ---------------------------------------------------------------------------

OUTCOME_BY_EXIT_CODE = {ExitCode.ACCEPT: "Valid receipt", ExitCode.REJECT: "Invalid receipt"}


def receipt_outcome(case: ReceiptCase) -> str:
    return OUTCOME_BY_EXIT_CODE[ExitCode(main(case.cli_args()))]


def receipt_for_another_archive(folder: Path) -> ReceiptCase:
    """R3: a genuine receipt, report and key from another transfer, given with this ZIP."""
    case = write_receipt_case(folder)
    other = write_receipt_case(folder / "other", archive=b"another transfer's archive")
    case.receipt_path.write_bytes(other.receipt_path.read_bytes())
    case.report_path.write_bytes(other.report_path.read_bytes())
    case.receiver_key_path.write_bytes(other.receiver_key_path.read_bytes())
    return case


def test_with_the_archive_binding_off_a_receipt_can_be_reused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    r0 = write_receipt_case(tmp_path / "r0")
    r3 = receipt_for_another_archive(tmp_path / "r3")

    assert receipt_outcome(r0) == expected_outcome("R0")
    assert receipt_outcome(r3) == expected_outcome("R3")

    switch_off_archive_binding(monkeypatch)
    assert receipt_outcome(r0) == "Valid receipt"
    assert receipt_outcome(r3) == "Valid receipt"


# ---------------------------------------------------------------------------
# Image inventory: N3 and I3
# ---------------------------------------------------------------------------


def image_claims(tmp_path: Path) -> tuple[N1Transfer, Path, Path]:
    """N1 and its N3 and I3 lab ZIPs, both carrying the source image's certificate.

    N3 claims N1's exhibit from EXTRACTED, where the image holds those bytes.
    I3 claims the same bytes from a path the image does not list.
    """
    n1 = make_n1(tmp_path)
    image = source_image(n1)
    n3, i3 = (
        with_source_certificate(
            n1,
            claim_zip(n1, image, path, tmp_path / f"{name}-built.zip"),
            image.certificate,
            tmp_path / f"{name}.zip",
        )
        for name, path in (("n3", EXTRACTED), ("i3", "Lyra-dir-X4/absent-X4.txt"))
    )
    return n1, n3, i3


def test_with_the_path_check_off_a_wrong_path_with_matching_bytes_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    n1, n3, i3 = image_claims(tmp_path)
    files = receiver_files(tmp_path, n1, monkeypatch)
    checkpoint = own_checkpoint(tmp_path, n1)

    assert decision(n1, files, tmp_path / "n3", checkpoint, n3) == Decision(expected_outcome("N3"))
    assert decision(n1, files, tmp_path / "i3", checkpoint, i3) == Decision(expected_outcome("I3"))
    claim = row(only_run(tmp_path / "i3")[0], "image_claim")
    assert (claim.status, claim.reason) == (CheckStatus.FAILED, "I3")

    switch_off_path_check(monkeypatch)
    assert decision(n1, files, tmp_path / "n3-off", checkpoint, n3) == Decision.ACCEPT
    assert decision(n1, files, tmp_path / "i3-off", checkpoint, i3) == Decision.ACCEPT
    claim = row(only_run(tmp_path / "i3-off")[0], "image_claim")
    assert (claim.status, claim.reason) == (CheckStatus.VERIFIED, "ok")
