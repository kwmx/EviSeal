"""Build each scenario's eviSeal inputs for the SAE-8 paired runs.

    python /scripts/eviseal_inputs.py OUT [--dfr15 /src/dfr15.dd]

Runs inside the eviSeal evaluation image, from /opt/eviseal, once per
repetition. Each scenario's inputs come from the support builders the
scenario tests use (tests/support), with the same one change, and are written
to files here. eviseal_case.py then runs the real CLI on those files.

Every key is new in each repetition: N1 gets fresh keys through build_n1's
keys option, and a scenario that needs another key gets a fresh one too
(evaluation/README.md, A4 section 5.3). The pytest scenario tests keep the
seeded keys, so N1's pinned hash stays put.

Each scenario gets a folder OUT/<scenario>/ with inputs.json naming what one
CLI call reads:

    eviseal verify       the ZIP, receiver/ (the policy, the public keys it
                         trusts and the receiver key), the checkpoint when the
                         scenario gives one, store/ when an earlier run filled
                         it, and the clock time of the run
    eviseal check-receipt  the receipt, the ZIP, the report and the receiver's
                         public key (R0 to R3)
    export               A3, the sender case: only the grant's action, access.
                         eviseal_export.py sets up the server and tries the
                         export through the real export service at run time.

X1 and X2 need a first run in the store. It runs here through run_verify, as
in the tests, and only the second run is measured. The image scenarios claim
a real file of the DFR-15 partition, read with icat, and the package builder
writes each ZIP with the DFR-15 inventory and certificate from
tests/support/image_claims.py (#46). Without the partition they get no input.
OUT/unsupported.json lists the scenarios with no input, and why.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.2 and 5.3, issue #46
"""

import argparse
import contextlib
import dataclasses
import io
import json
import os
import shutil
import subprocess
import sys
import warnings
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Final

TESTS = Path.cwd() / "tests"  # run from the repository root, or /opt/eviseal in the image
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import support.receipts as receipts  # noqa: E402
from eviseal.cli.verifier import RECEIVER_KEY_PASSPHRASE_ENV  # noqa: E402
from eviseal.core import codec, custody, ext4, package  # noqa: E402
from eviseal.core.clock import parse_timestamp  # noqa: E402
from eviseal.core.keys import KeyRole, SigningKey, generate_signing_key  # noqa: E402
from eviseal.core.receipt import sign_receipt  # noqa: E402
from eviseal.core.records import GrantAction, Role  # noqa: E402
from eviseal.core.results import Decision  # noqa: E402
from eviseal.server.services.packaging import build_package  # noqa: E402
from support.image_claims import DFR15_ROWS, claim_for, signed_image  # noqa: E402
from support.policies import (  # noqa: E402
    RECEIVER_PASSPHRASE,
    ReceiverFiles,
    trust_server_keys,
    write_receiver_files,
)
from support.receipts import ReceiptCase, write_receipt_case  # noqa: E402
from support.receiver_inputs import (  # noqa: E402
    APPROVAL,
    EXHIBIT,
    add_member,
    change_policy,
    changed_exhibit,
    changed_log,
    checkpoint_file,
    checkpoint_over,
    lab_zip,
    later_log,
    make_n1,
    trust_earlier,
)
from support.receiver_runs import rewrite_zip, run_time, verify  # noqa: E402
from support.transfers import INVESTIGATOR, SENDER, VERSION, N1Keys, N1Transfer  # noqa: E402

type KeyMaker = Callable[[str, KeyRole], SigningKey]

# The example policy's checkpoint age limit, as in tests/scenarios/test_verify.py.
MAX_AGE: Final = 86_400
ROWS: Final = {row.path: row for row in DFR15_ROWS}
# Scenarios with no eviSeal input, and why (A4 section 5.2: listed, not scored).
UNSUPPORTED: Final = {
    "P2b": "Not run for the pilot (#41): no format proves supersession",
    "P6": "Not run for the pilot (#30): every listed member is inside the ZIP",
}


@dataclass(frozen=True)
class VerifyCall:
    """What one eviseal verify call reads."""

    archive: Path
    files: ReceiverFiles
    store: Path
    checkpoint: Path | None
    time: datetime


# ---------------------------------------------------------------------------
# Keys and the valid inputs
# ---------------------------------------------------------------------------


def n1_keys(key: KeyMaker) -> N1Keys:
    """N1's two server keys from ``key``, under the IDs the seeded keys use."""
    return N1Keys(
        system=key("system-test", KeyRole.SYSTEM),
        checkpoint=key("checkpoint-test", KeyRole.CHECKPOINT),
    )


def fresh_n1_keys() -> N1Keys:
    """New N1 keys for one evaluation run."""
    return n1_keys(generate_signing_key)


def start(folder: Path, key: KeyMaker, **options: Any) -> tuple[N1Transfer, ReceiverFiles]:
    """N1 under keys from ``key``, and receiver files that trust its server keys."""
    n1 = make_n1(folder, keys=n1_keys(key), **options)
    receiver = folder / "receiver"
    receiver.mkdir()
    files = trust_server_keys(write_receiver_files(receiver), n1.system_key, n1.checkpoint_key)
    return n1, files


def own(folder: Path, n1: N1Transfer) -> Path:
    """N1's own checkpoint as a file."""
    return checkpoint_file(folder, codec.canonicalize(n1.checkpoint))


def call(
    n1: N1Transfer,
    files: ReceiverFiles,
    folder: Path,
    checkpoint: Path | None,
    *,
    archive: Path | None = None,
    now: datetime | None = None,
) -> VerifyCall:
    """One verify call on N1's ZIP or ``archive``, at the tests' run time unless ``now``."""
    return VerifyCall(
        archive or n1.zip_path, files, folder / "store", checkpoint, now or run_time(n1)
    )


def too_late(n1: N1Transfer) -> datetime:
    """One second past the policy's checkpoint age limit (F1, P3)."""
    return parse_timestamp(n1.checkpoint.issue_time) + timedelta(seconds=MAX_AGE + 1)


def first_run(n1: N1Transfer, files: ReceiverFiles, folder: Path, checkpoint: Path) -> None:
    """An unmeasured first run of N1 that fills the store (X1, X2)."""
    before = os.environ.get(RECEIVER_KEY_PASSPHRASE_ENV)
    os.environ[RECEIVER_KEY_PASSPHRASE_ENV] = RECEIVER_PASSPHRASE
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            verify(n1, files, folder / "store", checkpoint)
    finally:
        if before is None:
            del os.environ[RECEIVER_KEY_PASSPHRASE_ENV]
        else:
            os.environ[RECEIVER_KEY_PASSPHRASE_ENV] = before


# ---------------------------------------------------------------------------
# Receiver scenarios, each as in tests/scenarios/test_verify.py
# ---------------------------------------------------------------------------


def valid(folder: Path, key: KeyMaker) -> VerifyCall:
    """N1, N2 and V1: N1 with its own checkpoint."""
    n1, files = start(folder, key)
    return call(n1, files, folder, own(folder, n1))


def appended(name: str, info: zipfile.ZipInfo, data: bytes) -> Callable[..., VerifyCall]:
    """S1 to S3: one more member in N1's ZIP."""

    def build(folder: Path, key: KeyMaker) -> VerifyCall:
        n1, files = start(folder, key)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)  # S2's duplicate name
            unsafe = add_member(n1, folder / name, info, data)
        return call(n1, files, folder, own(folder, n1), archive=unsafe)

    return build


def bomb() -> zipfile.ZipInfo:
    """S3's member: four MiB of zeros, deflated."""
    info = zipfile.ZipInfo("exhibits/bomb")
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def t1(folder: Path, key: KeyMaker) -> VerifyCall:
    """T1: one bit of the exhibit changed."""
    n1, files = start(folder, key)
    tampered = rewrite_zip(n1.zip_path, folder / "t1.zip", {EXHIBIT: changed_exhibit(n1)})
    return call(n1, files, folder, own(folder, n1), archive=tampered)


def t2(folder: Path, key: KeyMaker) -> VerifyCall:
    """T2: the exhibit member removed."""
    n1, files = start(folder, key)
    missing = rewrite_zip(n1.zip_path, folder / "t2.zip", {EXHIBIT: None})
    return call(n1, files, folder, own(folder, n1), archive=missing)


def p8(folder: Path, key: KeyMaker) -> VerifyCall:
    """P8: T1's change, with no checkpoint."""
    n1, files = start(folder, key)
    tampered = rewrite_zip(n1.zip_path, folder / "p8.zip", {EXHIBIT: changed_exhibit(n1)})
    return call(n1, files, folder, None, archive=tampered)


def t3(folder: Path, key: KeyMaker) -> VerifyCall:
    """T3: the manifest signed by another key under the system key's ID."""
    n1, files = start(folder, key)
    impostor = dataclasses.replace(key("impostor", KeyRole.SYSTEM), key_id=n1.system_key.key_id)
    forged = lab_zip(n1, folder / "t3.zip", key=impostor)
    return call(n1, files, folder, own(folder, n1), archive=forged)


def t4(folder: Path, key: KeyMaker) -> VerifyCall:
    """T4: a receiver that pins other server keys than N1's."""
    n1 = make_n1(folder, keys=n1_keys(key))
    receiver = folder / "other-receiver"
    receiver.mkdir()
    other_keys = write_receiver_files(receiver)  # pins other server keys than N1's
    return call(n1, other_keys, folder, own(folder, n1))


def t5(folder: Path, key: KeyMaker) -> VerifyCall:
    """T5: the manifest signed by the checkpoint key, pinned only for checkpoints."""
    n1, files = start(folder, key)
    # The checkpoint key pair is pinned, but only for checkpoints.
    as_system = dataclasses.replace(n1.checkpoint_key, role=KeyRole.SYSTEM)
    wrong_role = lab_zip(n1, folder / "t5.zip", key=as_system)
    return call(n1, files, folder, own(folder, n1), archive=wrong_role)


def t6(folder: Path, key: KeyMaker) -> VerifyCall:
    """T6: the case ID edited in the signed manifest."""
    n1, files = start(folder, key)
    edited = n1.package.manifest.model_copy(update={"case_id": "case-002"})
    target = rewrite_zip(
        n1.zip_path, folder / "t6.zip", {package.MANIFEST_PATH: codec.canonicalize(edited)}
    )
    return call(n1, files, folder, own(folder, n1), archive=target)


def c1(folder: Path, key: KeyMaker) -> VerifyCall:
    """C1: the manifest's signature bytes corrupted."""
    n1, files = start(folder, key)
    signature = n1.package.manifest.signature
    if signature is None:
        raise SystemExit("N1's manifest has no signature.")
    corrupted = ("1" if signature[0] == "0" else "0") + signature[1:]
    edited = n1.package.manifest.model_copy(update={"signature": corrupted})
    target = rewrite_zip(
        n1.zip_path, folder / "c1.zip", {package.MANIFEST_PATH: codec.canonicalize(edited)}
    )
    return call(n1, files, folder, own(folder, n1), archive=target)


def c3(folder: Path, key: KeyMaker) -> VerifyCall:
    """C3: the exhibit changed, rows and root recomputed, the old signature kept."""
    n1, files = start(folder, key)
    rewritten = lab_zip(n1, folder / "c3.zip", {EXHIBIT: changed_exhibit(n1)}, key=None)
    return call(n1, files, folder, own(folder, n1), archive=rewritten)


def relogged(name: str, log: Callable[[N1Transfer], bytes]) -> Callable[..., VerifyCall]:
    """T7, C2 and P5: a changed custody log, the manifest signed again with the lab key."""

    def build(folder: Path, key: KeyMaker) -> VerifyCall:
        n1, files = start(folder, key)
        target = lab_zip(n1, folder / name, {package.CUSTODY_LOG_PATH: log(n1)}, key=n1.system_key)
        return call(n1, files, folder, own(folder, n1), archive=target)

    return build


def context(**fields: object) -> Callable[..., VerifyCall]:
    """P4 and P7: a receiver policy that expects another case or recipient."""

    def build(folder: Path, key: KeyMaker) -> VerifyCall:
        n1, files = start(folder, key)
        change_policy(files, **fields)
        return call(n1, files, folder, own(folder, n1))

    return build


def f0(folder: Path, key: KeyMaker) -> VerifyCall:
    """F0: no checkpoint."""
    n1, files = start(folder, key)
    return call(n1, files, folder, None)


def f1(folder: Path, key: KeyMaker) -> VerifyCall:
    """F1: the only checkpoint past the policy's age limit."""
    n1, files = start(folder, key)
    return call(n1, files, folder, own(folder, n1), now=too_late(n1))


def f2(folder: Path, key: KeyMaker) -> VerifyCall:
    """F2: the only checkpoint unsigned."""
    n1, files = start(folder, key)
    unsigned = n1.checkpoint.model_copy(update={"signature": None})
    return call(n1, files, folder, checkpoint_file(folder, codec.canonicalize(unsigned)))


def f3(folder: Path, key: KeyMaker) -> VerifyCall:
    """F3: the package's own log tip offered as the checkpoint."""
    n1, files = start(folder, key)
    # The manifest's own tip, signed with the system key pair.
    package_tip = custody.checkpoint(
        n1.custody_log,
        dataclasses.replace(n1.system_key, role=KeyRole.CHECKPOINT),
        issuer=SENDER,
        issue_time=n1.checkpoint.issue_time,
    )
    return call(n1, files, folder, checkpoint_file(folder, codec.canonicalize(package_tip)))


def p1(folder: Path, key: KeyMaker) -> VerifyCall:
    """P1: a checkpoint one entry beyond the package's log."""
    n1, files = start(folder, key)
    beyond = checkpoint_over(n1, later_log(n1))
    return call(n1, files, folder, checkpoint_file(folder, codec.canonicalize(beyond)))


def f4(folder: Path, key: KeyMaker) -> VerifyCall:
    """F4: after a restart, a later checkpoint is already trusted."""
    n1, files = start(folder, key)
    trust_earlier(folder / "store", checkpoint_over(n1, later_log(n1)))
    return call(n1, files, folder, own(folder, n1))


def f5(folder: Path, key: KeyMaker) -> VerifyCall:
    """F5: after a restart, a trusted checkpoint conflicts with the log."""
    n1, files = start(folder, key)
    trust_earlier(folder / "store", checkpoint_over(n1, later_log(n1, replace_tip=True)))
    return call(n1, files, folder, own(folder, n1))


def p2a(folder: Path, key: KeyMaker) -> VerifyCall:
    """P2a: an accepted later checkpoint, supplied again with the older export."""
    n1, files = start(folder, key)
    newer = checkpoint_over(n1, later_log(n1))
    trust_earlier(folder / "store", newer, Decision.ACCEPT)
    return call(n1, files, folder, checkpoint_file(folder, codec.canonicalize(newer)))


def p3(folder: Path, key: KeyMaker) -> VerifyCall:
    """P3: no checkpoint, and the saved copy past the age limit."""
    n1, files = start(folder, key)
    trust_earlier(folder / "store", n1.checkpoint)
    return call(n1, files, folder, None, now=too_late(n1))


def faulty_grant(**changes: object) -> Callable[..., VerifyCall]:
    """A1, A3r and A4 to A6: N1 built with a faulty signed grant."""

    def build(folder: Path, key: KeyMaker) -> VerifyCall:
        n1, files = start(folder, key, approval_changes=changes)
        return call(n1, files, folder, own(folder, n1))

    return build


def a2(folder: Path, key: KeyMaker) -> VerifyCall:
    """A2: the exhibit row and the grant removed, the manifest signed again."""
    n1, files = start(folder, key)
    no_grant = {"request_id": None, "approval_id": None, "approved_investigator": None}
    target = lab_zip(
        n1, folder / "a2.zip", {APPROVAL: None}, rows={EXHIBIT: no_grant}, key=n1.system_key
    )
    return call(n1, files, folder, own(folder, n1), archive=target)


def a7(folder: Path, key: KeyMaker) -> VerifyCall:
    """A7: the grant signed for another item version."""
    n1, files = start(folder, key)
    other_version = codec.sign(
        n1.approval.model_copy(update={"version": VERSION + 1}), n1.system_key
    )
    target = lab_zip(
        n1, folder / "a7.zip", {APPROVAL: codec.canonicalize(other_version)}, key=n1.system_key
    )
    return call(n1, files, folder, own(folder, n1), archive=target)


def x1(folder: Path, key: KeyMaker) -> VerifyCall:
    """X1: N1 again after a first run."""
    n1, files = start(folder, key)
    checkpoint = own(folder, n1)
    first_run(n1, files, folder, checkpoint)
    return call(n1, files, folder, checkpoint)


def x2(folder: Path, key: KeyMaker) -> VerifyCall:
    """X2: another ZIP under N1's sender and transfer ID after a first run."""
    n1, files = start(folder, key)
    checkpoint = own(folder, n1)
    first_run(n1, files, folder, checkpoint)
    # Same sender and transfer ID, other bytes: the sender's declared policy version.
    request = dataclasses.replace(n1.request, policy_version="policy-2")
    other = build_package(request, n1.system_key, folder / "x2.zip").path
    return call(n1, files, folder, checkpoint, archive=other)


RECEIVER: Final[dict[str, Callable[[Path, KeyMaker], VerifyCall]]] = {
    "N1": valid,
    "N2": valid,
    "V1": valid,
    "S1": appended("s1.zip", zipfile.ZipInfo("../outside.txt"), b"escape"),
    "S2": appended("s2.zip", zipfile.ZipInfo(EXHIBIT), b"second copy"),
    "S3": appended("s3.zip", bomb(), bytes(4 * 1024 * 1024)),
    "T1": t1,
    "T2": t2,
    "P8": p8,
    "T3": t3,
    "T4": t4,
    "T5": t5,
    "T6": t6,
    "C1": c1,
    "C3": c3,
    "T7": relogged("t7.zip", lambda n1: package.encode_custody_log(n1.custody_log[:-1])),
    "C2": relogged("c2.zip", lambda n1: changed_log(n1, 2, actor="someone.else")),
    # Entry 1 of the N1 log is the intake event.
    "P5": relogged("p5.zip", lambda n1: changed_log(n1, 1, signature=None)),
    "P4": context(case_id="case-002"),
    "P7": context(recipient="another-team"),
    "F0": f0,
    "F1": f1,
    "F2": f2,
    "F3": f3,
    "P1": p1,
    "F4": f4,
    "F5": f5,
    "P2a": p2a,
    "P3": p3,
    "A1": faulty_grant(requester="someone.else"),
    "A3r": faulty_grant(permitted_action=GrantAction.ACCESS),
    "A4": faulty_grant(approver=INVESTIGATOR),
    "A5": faulty_grant(approver_role=Role.INVESTIGATOR),
    "A6": faulty_grant(approver="leader.two"),
    "A2": a2,
    "A7": a7,
    "X1": x1,
    "X2": x2,
}


# ---------------------------------------------------------------------------
# Image scenarios on the DFR-15 partition
# ---------------------------------------------------------------------------


def dfr15_file(image: Path, path: str) -> bytes:
    """The bytes of one regular file of DFR-15, read with icat and checked against its row."""
    row = ROWS[path]
    data = subprocess.run(  # noqa: S603 - fixed command on the DFR-15 partition
        ["icat", "-f", "ext4", str(image), str(row.inode)],  # noqa: S607
        capture_output=True,
        check=True,
    ).stdout
    if codec.digest_bytes(data) != row.sha256:
        raise SystemExit(f"icat read other bytes for {path} than its DFR-15 row.")
    return data


@dataclass(frozen=True)
class ImageClaim:
    """An exhibit claimed from a path of DFR-15."""

    path: str
    data: bytes
    profile: str = ext4.RAW_EXT4_PROFILE


def image_claims(image: Path) -> dict[str, ImageClaim]:
    """The claim of each image scenario, on the same paths as the ProofTrail recipes."""
    vega = dfr15_file(image, "Lyra-dir-X4/Vega-FileInDir-X4")
    return {
        "N3": ImageClaim("Lyra-dir-X4/Vega-FileInDir-X4", vega),
        "I1a": ImageClaim("fake-X4.txt", b"This text was never inside the image\n"),
        # A listed file with its own bytes, from an image outside the supported profile.
        "I1b": ImageClaim(
            "Mintaka-X4.txt", dfr15_file(image, "Mintaka-X4.txt"), profile="raw-ext4-2"
        ),
        "I2": ImageClaim("Mintaka-X4.txt", b"Other bytes under a listed path\n"),
        "I3": ImageClaim("Lyra-dir-X4/absent-X4.txt", vega),
        "I4": ImageClaim("Canopus-hard-link-X4.txt", dfr15_file(image, "Canopus-hard-link-X4.txt")),
    }


def image_call(folder: Path, key: KeyMaker, claimed: ImageClaim) -> VerifyCall:
    """N1 around the claimed bytes, its ZIP written by the package builder with the claim.

    The DFR-15 inventory and certificate come from tests/support/image_claims.py
    and are signed with N1's system key; the builder packs them under the
    image's item (#64).
    """
    n1, files = start(folder, key, exhibit=claimed.data)
    image = signed_image(n1.system_key, profile=claimed.profile)
    claim = claim_for(claimed.path, size=len(claimed.data), sha256=codec.digest_bytes(claimed.data))
    exhibit = dataclasses.replace(n1.request.exhibits[0], claim=claim)
    request = dataclasses.replace(
        n1.request,
        exhibits=[exhibit],
        inventories=[image.inventory],
        source_certificates=[image.certificate],
    )
    archive = build_package(request, n1.system_key, folder / "claim.zip").path
    return call(n1, files, folder, own(folder, n1), archive=archive)


# ---------------------------------------------------------------------------
# Receipt scenarios, as in tests/scenarios/test_receipts.py
# ---------------------------------------------------------------------------


def receipt(folder: Path, scenario: str) -> ReceiptCase:
    """R0, or R0 with the scenario's one change (the first case of each test)."""
    case = write_receipt_case(folder)
    if scenario == "R1":
        changed = json.loads(case.receipt_path.read_bytes())
        changed["decision"] = "Reject"  # the signature stays as it was
        case.receipt_path.write_text(json.dumps(changed))
    elif scenario == "R2":
        # The same key ID as the pinned key.
        substitute = generate_signing_key("receiver-test", KeyRole.RECEIVER)
        case.write_receipt(
            sign_receipt(
                case.report,
                receipt_id="receipt-001",
                receiver_id=receipts.RECEIVER_ID,
                case_id=receipts.CASE_ID,
                transfer_id=receipts.TRANSFER_ID,
                time="2026-12-08T10:00:00Z",
                key=substitute,
            )
        )
    elif scenario == "R3":
        other = write_receipt_case(folder / "other", archive=b"another transfer's archive")
        for name in ("receipt_path", "report_path", "receiver_key_path"):
            shutil.copyfile(getattr(other, name), getattr(case, name))
    return case


# ---------------------------------------------------------------------------
# Writing the inputs
# ---------------------------------------------------------------------------


def relative(path: Path | None, folder: Path) -> str | None:
    """``path`` relative to ``folder``, as inputs.json names it."""
    return None if path is None else path.relative_to(folder).as_posix()


def write_verify(folder: Path, scenario: str, inputs: VerifyCall) -> None:
    """Write inputs.json for a verify call built in ``folder``."""
    record = {
        "scenario": scenario,
        "command": "verify",
        "archive": relative(inputs.archive, folder),
        "policy": relative(inputs.files.policy_path, folder),
        "signing_key": relative(inputs.files.signing_key_path, folder),
        "checkpoint": relative(inputs.checkpoint, folder),
        "store": relative(inputs.store, folder),
        "time": inputs.time.isoformat(),
    }
    (folder / "inputs.json").write_text(json.dumps(record, indent=2), encoding="utf-8")


def write_receipt(folder: Path, scenario: str, case: ReceiptCase) -> None:
    """Write inputs.json for a check-receipt call built in ``folder``."""
    record = {
        "scenario": scenario,
        "command": "check-receipt",
        "receipt": relative(case.receipt_path, folder),
        "archive": relative(case.zip_path, folder),
        "report": relative(case.report_path, folder),
        "receiver_key": relative(case.receiver_key_path, folder),
    }
    (folder / "inputs.json").write_text(json.dumps(record, indent=2), encoding="utf-8")


def write_export(folder: Path, scenario: str) -> None:
    """Write inputs.json for A3: an export tried with an access-only grant."""
    folder.mkdir(parents=True)
    record = {"scenario": scenario, "command": "export", "action": GrantAction.ACCESS.value}
    (folder / "inputs.json").write_text(json.dumps(record, indent=2), encoding="utf-8")


def build_all(out: Path, key: KeyMaker, dfr15: Path | None) -> dict[str, str]:
    """Write every scenario's inputs under ``out``; return the scenarios with none."""
    unsupported = dict(UNSUPPORTED)
    for scenario, build in RECEIVER.items():
        folder = out / scenario
        folder.mkdir(parents=True)
        write_verify(folder, scenario, build(folder, key))
    if dfr15 is not None and dfr15.is_file():
        for scenario, claimed in image_claims(dfr15).items():
            folder = out / scenario
            folder.mkdir(parents=True)
            write_verify(folder, scenario, image_call(folder, key, claimed))
    else:
        for scenario in ("N3", "I1a", "I1b", "I2", "I3", "I4"):
            unsupported[scenario] = "the DFR-15 partition is not in the work folder"
    for scenario in ("R0", "R1", "R2", "R3"):
        folder = out / scenario
        write_receipt(folder, scenario, receipt(folder, scenario))
    write_export(out / "A3", "A3")
    return unsupported


def main() -> None:
    """Build one repetition's inputs with fresh keys."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("out", type=Path)
    parser.add_argument("--dfr15", type=Path, help="the DFR-15 ext4 partition")
    options = parser.parse_args()
    options.out.mkdir(parents=True, exist_ok=True)
    unsupported = build_all(options.out, generate_signing_key, options.dfr15)
    (options.out / "unsupported.json").write_text(
        json.dumps(unsupported, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
