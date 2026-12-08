"""Build the H1 to H8 held-out inputs for one repetition, with fresh keys.

    python /scripts/heldout_inputs.py OUT --specs /specs

Runs inside the eviSeal evaluation image, from /opt/eviseal, like
eviseal_inputs.py, and writes the same inputs.json, so eviseal_case.py runs
the real CLI on each variant. The seal is checked again here (read_specs)
before any spec is read.

Each variant starts from the support builders in tests/support (N1 and the
receipt case) and makes its change with the helpers its development sibling
uses, or with eviseal.core where no helper fits. Nothing under tests/, src/ or
fixtures/ changes. No expected outcome is written here: heldout_runs.py reads
it from the spec. Every build also checks that its change is in the inputs
and stops otherwise.

OUT/<H>/build.json records the choices a build made, and OUT/unsupported.json
the variants with no input, and why (Not run).

Owner: Saeed Alzahrani (@salza93), task SAE-7
Design: A4 section 5.3 and Appendix B.6, issue #23
"""

import argparse
import dataclasses
import json
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any, Final

from eviseal_inputs import VerifyCall, call, own, start, write_verify  # puts tests/ on sys.path
from heldout_runs import SEED_NOTE, read_specs

FIXTURES = Path.cwd() / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))

import ext4_image  # noqa: E402
from synthetic import MIB, synthetic_bytes  # noqa: E402

from eviseal.core import codec, custody, ext4, package  # noqa: E402
from eviseal.core.clock import format_timestamp, parse_timestamp  # noqa: E402
from eviseal.core.custody import CustodyEvent  # noqa: E402
from eviseal.core.keys import generate_signing_key  # noqa: E402
from eviseal.core.receipt import sign_receipt  # noqa: E402
from eviseal.core.records import (  # noqa: E402
    Approval,
    Coverage,
    CustodyAction,
    CustodyResult,
    ExtractionClaim,
    FileType,
    IntakeCertificate,
    Inventory,
)
from eviseal.server.services.packaging import build_package  # noqa: E402
from support.receipts import RECEIVER_ID, build_report, write_receipt_case  # noqa: E402
from support.receiver_inputs import (  # noqa: E402
    APPROVAL,
    EXHIBIT,
    checkpoint_file,
    checkpoint_over,
    lab_zip,
)
from support.receiver_runs import rewrite_zip  # noqa: E402
from support.transfers import (  # noqa: E402
    CASE_ID,
    FILE_NAME,
    ITEM_ID,
    OFFICER,
    VERSION,
    N1Transfer,
)

type Spec = dict[str, str]
type Built = tuple[dict[str, Any], dict[str, Any]]

KEY: Final = generate_signing_key  # every key is new in each repetition
OTHER_CASE: Final = "case-002"
OTHER_ITEM: Final = "item-002"
OTHER_TRANSFER: Final = "transfer-002"
IMAGE_ITEM: Final = "item-ext4"
RECEIPT_TIME: Final = "2026-12-08T10:00:00Z"
# H8: the entry number of the index entry the runner adds to N1's four.
ADDED_ENTRY: Final = 2


class BuildError(Exception):
    """A built input lacks the change its variant needs."""


def require(condition: bool, message: str) -> None:
    """Stop the build unless ``condition`` holds."""
    if not condition:
        raise BuildError(message)


def seed_number(spec: Spec) -> int:
    """The spec's seed read as a hexadecimal number."""
    return int(spec["seed"], 16)


def seeded_bytes(spec: Spec, size: int) -> bytes:
    """``size`` bytes from fixtures/synthetic.py, with the spec's seed as the file name."""
    return synthetic_bytes(spec["seed"], size)


def verify_inputs(folder: Path, variant: str, inputs: VerifyCall) -> dict[str, Any]:
    """inputs.json for a verify call, as eviseal_inputs.py writes it."""
    write_verify(folder, variant, inputs)
    record: dict[str, Any] = json.loads((folder / "inputs.json").read_text(encoding="utf-8"))
    return record


def rebuilt(n1: N1Transfer, folder: Path, name: str, **changes: Any) -> N1Transfer:
    """N1 with some request fields changed, its ZIP written again by the package builder."""
    request = dataclasses.replace(n1.request, **changes)
    built = build_package(request, n1.system_key, folder / name)
    return dataclasses.replace(n1, zip_path=built.path, package=built, request=request)


def member(archive: Path, path: str) -> bytes:
    """One member of a ZIP."""
    with zipfile.ZipFile(archive) as opened:
        return opened.read(path)


def drop_unused(n1: N1Transfer) -> None:
    """Delete N1's own ZIP and exhibit copy, which the variant's call does not read."""
    n1.zip_path.unlink()
    n1.exhibit_source.unlink()


# ---------------------------------------------------------------------------
# Receiver variants
# ---------------------------------------------------------------------------


def h1(folder: Path, spec: Spec) -> Built:
    """N1 with a 3 MiB exhibit named as a PDF, its certificate signed again."""
    n1, files = start(folder, KEY, exhibit=seeded_bytes(spec, 3 * MIB))
    name = Path(FILE_NAME).with_suffix(".pdf").name
    certificate = codec.sign(n1.certificate.model_copy(update={"file_name": name}), n1.system_key)
    exhibit = dataclasses.replace(n1.request.exhibits[0], certificate=certificate)
    variant = rebuilt(n1, folder, "h1.zip", exhibits=[exhibit])
    carried = codec.parse_record(
        member(variant.zip_path, package.certificate_path(ITEM_ID, VERSION)), IntakeCertificate
    )
    require(len(member(variant.zip_path, EXHIBIT)) == 3 * MIB, "the exhibit is not 3 MiB")
    require(carried.file_name == name, "the certificate does not name a .pdf file")
    drop_unused(n1)
    inputs = call(n1, files, folder, own(folder, n1), archive=variant.zip_path)
    return verify_inputs(folder, "H1", inputs), {"exhibit_bytes": 3 * MIB, "file_name": name}


def h2(folder: Path, spec: Spec) -> Built:
    """N1 with a 64 MiB exhibit, one byte of it changed after export (as T1)."""
    n1, files = start(folder, KEY, exhibit=seeded_bytes(spec, 64 * MIB))
    data = bytearray(n1.exhibit_source.read_bytes())
    offset = len(data) // 2
    data[offset] ^= 0x01
    target = rewrite_zip(n1.zip_path, folder / "h2.zip", {EXHIBIT: bytes(data)})
    before, after = member(n1.zip_path, EXHIBIT), member(target, EXHIBIT)
    require(
        len(after) == len(before)
        and after[offset] == before[offset] ^ 0x01
        and (after[:offset], after[offset + 1 :]) == (before[:offset], before[offset + 1 :]),
        "the exhibit does not differ in exactly the middle byte",
    )
    require(
        member(n1.zip_path, package.MANIFEST_PATH) == member(target, package.MANIFEST_PATH),
        "the manifest changed",
    )
    drop_unused(n1)
    inputs = call(n1, files, folder, own(folder, n1), archive=target)
    return verify_inputs(folder, "H2", inputs), {"exhibit_bytes": len(data), "offset": offset}


def folders_of(paths: set[str]) -> set[str]:
    """Every folder that holds one of ``paths``, the image root as ""."""
    found = {""}
    for path in paths:
        parts = path.split("/")[:-1]
        found.update("/".join(parts[:end]) for end in range(1, len(parts) + 1))
    return found


def joined(folder: str, name: str) -> str:
    """``name`` in ``folder``, a path as the listing writes it."""
    return f"{folder}/{name}" if folder else name


def h3(folder: Path, spec: Spec) -> Built:
    """N1 claimed from a file of the 8 MiB ext4 image under a path in another folder.

    fixtures/ext4_image.py builds the image, enumerate_files lists it as
    intake does, and the inventory and certificate are signed with N1's
    system key for that image. The seed picks the file and the folder; the
    claim keeps the file's name, bytes, size and hash.
    """
    with tempfile.TemporaryDirectory() as scratch:
        record = ext4_image.build(Path(scratch))
        image = Path(scratch) / ext4_image.IMAGE_NAME
        listing = ext4.enumerate_files(image, ext4.RAW_EXT4_PROFILE)
        require(listing.complete, "the listing of the image is not complete")
        rows = list(listing.entries)
        listed = {row.path for row in rows}
        regular = sorted(
            (row for row in rows if row.file_type == FileType.REGULAR and row.size > 0),
            key=lambda row: row.path,
        )
        number = seed_number(spec)
        source = regular[number % len(regular)]
        name = source.path.rsplit("/", 1)[-1]
        home = source.path.rsplit("/", 1)[0] if "/" in source.path else ""
        targets = sorted(
            place
            for place in folders_of(listed)
            if place != home and joined(place, name) not in listed
        )
        claimed = joined(targets[(number // len(regular)) % len(targets)], name)
        data = subprocess.run(  # noqa: S603 - fixed command on the image built above
            ["icat", "-f", "ext4", str(image), str(source.inode)],  # noqa: S607
            capture_output=True,
            check=True,
        ).stdout
        image_sha256, image_size = codec.digest_bytes(image.read_bytes()), image.stat().st_size
    require(codec.digest_bytes(data) == source.sha256, "icat read other bytes than the row")
    require(claimed not in listed and claimed != source.path, "the claimed path is listed")

    n1, files = start(folder, KEY, exhibit=data)
    key, tree_root = n1.system_key, ext4.root(rows)
    # The same fields signed_image (tests/support/image_claims.py) signs, for this image.
    inventory = codec.sign(
        Inventory(
            case_id=CASE_ID,
            item_id=IMAGE_ITEM,
            version=1,
            image_sha256=image_sha256,
            profile=ext4.RAW_EXT4_PROFILE,
            leaf_count=len(rows),
            merkle_root=tree_root,
            files=rows,
            signer_key_id=key.key_id,
        ),
        key,
    )
    certificate = codec.sign(
        IntakeCertificate(
            case_id=CASE_ID,
            item_id=IMAGE_ITEM,
            version=1,
            file_name=ext4_image.IMAGE_NAME,
            size=image_size,
            sha256=image_sha256,
            intake_time="2026-12-07T09:30:00Z",
            officer=OFFICER,
            coverage=Coverage.COMPLETE,
            profile=ext4.RAW_EXT4_PROFILE,
            leaf_count=len(rows),
            merkle_root=tree_root,
            signer_key_id=key.key_id,
        ),
        key,
    )
    claim = ExtractionClaim(
        source_item_id=IMAGE_ITEM,
        source_version=1,
        path=claimed,
        size=len(data),
        sha256=codec.digest_bytes(data),
    )
    exhibit = dataclasses.replace(n1.request.exhibits[0], claim=claim)
    variant = rebuilt(
        n1,
        folder,
        "h3.zip",
        exhibits=[exhibit],
        inventories=[inventory],
        source_certificates=[certificate],
    )
    drop_unused(n1)
    inputs = call(n1, files, folder, own(folder, n1), archive=variant.zip_path)
    notes = {
        "image_sha256": image_sha256,
        "e2fsprogs": record["e2fsprogs"],
        "listed_path": source.path,
        "claimed_path": claimed,
        "note": f"the file listed at {source.path} is claimed at {claimed}",
    }
    return verify_inputs(folder, "H3", inputs), notes


def h4(folder: Path, spec: Spec) -> Built:
    """N1 released under a grant signed for version 2 of the item (as A7)."""
    n1, files = start(folder, KEY)
    grant = codec.sign(n1.approval.model_copy(update={"version": VERSION + 1}), n1.system_key)
    target = lab_zip(
        n1, folder / "h4.zip", {APPROVAL: codec.canonicalize(grant)}, key=n1.system_key
    )
    carried = codec.parse_record(member(target, APPROVAL), Approval)
    require(carried.version == VERSION + 1 and n1.certificate.version == VERSION, "versions")
    drop_unused(n1)
    inputs = call(n1, files, folder, own(folder, n1), archive=target)
    return verify_inputs(folder, "H4", inputs), {"grant_version": VERSION + 1}


def h6(folder: Path, spec: Spec) -> Built:
    """N1 with its own checkpoint, checked one second past the policy's age limit."""
    n1, files = start(folder, KEY)
    limit = json.loads(files.policy_path.read_text(encoding="utf-8"))["max_checkpoint_age_s"]
    now = parse_timestamp(n1.checkpoint.issue_time) + timedelta(seconds=limit + 1)
    require(not (folder / "store").exists(), "the store already holds a checkpoint")
    inputs = call(n1, files, folder, own(folder, n1), now=now)
    return verify_inputs(folder, "H6", inputs), {"max_checkpoint_age_s": limit}


def h7(folder: Path, spec: Spec) -> Built:
    """N1 with only a checkpoint for another case's log, signed by N1's checkpoint key."""
    n1, files = start(folder, KEY)
    event = CustodyEvent(
        case_id=OTHER_CASE,
        time=n1.custody_log[0].time,
        actor=OFFICER,
        action=CustodyAction.INTAKE,
        result=CustodyResult.SUCCESS,
        item_id=OTHER_ITEM,
        version=1,
    )
    other = checkpoint_over(n1, [custody.append([], event, n1.system_key)])
    require(other.case_id == OTHER_CASE != n1.checkpoint.case_id, "the checkpoint's case")
    require(other.signer_key_id == n1.checkpoint_key.key_id, "the checkpoint's signer")
    inputs = call(n1, files, folder, checkpoint_file(folder, codec.canonicalize(other)))
    return verify_inputs(folder, "H7", inputs), {"checkpoint_case": OTHER_CASE}


def h8(folder: Path, spec: Spec) -> Built:
    """A five-entry N1 with one middle entry removed, the manifest signed again (as C2).

    The base adds an index entry five minutes after intake to N1's four, and
    its checkpoint names the new tip. The seed picks entry 2, 3 or 4, and
    build.json says when it picks the added entry.
    """
    n1, files = start(folder, KEY)
    events = [
        CustodyEvent(
            case_id=entry.case_id,
            time=entry.time,
            actor=entry.actor,
            action=entry.action,
            result=entry.result,
            item_id=entry.item_id,
            version=entry.version,
            request_id=entry.request_id,
            details=entry.details,
        )
        for entry in n1.custody_log
    ]
    intake = parse_timestamp(events[0].time)
    events.insert(
        ADDED_ENTRY - 1,
        CustodyEvent(
            case_id=CASE_ID,
            time=format_timestamp(intake + timedelta(minutes=5)),
            actor=OFFICER,
            action=CustodyAction.INDEX,
            result=CustodyResult.SUCCESS,
            item_id=ITEM_ID,
            version=VERSION,
        ),
    )
    log: list[Any] = []
    for event in events:
        log.append(custody.append(log, event, n1.system_key))
    base = rebuilt(n1, folder, "h8-base.zip", custody_log=log)
    base = dataclasses.replace(base, custody_log=log, checkpoint=checkpoint_over(n1, log))
    removed = 2 + seed_number(spec) % (len(log) - 2)
    kept = [entry for entry in log if entry.entry_number != removed]
    target = lab_zip(
        base,
        folder / "h8.zip",
        {package.CUSTODY_LOG_PATH: package.encode_custody_log(kept)},
        key=n1.system_key,
    )
    base_lines = member(base.zip_path, package.CUSTODY_LOG_PATH).splitlines()
    lines = member(target, package.CUSTODY_LOG_PATH).splitlines()
    require(len(log) == 5 and 1 < removed < len(log), "the removed entry is not a middle one")
    require(lines == base_lines[: removed - 1] + base_lines[removed:], "other entries changed")
    drop_unused(n1)
    base.zip_path.unlink()
    checkpoint = checkpoint_file(folder, codec.canonicalize(base.checkpoint))
    inputs = call(base, files, folder, checkpoint, archive=target)
    notes = {
        "entries": len(log),
        "added_entry": ADDED_ENTRY,
        "removed_entry": removed,
        "seed_on_added_entry": removed == ADDED_ENTRY,
        "note": f"entry {removed} of 5 removed",
    }
    return verify_inputs(folder, "H8", inputs), notes


# ---------------------------------------------------------------------------
# Receipt variant
# ---------------------------------------------------------------------------


def h5(folder: Path, spec: Spec) -> Built:
    """Case A's valid receipt presented for case B's transfer, both to one receiver.

    Case A is R0 (write_receipt_case); case B is signed here by the same
    receiver key for another case and transfer. As in R3, each archive is
    plain bytes, which check-receipt only hashes. The call gives case B's
    ZIP and report and its case and transfer IDs, with case A's receipt.
    """
    case_a = write_receipt_case(folder / "case-a")
    case_b = folder / "case-b"
    case_b.mkdir()
    archive_b = b"the case B transfer's archive"
    report_b = build_report(archive_b)
    receipt_b = sign_receipt(
        report_b,
        receipt_id="receipt-002",
        receiver_id=RECEIVER_ID,
        case_id=OTHER_CASE,
        transfer_id=OTHER_TRANSFER,
        time=RECEIPT_TIME,
        key=case_a.key,
    )
    (case_b / "transfer.zip").write_bytes(archive_b)
    (case_b / "report.json").write_bytes(codec.canonicalize(report_b))
    (case_b / "receipt.json").write_bytes(codec.canonicalize(receipt_b))
    require(case_a.receipt.case_id != OTHER_CASE, "receipt A names case B")
    record = {
        "scenario": "H5",
        "command": "check-receipt",
        "receipt": "case-a/receipt.json",
        "archive": "case-b/transfer.zip",
        "report": "case-b/report.json",
        "receiver_key": "case-a/receiver.pub.json",
        "case_id": OTHER_CASE,
        "transfer_id": OTHER_TRANSFER,
    }
    (folder / "inputs.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    note = "case A's receipt with case B's ZIP, report, case ID and transfer ID"
    return record, {"note": note}


BUILDS: Final[dict[str, Callable[[Path, Spec], Built]]] = {
    "H1": h1,
    "H2": h2,
    "H3": h3,
    "H4": h4,
    "H5": h5,
    "H6": h6,
    "H7": h7,
    "H8": h8,
}


def main() -> None:
    """Check the seal, then build every variant's inputs with fresh keys."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("out", type=Path)
    parser.add_argument("--specs", required=True, type=Path)
    options = parser.parse_args()
    specs = read_specs(options.specs)
    options.out.mkdir(parents=True, exist_ok=True)
    unsupported: dict[str, str] = {}
    for variant, build in BUILDS.items():
        folder = options.out / variant
        folder.mkdir(parents=True)
        try:
            _, notes = build(folder, specs[variant])
        except Exception as exc:
            unsupported[variant] = f"the build failed: {type(exc).__name__}: {exc}"
            (folder / "inputs.json").unlink(missing_ok=True)
            continue
        notes = {"seed_use": SEED_NOTE, **notes}
        (folder / "build.json").write_text(json.dumps(notes, indent=2), encoding="utf-8")
    (options.out / "unsupported.json").write_text(
        json.dumps(unsupported, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
