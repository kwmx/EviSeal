"""N1 round trip: the server's package builder to the receiver's checks.

This is the 8 December integration test (docs/plan.md; A4 Appendix D,
integration risk). It builds the N1 export with the real package builder, then
checks it the way the receiving team's CLI does, using only receiver-side code
and the receiver's own policy:

1. The archive screen freezes and screens the ZIP (SAE-1).
2. The policy, its trusted keys and the roster load from files (SAE-2).
3. The manifest, certificates and approvals parse and verify against the
   trusted keys, and each parses back to exactly the bytes in the ZIP.
4. The members, count and root match the manifest (package_members), and the
   custody log verifies from entry 1 to the signed tip (custody_chain) (SAE-3).
5. The grant passes the approval checks against the receiver's roster (FAI-5).
6. The decision rule turns these rows into Accept (SAE-5).

The keys come from fixed seeds and the exhibit from fixed bytes, so every
machine builds the same ZIP. The test checks it against the pinned N1 hash, so
CI on Linux and Windows compares the bytes across systems.

On the second machine, copy the n1.zip that the first machine built, then run:

    EVISEAL_N1_ZIP=/path/to/n1.zip pytest tests/integration/test_n1_round_trip.py

That also checks the copied ZIP, and requires it to match this machine's build
byte for byte. `eviseal verify` (SAE-3 part 2) adds transfer context, history,
image claims, the report and the receipt.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: A4 Appendix D, docs/plan.md (integration checkpoints)
"""

import json
import os
import shutil
import zipfile
from pathlib import Path
from typing import Any

import pytest

from eviseal.cli import decision
from eviseal.cli.policy import build_roster, load_key_ring, load_policy
from eviseal.cli.screen import screen_zip
from eviseal.core import approval, codec, custody, package
from eviseal.core.keys import save_public_key
from eviseal.core.records import (
    Approval,
    CustodyAction,
    Decision,
    GrantAction,
    IntakeCertificate,
    Manifest,
    Record,
)
from eviseal.core.results import CheckResult, CheckStatus
from support.policies import example_policy
from support.transfers import (
    APPROVAL_ID,
    CASE_ID,
    INVESTIGATOR,
    ITEM_ID,
    LEADER,
    N1_ZIP_SHA256,
    RECIPIENT,
    SENDER,
    TRANSFER_ID,
    VERSION,
    N1Transfer,
    build_n1,
)

# Set to an n1.zip built on another machine to check it here too.
OTHER_MACHINE_ZIP = "EVISEAL_N1_ZIP"


def receiver_policy(folder: Path, transfer: N1Transfer) -> Path:
    """Write a receiver policy for N1 with its trusted public keys, and return its path."""
    keys = folder / "keys"
    keys.mkdir(parents=True)
    save_public_key(transfer.system_key, keys / "system.pub.json")
    save_public_key(transfer.checkpoint_key, keys / "checkpoint.pub.json")
    policy: dict[str, Any] = example_policy()
    policy.update(
        case_id=CASE_ID,
        sender=SENDER,
        recipient=RECIPIENT,
        transfer_id=TRANSFER_ID,
        items=[{"item_id": ITEM_ID, "version": VERSION}],
        roster={
            "version": "roster-1",
            "leaders": [LEADER],
            "investigators": [INVESTIGATOR],
            "export_actors": [INVESTIGATOR],
        },
        trusted_keys=[
            {
                "key_id": transfer.system_key.key_id,
                "file": "keys/system.pub.json",
                "roles": ["system"],
            },
            {
                "key_id": transfer.checkpoint_key.key_id,
                "file": "keys/checkpoint.pub.json",
                "roles": ["checkpoint"],
            },
        ],
        checkpoint_key_ids=[transfer.checkpoint_key.key_id],
    )
    path = folder / "policy.json"
    path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
    return path


def read_record_member(archive: zipfile.ZipFile, path: str) -> bytes:
    """Read one record member, never more than its cap (the screen already enforced it)."""
    cap = package.record_cap(path)
    assert cap is not None, path
    assert archive.getinfo(path).file_size <= cap
    return archive.read(path)


def parse_signed[T: Record](data: bytes, model: type[T]) -> T:
    """Parse a record member and require it to be exactly its canonical bytes."""
    record = codec.parse_record(data, model)
    assert codec.canonicalize(record) == data
    return record


def zips_to_check(tmp_path: Path, built: Path) -> list[Path]:
    """This machine's build, plus a ZIP copied from another machine if one was given."""
    zips = [built]
    other = os.environ.get(OTHER_MACHINE_ZIP)
    if other:
        copied = tmp_path / "other-machine.zip"
        shutil.copyfile(other, copied)
        zips.append(copied)
    return zips


def test_n1_round_trip(tmp_path: Path) -> None:
    sender = tmp_path / "sender"
    sender.mkdir()
    transfer = build_n1(sender)
    assert transfer.package.sha256 == N1_ZIP_SHA256

    receiver = tmp_path / "receiver"
    policy_path = receiver_policy(receiver, transfer)
    policy = load_policy(policy_path)
    keys = load_key_ring(policy, policy_path)
    roster = build_roster(policy)

    for index, received in enumerate(zips_to_check(tmp_path, transfer.zip_path)):
        screened = screen_zip(received, receiver / f"frozen-{index}.zip", policy.zip_limits)
        assert screened.result.status == CheckStatus.VERIFIED, screened.result.message
        # Identical bytes on every machine, whichever built the ZIP.
        assert screened.frozen.sha256 == N1_ZIP_SHA256

        with zipfile.ZipFile(screened.frozen.path) as archive:
            manifest = parse_signed(read_record_member(archive, package.MANIFEST_PATH), Manifest)
            certificate = parse_signed(
                read_record_member(archive, package.certificate_path(ITEM_ID, VERSION)),
                IntakeCertificate,
            )
            grant = parse_signed(
                read_record_member(archive, package.approval_path(APPROVAL_ID)), Approval
            )
            log_bytes = read_record_member(archive, package.CUSTODY_LOG_PATH)
        log = package.parse_custody_log(log_bytes)
        assert package.encode_custody_log(log) == log_bytes

        rows: list[CheckResult] = [screened.result]
        for record in (manifest, certificate, grant):
            signature = codec.verify_with_ring(record, keys)
            assert signature.status == CheckStatus.VERIFIED, signature.message
        rows.append(codec.verify_with_ring(manifest, keys))
        rows.append(package.check_members(screened.observed, manifest))
        rows.append(custody.check_chain(log, manifest.log_excerpt, keys))

        request_entry = next(entry for entry in log if entry.action == CustodyAction.REQUEST)
        export_entry = log[-1]
        assert export_entry.action == CustodyAction.EXPORT
        rows += [
            approval.check_leader(grant, roster),
            approval.match_request(grant, request_entry),
            approval.match_item(grant, ITEM_ID, VERSION, GrantAction.EXPORT),
            approval.check_actor(export_entry.actor, roster),
        ]

        for row in rows:
            assert row.status == CheckStatus.VERIFIED, f"{row.check} {row.reason}: {row.message}"
        outcome = decision.decide(rows, required={row.check for row in rows})
        assert outcome.decision == Decision.ACCEPT


@pytest.mark.skipif(not os.environ.get(OTHER_MACHINE_ZIP), reason="no ZIP from another machine")
def test_the_other_machines_zip_is_identical(tmp_path: Path) -> None:
    built = build_n1(tmp_path).zip_path
    other = Path(os.environ[OTHER_MACHINE_ZIP])
    with other.open("rb") as copied, built.open("rb") as local:
        assert codec.digest_stream(copied)[0] == codec.digest_stream(local)[0]
