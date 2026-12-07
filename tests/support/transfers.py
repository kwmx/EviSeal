"""Build a valid N1 transfer: one approved exhibit in a signed export ZIP.

N1 is the intact transfer every other scenario starts from (A4 Appendix B.2).
Scenario tests call build_n1, then change exactly one thing, so a mutation
never hides a second difference (docs/testing.md).

The ZIP comes from the real package builder (server/services/packaging.py).
The records around it are signed directly with eviseal.core: intake, approvals
and the export flow are other tasks, and the builder only needs their signed
output. The keys come from fixed test seeds, so every run builds the same ZIP
bytes on every machine. Never use these keys outside tests. A caller that needs
other keys, such as an evaluation run that starts each repetition with fresh
keys (A4 section 5.3), passes them as ``keys``; the ZIP's bytes then differ.
A caller that needs other exhibit bytes, such as a performance run on a larger
file or an image claim on a file from DFR-15, passes them as ``exhibit``.

Usage:
    transfer = build_n1(tmp_path)
    transfer.zip_path         the export ZIP
    transfer.trusted_keys     the receiver's key ring: system and checkpoint keys
    transfer.checkpoint       a signed checkpoint at the export event

    build_n1(tmp_path, keys=N1Keys(system=..., checkpoint=...))  other keys
    build_n1(tmp_path, exhibit=data)  other exhibit bytes

Approval scenarios (A1 to A7, A3r) pass ``approval_changes``, which edits the
export grant before it is signed, for example {"approver": "investigator.one"}.

Owner: Faisal Alhisan (@kwmx), task FAI-7
Design: A4 Appendix B.2, docs/testing.md (scenario tests)
"""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from eviseal.core import codec, custody
from eviseal.core.clock import format_timestamp
from eviseal.core.custody import CustodyEvent
from eviseal.core.keys import KeyRing, KeyRole, SigningKey
from eviseal.core.records import (
    Approval,
    Checkpoint,
    Coverage,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    IntakeCertificate,
    Role,
)
from eviseal.server.services.packaging import (
    BuiltPackage,
    ExhibitInput,
    PackageRequest,
    build_package,
)

CASE_ID: Final = "case-001"
ITEM_ID: Final = "item-001"
VERSION: Final = 1
REQUEST_ID: Final = "request-001"
APPROVAL_ID: Final = "approval-001"
TRANSFER_ID: Final = "transfer-001"
OFFICER: Final = "officer.one"
INVESTIGATOR: Final = "investigator.one"
LEADER: Final = "leader.one"
SENDER: Final = "eviseal-central"
RECIPIENT: Final = "receiving-team"
POLICY_VERSION: Final = "policy-1"
# The exhibit is 1 KiB of fixed bytes, so every run builds the same ZIP.
EXHIBIT_BYTES: Final = bytes(index % 251 for index in range(1024))
FILE_NAME: Final = "seized-laptop-notes.txt"

# The N1 ZIP's SHA-256. CI builds it on Linux and Windows with Python 3.12 and
# 3.14, so a platform or version that writes different bytes fails the tests
# that compare against it (the packaging tests and the N1 round trip). If a
# deliberate format change moves it, update it here in the same pull request.
N1_ZIP_SHA256: Final = "c648571263dfca7bb6f4bb0aede9e58f05af5dd9b1312ef7890fd59709b15063"


@dataclass(frozen=True)
class N1Keys:
    """The two server keys N1 is signed with."""

    system: SigningKey
    checkpoint: SigningKey


@dataclass(frozen=True)
class N1Transfer:
    """A valid transfer and the inputs a receiver needs to check it."""

    zip_path: Path
    package: BuiltPackage
    # What was passed to build_package, for tests that change one input.
    request: PackageRequest
    exhibit_source: Path
    system_key: SigningKey
    checkpoint_key: SigningKey
    trusted_keys: KeyRing
    certificate: IntakeCertificate
    approval: Approval
    custody_log: list[CustodyEntry]
    checkpoint: Checkpoint


def build_n1(
    folder: Path,
    *,
    zip_name: str = "n1.zip",
    approval_changes: Mapping[str, object] | None = None,
    keys: N1Keys | None = None,
    exhibit: bytes = EXHIBIT_BYTES,
) -> N1Transfer:
    """Build the N1 transfer in ``folder`` and return it with its trusted inputs.

    ``keys`` defaults to the seeded test keys and ``exhibit`` to EXHIBIT_BYTES,
    which together give N1_ZIP_SHA256.
    """
    keys = keys or seeded_n1_keys()
    system_key = keys.system
    checkpoint_key = keys.checkpoint

    exhibit_source = folder / "exhibit.bin"
    exhibit_source.write_bytes(exhibit)
    certificate = codec.sign(
        IntakeCertificate(
            signer_key_id=system_key.key_id,
            case_id=CASE_ID,
            item_id=ITEM_ID,
            version=VERSION,
            file_name=FILE_NAME,
            size=len(exhibit),
            sha256=codec.digest_bytes(exhibit),
            intake_time=_time(9, 0),
            officer=OFFICER,
            coverage=Coverage.OPAQUE,
            profile=None,
            leaf_count=None,
            merkle_root=None,
        ),
        system_key,
    )
    grant = {
        "type": "eviseal.approval",
        "signer_key_id": system_key.key_id,
        "approval_id": APPROVAL_ID,
        "request_id": REQUEST_ID,
        "case_id": CASE_ID,
        "item_id": ITEM_ID,
        "version": VERSION,
        "requester": INVESTIGATOR,
        "approver": LEADER,
        "approver_role": Role.LEADER,
        "permitted_action": GrantAction.EXPORT,
        "time": _time(9, 20),
        **(approval_changes or {}),
    }
    approval = codec.sign(Approval.model_validate(grant), system_key)

    log: list[CustodyEntry] = []
    for minute, actor, action, details in (
        (0, OFFICER, CustodyAction.INTAKE, {}),
        (10, INVESTIGATOR, CustodyAction.REQUEST, {"permitted_action": "export"}),
        (20, LEADER, CustodyAction.APPROVE, {"approval_id": APPROVAL_ID}),
        (30, INVESTIGATOR, CustodyAction.EXPORT, {"transfer_id": TRANSFER_ID}),
    ):
        event = CustodyEvent(
            case_id=CASE_ID,
            time=_time(9, minute),
            actor=actor,
            action=action,
            result=CustodyResult.SUCCESS,
            item_id=ITEM_ID,
            version=VERSION,
            request_id=None if action is CustodyAction.INTAKE else REQUEST_ID,
            details=details,
        )
        log.append(custody.append(log, event, system_key))

    request = PackageRequest(
        sender=SENDER,
        recipient=RECIPIENT,
        export_actor=INVESTIGATOR,
        case_id=CASE_ID,
        transfer_id=TRANSFER_ID,
        policy_version=POLICY_VERSION,
        exhibits=[
            ExhibitInput(source=exhibit_source, certificate=certificate, approval_id=APPROVAL_ID)
        ],
        approvals=[approval],
        custody_log=log,
    )
    built = build_package(request, system_key, folder / zip_name)
    checkpoint = custody.checkpoint(log, checkpoint_key, issuer=SENDER, issue_time=_time(9, 31))
    return N1Transfer(
        zip_path=built.path,
        package=built,
        request=request,
        exhibit_source=exhibit_source,
        system_key=system_key,
        checkpoint_key=checkpoint_key,
        trusted_keys={
            system_key.key_id: system_key.verification_key(),
            checkpoint_key.key_id: checkpoint_key.verification_key(),
        },
        certificate=certificate,
        approval=approval,
        custody_log=log,
        checkpoint=checkpoint,
    )


def seeded_n1_keys() -> N1Keys:
    """Return N1's default keys: the seeded system and checkpoint test keys."""
    return N1Keys(
        system=seeded_key("system-test", KeyRole.SYSTEM),
        checkpoint=seeded_key("checkpoint-test", KeyRole.CHECKPOINT),
    )


def seeded_key(key_id: str, role: KeyRole) -> SigningKey:
    """Return a signing key derived from its ID: the same key on every run. Tests only."""
    seed = hashlib.sha256(f"eviseal test key {key_id}".encode()).digest()
    return SigningKey(
        key_id=key_id, role=role, private_key=Ed25519PrivateKey.from_private_bytes(seed)
    )


def _time(hour: int, minute: int) -> str:
    """Return a record timestamp on 8 December 2026, the integration test day."""
    return format_timestamp(datetime(2026, 12, 8, hour, minute, tzinfo=UTC))
