"""Build the inputs of receiver scenarios from N1: a ZIP, a checkpoint, a store.

make_n1 builds N1 in its own folder, with build_n1's options. lab_zip copies
N1's ZIP with some members changed and the manifest rows to match, and signs
the manifest again with a given key, as A4 Appendix B.7 does for a wrong count
and a wrong root; B.4 calls such a ZIP a separately prepared signed lab ZIP.
changed_exhibit, changed_log, add_member and change_policy make a scenario's
one change where no new signature is needed. later_log, checkpoint_over and
checkpoint_file make the checkpoints the freshness scenarios supply, and
trust_earlier commits an earlier run of the same case and sender, so a run
starts after a restart.

source_image and claim_zip build an image claim on N1's exhibit from DFR-15.
The package builder packs the source image's inventory and intake certificate
(#64). without_source_certificate makes a lab copy without the certificate,
for a sender that leaves it out (I1b).

Owner: Saeed Alzahrani (@salza93), task SAE-7
Design: A4 Appendix B.4 and B.7, docs/testing.md (building scenario inputs)
"""

import dataclasses
import json
import shutil
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from eviseal.cli.store import ReceiverStore
from eviseal.core import codec, custody, ext4, package
from eviseal.core.custody import CustodyEvent
from eviseal.core.keys import SigningKey
from eviseal.core.records import (
    Checkpoint,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    FileEntry,
    FileType,
    IntakeCertificate,
    Manifest,
)
from eviseal.core.results import Decision
from eviseal.server.services.packaging import build_package
from support.image_claims import DFR15_ROWS, SignedImage, claim_for, signed_image
from support.policies import ReceiverFiles
from support.receiver_runs import rewrite_zip
from support.stores import commit_run
from support.transfers import (
    APPROVAL_ID,
    CASE_ID,
    EXHIBIT_BYTES,
    INVESTIGATOR,
    ITEM_ID,
    SENDER,
    VERSION,
    N1Transfer,
    build_n1,
)

EXHIBIT: Final = package.exhibit_path(ITEM_ID, VERSION)
APPROVAL: Final = package.approval_path(APPROVAL_ID)
EARLIER_TRANSFER_ID: Final = "transfer-000"


def make_n1(tmp_path: Path, **options: Any) -> N1Transfer:
    """Build N1 in ``tmp_path``/n1, passing ``options`` to build_n1."""
    folder = tmp_path / "n1"
    folder.mkdir(parents=True)
    return build_n1(folder, **options)


def checkpoint_file(tmp_path: Path, data: bytes) -> Path:
    """Write a checkpoint file for eviseal verify's --checkpoint."""
    path = tmp_path / "checkpoint.json"
    path.write_bytes(data)
    return path


def changed_exhibit(n1: N1Transfer) -> bytes:
    """N1's exhibit with one bit changed (T1)."""
    with zipfile.ZipFile(n1.zip_path) as archive:
        data = bytearray(archive.read(EXHIBIT))
    data[0] ^= 1
    return bytes(data)


def changed_log(n1: N1Transfer, number: int, **update: object) -> bytes:
    """N1's custody log member with one entry changed after signing."""
    entries = list(n1.custody_log)
    entries[number - 1] = entries[number - 1].model_copy(update=update)
    return package.encode_custody_log(entries)


def change_policy(files: ReceiverFiles, **fields: object) -> None:
    """Change some fields of the receiver policy (P4, P7)."""
    policy = json.loads(files.policy_path.read_text(encoding="utf-8"))
    files.write_policy(policy | fields)


def add_member(n1: N1Transfer, target: Path, info: zipfile.ZipInfo, data: bytes) -> Path:
    """A copy of N1's ZIP with one more member appended (S1 to S3)."""
    shutil.copyfile(n1.zip_path, target)
    with zipfile.ZipFile(target, "a") as archive:
        archive.writestr(info, data)
    return target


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
    """A checkpoint at the tip of ``log``, signed with N1's checkpoint key."""
    return custody.checkpoint(
        log, n1.checkpoint_key, issuer=SENDER, issue_time=n1.checkpoint.issue_time
    )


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
