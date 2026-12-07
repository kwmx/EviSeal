"""Package builder: turn approved exhibits and a frozen log into one signed ZIP.

build_package takes everything a transfer carries, already gathered and
already authorized, and writes the export ZIP once:

    1. One PackageMember row per ZIP path: each exhibit, its intake
       certificate, the inventory and intake certificate of each image an
       image claim names, each approval and the full case log from entry 1
       (eviseal.core.package builds the paths).
    2. A Manifest that binds the ordered rows, member_count, package_root and
       the log tip, signed with the system key.
    3. The ZIP, written to a new file that is never edited afterwards. Exhibit
       bytes are copied in chunks and checked against their certificate as
       they go; a mismatch deletes the file and raises.
    4. The SHA-256 and length of the finished file, for the release record and
       the receiver's receipt. That hash never appears inside the ZIP.

This module does not decide whether an export is allowed. The export service
(task FAI-8) checks grants and the recipient, gathers the inputs from the
database and evidence store, appends the export event and only then calls
build_package. Tests build the same inputs by hand (tests/support/transfers.py).

ZIP format choices (docs/records.md, ZIP layout):
    Every member is stored, not deflated. Exhibits are usually compressed or
    random data, deflate would slow export and verification, and stored
    members give the verifier no expansion ratio to police (scenario S3).
    Member timestamps, permissions and the creating system are fixed, so the
    same inputs give the same ZIP bytes on Linux and Windows.
    No directory entries, links or encryption, and the manifest comes last.

Receiver limits (docs/security.md, ZIP handling at the receiver):
    No two member names are equal ignoring case, and no record member is
    larger than its cap in eviseal.core.constants. A receiver rejects either
    (scenarios S2 and S3), so the builder refuses them before writing.

Owner: Faisal Alhisan (@kwmx), task FAI-7
Design: A4 section 3.4, Appendix A.2, views 04 and 08, docs/records.md (ZIP layout)
"""

import hashlib
import logging
import os
import stat
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Final

from pydantic import ValidationError

from eviseal.core import codec, package
from eviseal.core.constants import (
    MAX_CUSTODY_LOG_BYTES,
    MAX_INVENTORY_BYTES,
    MAX_RECORD_MEMBER_BYTES,
)
from eviseal.core.custody import entry_hash
from eviseal.core.errors import ConflictError, InvalidRequestError, StorageError
from eviseal.core.keys import KeyRing, SigningKey
from eviseal.core.records import (
    Approval,
    CustodyEntry,
    ExtractionClaim,
    IntakeCertificate,
    Inventory,
    LogExcerpt,
    Manifest,
    PackageMember,
)
from eviseal.core.results import CheckStatus

logger = logging.getLogger(__name__)

# Fixed member metadata, so equal inputs give byte-identical ZIPs everywhere.
ZIP_TIMESTAMP: Final = (1980, 1, 1, 0, 0, 0)  # the earliest time a ZIP can hold
ZIP_CREATE_SYSTEM_UNIX: Final = 3
ZIP_MEMBER_MODE: Final = stat.S_IFREG | 0o644
COPY_CHUNK_BYTES: Final = 1024 * 1024


@dataclass(frozen=True)
class ExhibitInput:
    """One exhibit to carry: its stored bytes, certificate and export grant.

    ``approval_id`` names one of the request's approvals. The exhibit row takes
    its request ID and approved investigator from that approval, so the two
    can never disagree.
    """

    source: Path
    certificate: IntakeCertificate
    approval_id: str
    claim: ExtractionClaim | None = None


@dataclass(frozen=True)
class PackageRequest:
    """Everything one export ZIP carries. Gathered and authorized by the caller.

    ``custody_log`` is the case's full log from entry 1, ending with the export
    event. For each image an image claim names, ``inventories`` holds its
    inventory and ``source_certificates`` the intake certificate that binds
    the inventory's coverage, which the verifier needs to reject a claim
    (A4 Appendix B.7). Leave out a source image that is itself an exhibit of
    the transfer: its certificate is already carried. Neither list holds
    anything no claim names.
    """

    sender: str
    recipient: str
    export_actor: str
    case_id: str
    transfer_id: str
    policy_version: str
    exhibits: Sequence[ExhibitInput]
    approvals: Sequence[Approval]
    custody_log: Sequence[CustodyEntry]
    inventories: Sequence[Inventory] = field(default_factory=tuple)
    source_certificates: Sequence[IntakeCertificate] = field(default_factory=tuple)


@dataclass(frozen=True)
class BuiltPackage:
    """A finished export ZIP and what identifies it.

    ``payload_bytes`` is the total exhibit size, so ``length - payload_bytes``
    is the ZIP overhead that A4 limits to 64 KiB for the performance runs.
    """

    path: Path
    sha256: str
    length: int
    manifest: Manifest
    payload_bytes: int


@dataclass(frozen=True)
class _Member:
    """One ZIP member waiting to be written: its row and where its bytes come from."""

    row: PackageMember
    content: bytes | None = None  # record bytes, held in memory
    source: Path | None = None  # exhibit bytes, streamed from the store


def build_package(
    request: PackageRequest,
    key: SigningKey,
    out_path: Path,
    *,
    record_keys: KeyRing | None = None,
) -> BuiltPackage:
    """Write the signed export ZIP for ``request`` to ``out_path``, which must be new.

    Every carried record must verify under ``record_keys``, which defaults to
    the public half of ``key``. After a key rotation, pass the retained public
    keys so records signed before the rotation still qualify.

    Raises:
        InvalidRequestError: If the inputs do not describe one consistent
            transfer, such as a record from another case, a record whose
            signature does not verify, a missing approval, an image claim
            without its source inventory and certificate, a source record no
            claim names, two member paths that are equal or differ only in
            case, or a record member larger than a receiver accepts
            (eviseal.core.constants).
        ConflictError: If ``out_path`` already exists. Nothing is written.
        StorageError: If an exhibit no longer matches its certificate, or the
            ZIP cannot be written. The partial file is deleted.
        SigningError: If ``key`` cannot sign a manifest.
    """
    ring = record_keys if record_keys is not None else {key.key_id: key.verification_key()}
    members = _collect_members(request, ring)
    ordered = package.order(member.row for member in members)
    tip = request.custody_log[-1]
    try:
        unsigned = Manifest(
            signer_key_id=key.key_id,
            sender=request.sender,
            recipient=request.recipient,
            export_actor=request.export_actor,
            case_id=request.case_id,
            transfer_id=request.transfer_id,
            policy_version=request.policy_version,
            members=ordered,
            member_count=len(ordered),
            package_root=package.root(ordered),
            log_excerpt=LogExcerpt(last_entry=tip.entry_number, last_entry_hash=entry_hash(tip)),
        )
    except ValidationError as exc:
        raise InvalidRequestError(codec.describe_validation_error(Manifest, exc)) from exc
    manifest = codec.sign(unsigned, key)
    manifest_bytes = codec.canonicalize(manifest)
    if len(manifest_bytes) > MAX_RECORD_MEMBER_BYTES:
        raise InvalidRequestError(
            f"The manifest takes {len(manifest_bytes):,} bytes, over the "
            f"{MAX_RECORD_MEMBER_BYTES:,}-byte limit a receiver reads. Split the export "
            "into smaller transfers."
        )

    by_path = {member.row.path: member for member in members}
    _write_zip(out_path, [by_path[row.path] for row in ordered], manifest_bytes)
    try:
        with out_path.open("rb") as finished:
            sha256, length = codec.digest_stream(finished)
    except OSError as exc:
        out_path.unlink(missing_ok=True)
        raise StorageError(f"Could not read back {out_path} to hash it.") from exc
    payload = sum(member.row.size for member in members if member.source is not None)
    logger.info(
        "Built transfer %s for case %s: %d members, %d bytes.",
        request.transfer_id,
        request.case_id,
        len(ordered),
        length,
    )
    return BuiltPackage(
        path=out_path, sha256=sha256, length=length, manifest=manifest, payload_bytes=payload
    )


# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------


def _collect_members(request: PackageRequest, ring: KeyRing) -> list[_Member]:
    """Check the inputs and turn them into ZIP members with their rows.

    Raises:
        InvalidRequestError: See build_package.
    """
    if not request.exhibits:
        raise InvalidRequestError("A transfer carries at least one exhibit.")
    _check_log(request.case_id, request.custody_log, ring)
    approvals = {approval.approval_id: approval for approval in request.approvals}
    if len(approvals) != len(request.approvals):
        raise InvalidRequestError("Each approval may appear only once in a transfer.")
    _check_claim_sources(request)

    members: list[_Member] = []
    for exhibit in request.exhibits:
        certificate = exhibit.certificate
        _check_signed(certificate, request.case_id, "intake certificate", ring)
        approval = approvals.get(exhibit.approval_id)
        if approval is None:
            raise InvalidRequestError(
                f"Exhibit {certificate.item_id} v{certificate.version} names approval "
                f"{exhibit.approval_id}, which the transfer does not carry."
            )
        if (approval.item_id, approval.version) != (certificate.item_id, certificate.version):
            raise InvalidRequestError(
                f"Approval {approval.approval_id} is for another item or version than "
                f"exhibit {certificate.item_id} v{certificate.version}."
            )
        members.append(
            _Member(
                row=_row(
                    package.exhibit_path(certificate.item_id, certificate.version),
                    size=certificate.size,
                    sha256=certificate.sha256,
                    item_id=certificate.item_id,
                    version=certificate.version,
                    request_id=approval.request_id,
                    approval_id=approval.approval_id,
                    approved_investigator=approval.requester,
                    claim=exhibit.claim,
                ),
                source=exhibit.source,
            )
        )
        members.append(
            _record_member(
                package.certificate_path(certificate.item_id, certificate.version),
                codec.canonicalize(certificate),
                cap=MAX_RECORD_MEMBER_BYTES,
                label=f"intake certificate of {certificate.item_id} v{certificate.version}",
            )
        )

    for inventory in request.inventories:
        _check_signed(inventory, request.case_id, "inventory", ring)
        members.append(
            _record_member(
                package.inventory_path(inventory.item_id, inventory.version),
                codec.canonicalize(inventory),
                cap=MAX_INVENTORY_BYTES,
                label=f"inventory of {inventory.item_id} v{inventory.version}",
            )
        )
    for source in request.source_certificates:
        _check_signed(source, request.case_id, "intake certificate", ring)
        members.append(
            _record_member(
                package.certificate_path(source.item_id, source.version),
                codec.canonicalize(source),
                cap=MAX_RECORD_MEMBER_BYTES,
                label=f"intake certificate of {source.item_id} v{source.version}",
            )
        )
    for approval in request.approvals:
        _check_signed(approval, request.case_id, "approval", ring)
        members.append(
            _record_member(
                package.approval_path(approval.approval_id),
                codec.canonicalize(approval),
                cap=MAX_RECORD_MEMBER_BYTES,
                label=f"approval {approval.approval_id}",
            )
        )
    members.append(
        _record_member(
            package.CUSTODY_LOG_PATH,
            package.encode_custody_log(request.custody_log),
            cap=MAX_CUSTODY_LOG_BYTES,
            label="case log",
        )
    )
    _check_paths([member.row.path for member in members])
    return members


def _check_claim_sources(request: PackageRequest) -> None:
    """Refuse an image claim without its source records, and source records no claim names.

    The verifier judges a claim against the source image's inventory, and
    only that image's intake certificate says whether the inventory covers
    the whole image. Without both, a path the image does not hold can never
    be rejected, only held (A4 Appendix B.7, I1a and I3). A record no claim
    names would only disclose more than the transfer needs.

    Raises:
        InvalidRequestError: If a claim's source image lacks its inventory or
            certificate, or the request carries one for an image no claim names.
    """
    needed = {
        (exhibit.claim.source_item_id, exhibit.claim.source_version)
        for exhibit in request.exhibits
        if exhibit.claim is not None
    }
    inventories = {(inventory.item_id, inventory.version) for inventory in request.inventories}
    sources = {(source.item_id, source.version) for source in request.source_certificates}
    exhibits = {
        (exhibit.certificate.item_id, exhibit.certificate.version) for exhibit in request.exhibits
    }
    for item_id, version in sorted(needed):
        if (item_id, version) not in inventories:
            raise InvalidRequestError(
                f"An image claim names item {item_id} v{version}, but the transfer does not "
                "carry its inventory."
            )
        if (item_id, version) not in sources | exhibits:
            raise InvalidRequestError(
                f"An image claim names item {item_id} v{version}, but the transfer does not "
                "carry its intake certificate."
            )
    unneeded = sorted((inventories | sources) - needed)
    if unneeded:
        item_id, version = unneeded[0]
        raise InvalidRequestError(
            f"The transfer carries a source record of item {item_id} v{version}, which no "
            "image claim names."
        )


def _check_paths(paths: Sequence[str]) -> None:
    """Refuse two member paths that are equal, or equal ignoring case.

    IDs may mix upper and lower case, but names that differ only in case
    collide on Windows and macOS, so a receiver rejects them (scenario S2).
    Member paths are built from ASCII IDs, so case folding is the whole rule.
    """
    if len(set(paths)) != len(paths):
        raise InvalidRequestError("Two members of the transfer would share one ZIP path.")
    seen: dict[str, str] = {}
    for path in paths:
        earlier = seen.setdefault(path.casefold(), path)
        if earlier != path:
            raise InvalidRequestError(
                f"The ZIP paths {earlier} and {path} differ only in case, which a receiver "
                "rejects. Item and approval IDs in one transfer must differ by more than case."
            )


def _check_log(case_id: str, log: Sequence[CustodyEntry], ring: KeyRing) -> None:
    """Refuse a log that is not this case's, signed and numbered from 1 without gaps.

    The links between entries are checked when the server reads its log back
    and again by the receiver (custody.check_chain); this only stops the
    builder from signing a log excerpt that cannot describe the log it carries.
    """
    if not log:
        raise InvalidRequestError("A transfer carries the case log, which cannot be empty.")
    for expected, entry in enumerate(log, start=1):
        _check_signed(entry, case_id, "custody entry", ring)
        if entry.entry_number != expected:
            raise InvalidRequestError(
                f"The case log must run from entry 1 without gaps; entry {expected} is "
                f"numbered {entry.entry_number}."
            )


def _check_signed(
    record: IntakeCertificate | Inventory | Approval | CustodyEntry,
    case_id: str,
    label: str,
    ring: KeyRing,
) -> None:
    """Refuse a record from another case, or one whose signature does not verify.

    The receiver checks every signature again. This stops the server from
    signing a manifest over a record that was altered after it was signed.
    """
    if record.case_id != case_id:
        raise InvalidRequestError(f"This {label} belongs to another case than case {case_id}.")
    if codec.verify_with_ring(record, ring).status != CheckStatus.VERIFIED:
        logger.error("Refused to package a %s whose signature does not verify.", label)
        raise InvalidRequestError(f"This {label} is unsigned or its signature does not verify.")


def _record_member(path: str, content: bytes, *, cap: int, label: str) -> _Member:
    """Return a member for record bytes held in memory, if a receiver can read them.

    A receiver reads each record member whole, so eviseal.core.constants caps
    its size; a larger one fails the receiver's archive screen (scenario S3).

    Raises:
        InvalidRequestError: If ``content`` is larger than ``cap``.
    """
    if len(content) > cap:
        raise InvalidRequestError(
            f"The {label} takes {len(content):,} bytes, over the {cap:,}-byte limit "
            "a receiver reads."
        )
    return _Member(
        row=_row(path, size=len(content), sha256=codec.digest_bytes(content)), content=content
    )


def _row(
    path: str,
    *,
    size: int,
    sha256: str,
    item_id: str | None = None,
    version: int | None = None,
    request_id: str | None = None,
    approval_id: str | None = None,
    approved_investigator: str | None = None,
    claim: ExtractionClaim | None = None,
) -> PackageMember:
    """Build one package row; only exhibit rows name an item, request and grant."""
    try:
        return PackageMember(
            path=path,
            size=size,
            sha256=sha256,
            item_id=item_id,
            version=version,
            request_id=request_id,
            approval_id=approval_id,
            approved_investigator=approved_investigator,
            claim=claim,
        )
    except ValidationError as exc:
        raise InvalidRequestError(codec.describe_validation_error(PackageMember, exc)) from exc


# ---------------------------------------------------------------------------
# Writing the ZIP
# ---------------------------------------------------------------------------


def _write_zip(out_path: Path, ordered: Sequence[_Member], manifest: bytes) -> None:
    """Create ``out_path`` exclusively and write every member, then the manifest.

    Raises:
        ConflictError: If ``out_path`` exists.
        StorageError: If writing fails or an exhibit does not match its row.
    """
    try:
        handle = out_path.open("xb")
    except FileExistsError as exc:
        raise ConflictError(f"{out_path} already exists and is never overwritten.") from exc
    except OSError as exc:
        raise StorageError(f"Could not create {out_path}.") from exc
    try:
        with handle:
            with zipfile.ZipFile(handle, "w", allowZip64=True) as archive:
                for member in ordered:
                    if member.source is not None:
                        _copy_exhibit(archive, member.row, member.source)
                    elif member.content is not None:
                        info = _zip_info(member.row.path, len(member.content))
                        archive.writestr(info, member.content)
                archive.writestr(_zip_info(package.MANIFEST_PATH, len(manifest)), manifest)
            # Closing the archive wrote the central directory; now make it durable.
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        out_path.unlink(missing_ok=True)
        raise StorageError(f"Could not write {out_path}.") from exc
    except BaseException:
        # A half-written ZIP must never be mistaken for a transfer.
        out_path.unlink(missing_ok=True)
        raise


def _copy_exhibit(archive: zipfile.ZipFile, row: PackageMember, source: Path) -> None:
    """Stream an exhibit into the ZIP, checking its size and digest against ``row``.

    Raises:
        StorageError: If the stored bytes differ from the certificate.
    """
    hasher = hashlib.sha256()
    copied = 0
    try:
        stored: BinaryIO = source.open("rb")
    except OSError as exc:
        raise StorageError(f"The stored original for {row.path} cannot be read.") from exc
    with stored, archive.open(_zip_info(row.path, row.size), "w") as target:
        while chunk := stored.read(COPY_CHUNK_BYTES):
            copied += len(chunk)
            if copied > row.size:
                break
            hasher.update(chunk)
            target.write(chunk)
    if copied != row.size or hasher.hexdigest() != row.sha256:
        logger.error("The stored original for %s no longer matches its certificate.", row.path)
        raise StorageError(
            f"The stored original for {row.path} no longer matches its intake certificate."
        )


def _zip_info(name: str, size: int) -> zipfile.ZipInfo:
    """Return fixed, platform-independent metadata for one stored member."""
    info = zipfile.ZipInfo(name, date_time=ZIP_TIMESTAMP)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = ZIP_CREATE_SYSTEM_UNIX
    info.external_attr = ZIP_MEMBER_MODE << 16
    info.file_size = size
    return info
