"""Filesystem evidence store: read-only originals, working copies and export ZIPs.

Intake moves a finished upload into ``originals/`` with ``store_original``. The
store places the file without ever replacing an existing one, hashes the
stored copy with eviseal.core.codec.digest_stream and checks it against the
size and SHA-256 that intake computed before it signs anything. Only then does
it make the original read-only and delete the staged upload. If any step
fails, the staged upload stays where it was, so intake can roll back and the
upload can be claimed again (docs/uploads.md, handing over to intake).

Layout under Settings.evidence_dir:

    originals/<case_id>/<item_id>-v<version>   read-only, never modified
    working/<case_id>/<copy_id>                 working copies for approved releases
    exports/<case_id>/<transfer_id>.zip         export ZIPs, written once

Every path comes from IDs checked with eviseal.core.records.is_identifier.
An uploaded file name is never part of a path. The ID rule allows no path
separators and no name made only of dots, so a valid ID cannot leave its
folder. On Windows and macOS two IDs that differ only in case name the same
file; the store then refuses the second one and leaves the first alone.

This module decides nothing about permissions. The services check the caller
and the grants first, then call the store.

Services depend on the EvidenceStore protocol, so the Semester 2
StorageProvider extension (A4 view 12) can add another backend without
changing them.

Owner: Adel Alrashdi (@adel14saad), task ADL-1
Design: A4 views 12 and 13, docs/security.md (uploads and evidence storage)
"""

import hmac
import logging
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Final, Protocol

from eviseal.core import codec
from eviseal.core.constants import MAX_SAFE_INTEGER
from eviseal.core.errors import (
    ConflictError,
    InvalidRequestError,
    StorageError,
    UnsafeInputError,
)
from eviseal.core.records import IDENTIFIER_RULE, is_identifier
from eviseal.server.config import Settings

logger = logging.getLogger(__name__)

ORIGINALS_DIR: Final = "originals"
WORKING_DIR: Final = "working"
EXPORTS_DIR: Final = "exports"

# Folders and copies are for the server's own user only. An original is
# read-only for that user too: nothing writes to it after intake.
_DIR_MODE: Final = 0o700
_COPY_MODE: Final = 0o600
_ORIGINAL_MODE: Final = stat.S_IRUSR


@dataclass(frozen=True)
class StoredOriginal:
    """An original the store has placed and confirmed.

    ``storage_ref`` is the original's place in the store, relative to its root
    and written with forward slashes on every system. It is for the database
    and for people reading it. The store finds the file again from the IDs,
    never from this text.
    """

    case_id: str
    item_id: str
    version: int
    size: int
    sha256: str
    storage_ref: str


class EvidenceStore(Protocol):
    """What the services need from an evidence store.

    Every method checks its IDs and raises InvalidRequestError for one that
    breaks the ID rule, before any path is built.
    """

    def store_original(
        self,
        staged_path: Path,
        case_id: str,
        item_id: str,
        version: int,
        *,
        size: int,
        sha256: str,
    ) -> StoredOriginal:
        """Move a staged upload into the store as a read-only original."""
        ...

    def original_path(self, case_id: str, item_id: str, version: int) -> Path:
        """Return where an original lives, for readers such as the package builder."""
        ...

    def open_original(self, case_id: str, item_id: str, version: int) -> BinaryIO:
        """Open an original for reading only."""
        ...

    def verify_original(
        self, case_id: str, item_id: str, version: int, *, size: int, sha256: str
    ) -> None:
        """Check that an original still has the given size and SHA-256."""
        ...

    def create_working_copy(
        self,
        case_id: str,
        item_id: str,
        version: int,
        copy_id: str,
        *,
        size: int,
        sha256: str,
    ) -> Path:
        """Copy an original into the working area and confirm the copy."""
        ...

    def remove_working_copy(self, case_id: str, copy_id: str) -> None:
        """Delete a working copy once the service is done with it."""
        ...

    def new_export_path(self, case_id: str, transfer_id: str) -> Path:
        """Return a path for a new export ZIP that does not exist yet."""
        ...


class FileEvidenceStore:
    """Evidence store on the local filesystem, rooted at one folder."""

    def __init__(self, root: Path) -> None:
        """Use ``root`` as the store's folder. Nothing is created until it is needed."""
        self.root = root

    def store_original(
        self,
        staged_path: Path,
        case_id: str,
        item_id: str,
        version: int,
        *,
        size: int,
        sha256: str,
    ) -> StoredOriginal:
        """Move ``staged_path`` into the store as a read-only original.

        The file is linked into place when the staging area and the store share
        a filesystem, and copied in chunks when they do not. Either way the
        stored copy is hashed and must match ``size`` and ``sha256`` before the
        staged file is deleted.

        Args:
            staged_path: The finished upload, from uploads.claim_completed_upload.
            case_id: The case the item belongs to.
            item_id: The item's ID within the case.
            version: The item version, 1 or more.
            size: The length intake measured, in bytes.
            sha256: The SHA-256 intake computed, as 64 lowercase hex characters.

        Returns:
            The stored original with its size, digest and storage reference.

        Raises:
            InvalidRequestError: If an ID, the version, the size or the digest
                is malformed.
            ConflictError: If this item version is already stored. The existing
                original is left untouched.
            StorageError: If the file cannot be stored, or the stored copy does
                not match ``size`` and ``sha256``. The staged upload is kept.
        """
        destination = self.original_path(case_id, item_id, version)
        _check_size_and_digest(size, sha256)
        _make_dir(destination.parent)
        try:
            destination.hardlink_to(staged_path)
        except FileExistsError as exc:
            raise ConflictError(_already_stored(case_id, item_id, version)) from exc
        except OSError:
            # No hard links across filesystems or on some mounts: copy instead.
            _copy_new_file(
                staged_path, destination, conflict=_already_stored(case_id, item_id, version)
            )
        try:
            _confirm(destination, size, sha256, what=_original_name(case_id, item_id, version))
        except StorageError:
            _remove(destination)
            raise
        # The original is confirmed. Remove the staged name before making the
        # original read-only: on Windows the two names share one read-only flag,
        # and a read-only file cannot be deleted there.
        try:
            staged_path.unlink()
        except OSError:
            logger.warning(
                "Could not delete the staged upload after storing case %s item %s version %s.",
                case_id,
                item_id,
                version,
            )
        try:
            destination.chmod(_ORIGINAL_MODE)
        except OSError as exc:
            raise StorageError(
                f"Could not make the original of {_original_name(case_id, item_id, version)} "
                "read-only."
            ) from exc
        logger.info(
            "Stored the original of case %s item %s version %s (%d bytes).",
            case_id,
            item_id,
            version,
            size,
        )
        return StoredOriginal(
            case_id=case_id,
            item_id=item_id,
            version=version,
            size=size,
            sha256=sha256,
            storage_ref=destination.relative_to(self.root).as_posix(),
        )

    def original_path(self, case_id: str, item_id: str, version: int) -> Path:
        """Return where the original of an item version lives.

        The file name uses the same ``<item_id>-v<version>`` form as the exhibit
        names in an export ZIP (docs/records.md, ZIP layout).

        Raises:
            InvalidRequestError: If an ID or the version is malformed.
        """
        _check_id(case_id, "case ID")
        _check_id(item_id, "item ID")
        _check_version(version)
        return self.root / ORIGINALS_DIR / case_id / f"{item_id}-v{version}"

    def open_original(self, case_id: str, item_id: str, version: int) -> BinaryIO:
        """Open an original for reading only. The caller closes the stream.

        Raises:
            InvalidRequestError: If an ID or the version is malformed.
            StorageError: If the original is missing or cannot be opened.
        """
        path = self.original_path(case_id, item_id, version)
        try:
            return path.open("rb")
        except OSError as exc:
            raise StorageError(
                f"Could not open the original of {_original_name(case_id, item_id, version)}."
            ) from exc

    def verify_original(
        self, case_id: str, item_id: str, version: int, *, size: int, sha256: str
    ) -> None:
        """Check that an original still has ``size`` bytes and the SHA-256 ``sha256``.

        Release and export call this to confirm an original against its intake
        certificate before any copy leaves the server.

        Raises:
            InvalidRequestError: If an ID, the version, the size or the digest
                is malformed.
            StorageError: If the original is missing, unreadable or changed.
        """
        path = self.original_path(case_id, item_id, version)
        _check_size_and_digest(size, sha256)
        _confirm(path, size, sha256, what=_original_name(case_id, item_id, version))

    def create_working_copy(
        self,
        case_id: str,
        item_id: str,
        version: int,
        copy_id: str,
        *,
        size: int,
        sha256: str,
    ) -> Path:
        """Copy an original to ``working/<case_id>/<copy_id>`` and confirm the copy.

        The original is only read. The copy must match ``size`` and ``sha256``,
        normally the values in the item's intake certificate, or it is deleted.

        Args:
            case_id: The case the item belongs to.
            item_id: The item's ID within the case.
            version: The item version to copy.
            copy_id: A new ID for this copy, such as the release ID.
            size: The original's size from its certificate.
            sha256: The original's SHA-256 from its certificate.

        Returns:
            The path of the new working copy.

        Raises:
            InvalidRequestError: If an ID, the version, the size or the digest
                is malformed.
            ConflictError: If a working copy with ``copy_id`` already exists in
                the case. It is left untouched.
            StorageError: If the copy cannot be written or does not match.
        """
        source = self.original_path(case_id, item_id, version)
        _check_id(copy_id, "copy ID")
        _check_size_and_digest(size, sha256)
        destination = self.root / WORKING_DIR / case_id / copy_id
        _make_dir(destination.parent)
        _copy_new_file(
            source,
            destination,
            conflict=f"Working copy {copy_id} of case {case_id} already exists.",
        )
        try:
            _confirm(destination, size, sha256, what=f"working copy {copy_id}")
        except StorageError:
            _remove(destination)
            raise
        logger.info(
            "Created working copy %s of case %s item %s version %s.",
            copy_id,
            case_id,
            item_id,
            version,
        )
        return destination

    def remove_working_copy(self, case_id: str, copy_id: str) -> None:
        """Delete ``working/<case_id>/<copy_id>``, even if it was made read-only.

        A copy that is already gone is not an error. A copy that cannot be
        deleted is logged by its IDs and left for an operator.

        Raises:
            InvalidRequestError: If an ID is malformed.
        """
        _check_id(case_id, "case ID")
        _check_id(copy_id, "copy ID")
        _remove(self.root / WORKING_DIR / case_id / copy_id)

    def new_export_path(self, case_id: str, transfer_id: str) -> Path:
        """Return ``exports/<case_id>/<transfer_id>.zip``, creating its folder.

        The package builder writes the ZIP with an exclusive open, so two
        exports racing for the same transfer ID can never replace each other.

        Raises:
            InvalidRequestError: If an ID is malformed.
            ConflictError: If an export with this transfer ID already exists.
            StorageError: If the folder cannot be created.
        """
        _check_id(case_id, "case ID")
        _check_id(transfer_id, "transfer ID")
        path = self.root / EXPORTS_DIR / case_id / f"{transfer_id}.zip"
        _make_dir(path.parent)
        if path.exists():
            raise ConflictError(
                f"Transfer {transfer_id} of case {case_id} already has an export ZIP, "
                "which is never overwritten."
            )
        return path


def open_evidence_store(settings: Settings) -> FileEvidenceStore:
    """Return the evidence store under Settings.evidence_dir."""
    return FileEvidenceStore(settings.evidence_dir)


def _check_id(value: str, what: str) -> None:
    """Refuse an ID that breaks the ID rule, before it can reach a path."""
    if not is_identifier(value):
        raise InvalidRequestError(f"The {what} must be 1 to 128 {IDENTIFIER_RULE}.")


def _check_version(version: int) -> None:
    """Refuse a version that is not a whole number from 1 to the safe maximum."""
    # bool is a subclass of int, so True would otherwise pass as version 1.
    if type(version) is not int or not 1 <= version <= MAX_SAFE_INTEGER:
        raise InvalidRequestError("The item version must be a whole number of at least 1.")


def _check_size_and_digest(size: int, sha256: str) -> None:
    """Refuse an expected size or digest that could never match a file."""
    if type(size) is not int or not 0 <= size <= MAX_SAFE_INTEGER:
        raise InvalidRequestError("The expected size must be a whole number of bytes.")
    if (
        not isinstance(sha256, str)
        or len(sha256) != 64
        or any(char not in "0123456789abcdef" for char in sha256)
    ):
        raise InvalidRequestError("The expected SHA-256 must be 64 lowercase hex characters.")


def _confirm(path: Path, size: int, sha256: str, *, what: str) -> None:
    """Hash ``path`` in chunks and raise StorageError unless it matches.

    Reading stops one chunk past ``size``, so a file that grew is caught
    without reading all of it.
    """
    try:
        with path.open("rb") as stored:
            digest, length = codec.digest_stream(stored, max_bytes=size)
    except UnsafeInputError as exc:
        raise StorageError(f"The stored copy of {what} is larger than expected.") from exc
    except OSError as exc:
        raise StorageError(f"Could not read the stored copy of {what}.") from exc
    if length != size or not hmac.compare_digest(digest, sha256):
        raise StorageError(f"The stored copy of {what} does not match its expected SHA-256.")


def _copy_new_file(source: Path, destination: Path, *, conflict: str) -> None:
    """Copy ``source`` to the new file ``destination`` in chunks and flush it to disk.

    The source is opened first, so a missing source never leaves an empty
    destination behind. A half-written destination is deleted.

    Raises:
        ConflictError: If ``destination`` exists, with ``conflict`` as the message.
        StorageError: If the copy fails.
    """
    try:
        reader = source.open("rb")
    except OSError as exc:
        raise StorageError("Could not read the file to store.") from exc
    with reader:
        try:
            writer = destination.open("xb")
        except FileExistsError as exc:
            raise ConflictError(conflict) from exc
        except OSError as exc:
            raise StorageError("Could not create a file in the evidence store.") from exc
        try:
            with writer:
                shutil.copyfileobj(reader, writer, codec.DEFAULT_CHUNK_SIZE)
                writer.flush()
                _fsync(writer)
            destination.chmod(_COPY_MODE)
        except OSError as exc:
            _remove(destination)
            raise StorageError("Could not write a file in the evidence store.") from exc


def _fsync(handle: BinaryIO) -> None:
    """Flush ``handle`` to the disk, so a confirmed file survives a power cut."""
    os.fsync(handle.fileno())


def _make_dir(path: Path) -> None:
    """Create ``path`` and its parents for the server's user only."""
    try:
        path.mkdir(parents=True, exist_ok=True, mode=_DIR_MODE)
    except OSError as exc:
        raise StorageError("Could not create a folder in the evidence store.") from exc


def _remove(path: Path) -> None:
    """Delete a file the store created, even if it was made read-only."""
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        path.unlink()
    except FileNotFoundError:
        return
    except OSError:
        logger.warning("Could not delete a temporary file from the evidence store.")


def _original_name(case_id: str, item_id: str, version: int) -> str:
    """Name an original in messages by its IDs, never by its path."""
    return f"case {case_id} item {item_id} version {version}"


def _already_stored(case_id: str, item_id: str, version: int) -> str:
    """Message for a second attempt to store the same item version."""
    return (
        f"The original of {_original_name(case_id, item_id, version)} is already stored "
        "and is never replaced."
    )
