"""Archive screen: freeze, measure and safety-check a received ZIP.

screen_zip is the entry point for eviseal verify. It freezes the received ZIP
into the receiver store, then screens the frozen copy, and every later check
reads that copy. The freeze copies the input once while hashing it. The screen
reads the ZIP's end records itself and checks the member count, central
directory size and offsets they give against the limits, before zipfile reads
the central directory. It checks every member before reading any member data,
then streams and hashes each member. Nothing is extracted to a path from the
ZIP, no nested archive is opened and nothing in the ZIP is run.

Problems end in one of two ways (docs/security.md, ZIP handling at the
receiver). An input that is missing, unreadable, not a regular file, over
max_archive_bytes, cut off, not a readable ZIP or too slow raises
UnsafeInputError: exit 2 and no decision. Anything found in a readable ZIP
fails the archive_screen check with reason S1, S2 or S3, and the decision is
Reject with a signed receipt. The first problem found ends the screen.

A CRC mismatch, or a member shorter than its declared size, does not fail the
screen. The screen hashes the bytes it read, and package_members reports the
difference as T1. Messages name a member by its position in the central
directory, never by its name, because the names are not authenticated.

The check name and the ZipLimits model are defined here, where the screen is
built, and eviseal.cli.policy imports them. This module takes its limits as an
argument and never imports the policy module, which would be an import cycle.

Owner: Saeed Alzahrani (@salza93), task SAE-1
Design: A4 section 3.5 and Appendix B.7, view 09, docs/security.md (ZIP handling)
"""

import io
import os
import stat
import struct
import time
import unicodedata
import zipfile
import zlib
from collections.abc import Buffer, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, BinaryIO, Final

from pydantic import Field, Strict

from eviseal.core import codec, package
from eviseal.core.constants import MAX_SAFE_INTEGER
from eviseal.core.errors import StorageError, UnsafeInputError
from eviseal.core.package import ObservedFile
from eviseal.core.records import Record
from eviseal.core.results import CheckResult

# Check name in a VerificationReport (docs/records.md, checks in a report).
SCREEN_CHECK: Final = "archive_screen"

Limit = Annotated[int, Strict(), Field(ge=1, le=MAX_SAFE_INTEGER)]
"""A ZIP limit: a positive integer within the JSON safe range."""


class ZipLimits(Record):
    """The receiver policy's zip_limits (docs/security.md, limits).

    A policy may lower these or raise them for large images. The record member
    caps are not here: they are fixed in eviseal.core.constants so the package
    builder uses the same values.

    Attributes:
        max_archive_bytes: Largest ZIP the freeze copies.
        max_entries: Most members, the manifest included.
        max_expanded_bytes: Most bytes all members may expand to in total.
        max_member_ratio: Highest expanded-to-stored ratio for a compressed member.
        max_name_bytes: Longest member name in UTF-8 bytes.
        max_screen_seconds: Time from the start of the freeze to the last
            ObservedFile row.
    """

    max_archive_bytes: Limit
    max_entries: Limit
    max_expanded_bytes: Limit
    max_member_ratio: Limit
    max_name_bytes: Limit
    max_screen_seconds: Limit


# The pilot defaults from docs/security.md, also used in examples/receiver-policy.json.
DEFAULT_ZIP_LIMITS: Final = ZipLimits(
    max_archive_bytes=2 * 1024**3,
    max_entries=1000,
    max_expanded_bytes=2 * 1024**3,
    max_member_ratio=100,
    max_name_bytes=512,
    max_screen_seconds=300,
)

Clock = Callable[[], float]
"""Seconds from a monotonic clock. Tests pass a fake one."""

CHUNK_BYTES: Final = codec.DEFAULT_CHUNK_SIZE

# O_NONBLOCK makes opening a pipe or device return at once, so os.fstat can
# refuse it before a read that might block forever. It does not change reads
# from a regular file. O_BINARY stops Windows from translating line endings.
_OPEN_FLAGS: Final = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)

# ZIP records (PKWARE APPNOTE 6.3, sections 4.3.7 to 4.3.16), little endian.
_LOCAL_HEADER: Final = struct.Struct("<4s5H3L2H")
_END: Final = struct.Struct("<4s4H2LH")
_ZIP64_LOCATOR: Final = struct.Struct("<4sLQL")
_ZIP64_END: Final = struct.Struct("<4sQ2H2L4Q")
_DESCRIPTOR: Final = struct.Struct("<3L")
_ZIP64_DESCRIPTOR: Final = struct.Struct("<LQQ")
_EXTRA_HEADER: Final = struct.Struct("<2H")
_LOCAL_SIGNATURE: Final = b"PK\x03\x04"
_END_SIGNATURE: Final = b"PK\x05\x06"
_ZIP64_LOCATOR_SIGNATURE: Final = b"PK\x06\x07"
_ZIP64_END_SIGNATURE: Final = b"PK\x06\x06"
_DESCRIPTOR_SIGNATURE: Final = b"PK\x07\x08"
_ZIP64_EXTRA_ID: Final = 0x0001
# A 4-byte size of this value means the real size is in the ZIP64 extra field.
_ZIP64_SIZE: Final = 0xFFFFFFFF
_MAX_COMMENT: Final = 0xFFFF
# The ZIP64 end record's size field counts the bytes after its first 12. A
# record with extensible data is larger, and zipfile would misplace the
# central directory.
_ZIP64_END_BODY: Final = _ZIP64_END.size - 12

# zipfile reads the whole central directory into memory, so its size is capped
# first: per member, the 46-byte fixed part, the longest allowed name, and room
# for extra fields such as ZIP64 sizes and timestamps.
_DIRECTORY_FIXED_BYTES: Final = 46
_DIRECTORY_EXTRA_ALLOWANCE: Final = 1024

_FLAG_ENCRYPTED: Final = 0x0001
_FLAG_DESCRIPTOR: Final = 0x0008
_FLAG_STRONG_ENCRYPTION: Final = 0x0040
_AES_METHOD: Final = 99
_UNIX: Final = 3
_DOS_DIRECTORY: Final = 0x10


@dataclass(frozen=True)
class Frozen:
    """The frozen copy of a received ZIP.

    Attributes:
        path: Where the copy is.
        sha256: Digest of the copied bytes.
        size: Number of copied bytes.
        deadline: Clock value at which max_screen_seconds runs out.
    """

    path: Path
    sha256: str
    size: int
    deadline: float


@dataclass(frozen=True)
class Screened:
    """What the screen found in a frozen ZIP.

    Attributes:
        frozen: The frozen copy that was screened.
        result: The archive_screen row for the report.
        observed: One row per member, in central directory order. Empty
            unless the screen passed.
        locations: Where each member's data starts, by name, for read_member.
            Empty unless the screen passed.
    """

    frozen: Frozen
    result: CheckResult
    observed: tuple[ObservedFile, ...]
    locations: Mapping[str, "_Location"] = field(default_factory=dict, repr=False)


def screen_zip(
    source: Path, dest: Path, limits: ZipLimits, *, clock: Clock = time.monotonic
) -> Screened:
    """Freeze the ZIP at ``source`` into ``dest``, then screen the frozen copy.

    If anything is raised after the freeze, the frozen copy is removed, so a run
    that ends without a decision leaves the receiver store as it was.

    Raises:
        UnsafeInputError: If the input cannot be frozen or read as a ZIP, or the
            screen runs past max_screen_seconds.
        StorageError: If the frozen copy cannot be written or read back.
    """
    frozen = freeze(source, dest, limits, clock=clock)
    try:
        return screen(frozen, limits, clock=clock)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


def freeze(source: Path, dest: Path, limits: ZipLimits, *, clock: Clock = time.monotonic) -> Frozen:
    """Copy the received ZIP at ``source`` to ``dest`` once, hashing it on the way.

    The max_screen_seconds clock starts here and is checked between chunks. On
    any error the partial copy is removed.

    Raises:
        UnsafeInputError: If ``source`` is missing, unreadable, not a regular
            file, over max_archive_bytes or changes size while being copied, or
            the copy runs past max_screen_seconds.
        StorageError: If ``dest`` already exists or cannot be written.
    """
    deadline = _Deadline(clock() + limits.max_screen_seconds, limits.max_screen_seconds, clock)
    try:
        descriptor = os.open(source, _OPEN_FLAGS)
    except OSError as exc:
        raise UnsafeInputError(f"The ZIP {source} cannot be opened: {exc.strerror}.") from exc
    handle = _open_regular(descriptor, source)
    with handle:
        expected = os.fstat(handle.fileno())
        if expected.st_size > limits.max_archive_bytes:
            raise UnsafeInputError(
                f"The ZIP is {expected.st_size:,} bytes, over the max_archive_bytes limit "
                f"of {limits.max_archive_bytes:,}."
            )
        try:
            target = dest.open("xb")
        except OSError as exc:
            raise StorageError(
                f"The frozen copy {dest} cannot be created: {exc.strerror}."
            ) from exc
        try:
            with target:
                copy = io.BufferedReader(_Copy(handle, target, deadline), CHUNK_BYTES)
                sha256, size = codec.digest_stream(copy, max_bytes=limits.max_archive_bytes)
                target.flush()
                os.fsync(target.fileno())
            if size != expected.st_size:
                raise UnsafeInputError(
                    f"The ZIP changed size while it was being frozen: {expected.st_size:,} "
                    f"bytes became {size:,}."
                )
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
    return Frozen(path=dest, sha256=sha256, size=size, deadline=deadline.at)


def _open_regular(descriptor: int, source: Path) -> BinaryIO:
    """Return a file object for ``descriptor`` once os.fstat shows a regular file.

    The check runs on the descriptor itself, before a file object exists: on
    Linux, opening a folder succeeds and only the file object refuses it. The
    descriptor is closed if anything fails.

    Raises:
        UnsafeInputError: If ``descriptor`` is not a regular file.
    """
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise UnsafeInputError(
                f"The ZIP {source} is not a regular file. Save it to a file and verify that."
            )
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def screen(frozen: Frozen, limits: ZipLimits, *, clock: Clock = time.monotonic) -> Screened:
    """Screen the frozen ZIP and measure its members.

    Returns:
        A Failed archive_screen row with reason S1, S2 or S3 for the first
        problem found, or a Verified row and one ObservedFile per member.

    Raises:
        UnsafeInputError: If the frozen copy is not a readable ZIP, or the
            screen runs past max_screen_seconds.
        StorageError: If the frozen copy cannot be read back.
    """
    deadline = _Deadline(frozen.deadline, limits.max_screen_seconds, clock)
    try:
        with frozen.path.open("rb") as handle:
            observed, locations = _screen(handle, frozen.size, limits, deadline)
    except _UnsafeZipError as found:
        return Screened(frozen, CheckResult.failed(SCREEN_CHECK, found.reason, found.message), ())
    except OSError as exc:
        raise StorageError(
            f"The frozen copy {frozen.path} cannot be read: {exc.strerror}."
        ) from exc
    message = f"All {len(observed)} members passed the archive screen."
    return Screened(frozen, CheckResult.verified(SCREEN_CHECK, message), observed, locations)


def read_member(screened: Screened, path: str) -> bytes | None:
    """Return the bytes of one record member of a screened ZIP, or None if it has none.

    The member is read back through the screen's own reader, so it never
    expands past its declared size, and the screen already held it to its
    record cap. Exhibits are never read into memory: only paths with a record
    cap (package.record_cap) are allowed. The time limit does not apply here,
    because it ends with the screen's last ObservedFile row.

    Raises:
        ValueError: If ``path`` is not a record member path, which is a bug in
            the caller.
        StorageError: If the frozen copy cannot be read, or no longer reads as
            it did during the screen.
    """
    cap = package.record_cap(path)
    if cap is None:
        raise ValueError(f"{path} is not a record member.")
    location = screened.locations.get(path)
    if location is None:
        return None
    deadline = _Deadline(float("inf"), 0, time.monotonic)
    try:
        with screened.frozen.path.open("rb") as handle:
            reader = _MemberReader(handle, location.member, location.start, deadline)
            data = io.BufferedReader(reader, CHUNK_BYTES).read(cap + 1)
    except OSError as exc:
        raise StorageError(
            f"The frozen copy {screened.frozen.path} cannot be read: {exc.strerror}."
        ) from exc
    except _UnsafeZipError as exc:
        raise StorageError("The frozen copy changed after the screen.") from exc
    if len(data) > cap:
        raise StorageError("The frozen copy changed after the screen.")
    return data


# ---------------------------------------------------------------------------
# The screen's steps
# ---------------------------------------------------------------------------


class _UnsafeZipError(Exception):
    """The first problem found in a readable ZIP: S1, S2 or S3."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


@dataclass(frozen=True)
class _Deadline:
    """The max_screen_seconds limit, checked between chunks."""

    at: float
    limit: int
    clock: Clock

    def check(self) -> None:
        """Raise UnsafeInputError once the limit has passed."""
        if self.clock() > self.at:
            raise UnsafeInputError(
                f"The screen ran past the max_screen_seconds limit of {self.limit} seconds."
            )


@dataclass(frozen=True)
class _End:
    """What the end records say about the central directory.

    Attributes:
        entries: Member count.
        directory_size: Central directory size in bytes.
        directory_offset: Where the central directory starts.
        directory_end: Where it must end: the ZIP64 end record or the end record.
    """

    entries: int
    directory_size: int
    directory_offset: int
    directory_end: int


@dataclass(frozen=True)
class _Member:
    """One central directory entry and its 1-based position."""

    position: int
    info: zipfile.ZipInfo

    @property
    def name(self) -> str:
        """The name as stored, before zipfile changes backslashes or cuts at NUL."""
        return self.info.orig_filename


@dataclass(frozen=True)
class _Location:
    """A screened member and where its data starts in the frozen copy."""

    member: _Member
    start: int


def _screen(
    handle: BinaryIO, size: int, limits: ZipLimits, deadline: _Deadline
) -> tuple[tuple[ObservedFile, ...], dict[str, _Location]]:
    """Run every step on the open frozen copy; return the observed rows and locations."""
    end = _read_end(handle, size)
    _check_end(end, limits)
    members = _read_directory(handle, end)
    _check_members(members, limits)
    starts = _check_layout(handle, members, end)
    observed = []
    for member in members:
        deadline.check()
        observed.append(_measure(handle, member, starts[member.position], deadline))
    locations = {member.name: _Location(member, starts[member.position]) for member in members}
    return tuple(observed), locations


def _read_end(handle: BinaryIO, size: int) -> _End:
    """Find the end record, and the ZIP64 end records if present.

    The end record must be the last 22 bytes, so a non-empty archive comment
    or bytes after the end record are S1.
    """
    if size < _END.size:
        raise UnsafeInputError("The input is not a readable ZIP: it has no end record.")
    tail_start = max(0, size - _END.size - _MAX_COMMENT)
    tail = _read_at(handle, tail_start, size - tail_start)
    found = tail.rfind(_END_SIGNATURE, 0, len(tail) - _END.size + len(_END_SIGNATURE))
    if found < 0:
        raise UnsafeInputError("The input is not a readable ZIP: it has no end record.")
    end_at = tail_start + found
    _, disk, directory_disk, disk_entries, entries, directory_size, directory_offset, comment = (
        _END.unpack_from(tail, found)
    )
    trailing = size - end_at - _END.size
    if trailing and trailing == comment:
        raise _UnsafeZipError(
            "S1", "The ZIP has an archive comment, which the package builder never writes."
        )
    if trailing:
        raise _UnsafeZipError("S1", f"The ZIP has {trailing:,} bytes after its end record.")
    if comment:
        raise _UnsafeZipError(
            "S1", "The ZIP's end record declares an archive comment that is not there."
        )
    if disk or directory_disk or disk_entries != entries:
        raise UnsafeInputError("The input is not a readable ZIP: it spans several disks.")

    locator_at = end_at - _ZIP64_LOCATOR.size
    if locator_at < 0 or _read_at(handle, locator_at, 4) != _ZIP64_LOCATOR_SIGNATURE:
        return _End(entries, directory_size, directory_offset, directory_end=end_at)
    _, zip64_disk, zip64_at, disks = _ZIP64_LOCATOR.unpack(
        _read_at(handle, locator_at, _ZIP64_LOCATOR.size)
    )
    if zip64_disk or disks != 1:
        raise UnsafeInputError("The input is not a readable ZIP: it spans several disks.")
    record_at = locator_at - _ZIP64_END.size
    if record_at < 0:
        raise UnsafeInputError("The input is not a readable ZIP: its ZIP64 end record is missing.")
    record = _ZIP64_END.unpack(_read_at(handle, record_at, _ZIP64_END.size))
    signature, body_size, _, _, disk, directory_disk, disk_entries, entries, size64, offset64 = (
        record
    )
    if signature != _ZIP64_END_SIGNATURE or body_size != _ZIP64_END_BODY:
        raise UnsafeInputError(
            "The input is not a readable ZIP: its ZIP64 end record is missing or has extra data."
        )
    if zip64_at != record_at:
        raise _UnsafeZipError(
            "S1", "The ZIP has bytes between its ZIP64 end record and its locator."
        )
    if disk or directory_disk or disk_entries != entries:
        raise UnsafeInputError("The input is not a readable ZIP: it spans several disks.")
    return _End(entries, size64, offset64, directory_end=record_at)


def _check_end(end: _End, limits: ZipLimits) -> None:
    """Check the end records' count, directory size and offsets before parsing."""
    if end.entries > limits.max_entries:
        raise _UnsafeZipError(
            "S3",
            f"The ZIP lists {end.entries:,} members, over the max_entries limit "
            f"of {limits.max_entries:,}.",
        )
    per_member = _DIRECTORY_FIXED_BYTES + limits.max_name_bytes + _DIRECTORY_EXTRA_ALLOWANCE
    largest = limits.max_entries * per_member
    if end.directory_size > largest:
        raise _UnsafeZipError(
            "S3",
            f"The ZIP's central directory takes {end.directory_size:,} bytes, more than "
            f"{limits.max_entries:,} members can need ({largest:,} bytes).",
        )
    directory_stop = end.directory_offset + end.directory_size
    if directory_stop < end.directory_end:
        gap = end.directory_end - directory_stop
        raise _UnsafeZipError(
            "S1", f"The ZIP has {gap:,} bytes between its central directory and its end records."
        )
    if directory_stop > end.directory_end:
        raise _UnsafeZipError("S1", "The ZIP's central directory overlaps its end records.")


def _read_directory(handle: BinaryIO, end: _End) -> list[_Member]:
    """Let zipfile parse the central directory, now that its size and place are checked.

    Names are decoded as UTF-8 whatever the entry's flag says, so a name that is
    not valid UTF-8 is S1.
    """
    handle.seek(0)
    try:
        with zipfile.ZipFile(handle, metadata_encoding="utf-8") as archive:
            infos = archive.infolist()
    except UnicodeDecodeError as exc:
        raise _UnsafeZipError("S1", "A member name in the ZIP is not valid UTF-8.") from exc
    except (zipfile.BadZipFile, EOFError, OSError, ValueError, NotImplementedError) as exc:
        raise UnsafeInputError(
            "The input is not a readable ZIP: its central directory cannot be read."
        ) from exc
    if len(infos) != end.entries:
        raise _UnsafeZipError(
            "S1",
            f"The ZIP's central directory holds {len(infos):,} members, but its end record "
            f"says {end.entries:,}.",
        )
    return [_Member(position, info) for position, info in enumerate(infos, start=1)]


def _check_members(members: list[_Member], limits: ZipLimits) -> None:
    """Check each member's name, type and sizes, in central directory order.

    For each member, S1 comes first, then S2 against the members before it,
    then S3.
    """
    exact: dict[str, int] = {}
    folded: dict[str, int] = {}
    folders: dict[str, int] = {}
    expanded = 0
    for member in members:
        _check_unsafe(member, limits)
        _check_collisions(member, exact, folded, folders)
        expanded += member.info.file_size
        _check_sizes(member, limits, expanded)


def _check_unsafe(member: _Member, limits: ZipLimits) -> None:
    """Raise S1 if the member's name or type is unsafe."""
    name, info, label = member.name, member.info, f"Member {member.position}"
    name_bytes = len(name.encode("utf-8"))
    if name_bytes > limits.max_name_bytes:
        raise _UnsafeZipError(
            "S1",
            f"{label}'s name takes {name_bytes:,} bytes, over the max_name_bytes limit "
            f"of {limits.max_name_bytes:,}.",
        )
    if any(_is_control(character) for character in name):
        raise _UnsafeZipError("S1", f"{label}'s name contains a control character.")
    if "\\" in name:
        raise _UnsafeZipError("S1", f"{label}'s name contains a backslash.")
    if _is_directory(info):
        raise _UnsafeZipError("S1", f"{label} is a directory entry.")
    if name.startswith("/"):
        raise _UnsafeZipError("S1", f"{label} has an absolute path.")
    if len(name) >= 2 and name[1] == ":" and name[0].isascii() and name[0].isalpha():
        raise _UnsafeZipError("S1", f"{label}'s name starts with a drive letter.")
    segments = name.split("/")
    if ".." in segments:
        raise _UnsafeZipError("S1", f"{label}'s name has a '..' segment.")
    if "" in segments:
        raise _UnsafeZipError("S1", f"{label}'s name has an empty segment.")
    if _is_special(info):
        raise _UnsafeZipError("S1", f"{label} is a link or another special file.")
    if info.flag_bits & (_FLAG_ENCRYPTED | _FLAG_STRONG_ENCRYPTION) or (
        info.compress_type == _AES_METHOD
    ):
        raise _UnsafeZipError("S1", f"{label} is encrypted.")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise _UnsafeZipError(
            "S1",
            f"{label} uses compression method {info.compress_type}. "
            "The screen reads only stored and deflate members.",
        )


def _check_collisions(
    member: _Member, exact: dict[str, int], folded: dict[str, int], folders: dict[str, int]
) -> None:
    """Raise S2 if the member's name collides with an earlier member's.

    Names are compared as given, then after NFC normalization and case folding,
    because names equal that way land on the same file on Windows and macOS.
    """
    label = f"Member {member.position}"
    if member.name in exact:
        raise _UnsafeZipError("S2", f"{label} has the same name as member {exact[member.name]}.")
    key = _fold(member.name)
    if key in folded:
        raise _UnsafeZipError(
            "S2",
            f"{label}'s name equals member {folded[key]}'s after Unicode normalization "
            "and case folding.",
        )
    if key in folders:
        raise _UnsafeZipError("S2", f"{label}'s name is also a folder of member {folders[key]}.")
    parts = key.split("/")
    for depth in range(1, len(parts)):
        folder = "/".join(parts[:depth])
        if folder in folded:
            raise _UnsafeZipError(
                "S2",
                f"Member {folded[folder]}'s name is also a folder of member {member.position}.",
            )
        folders.setdefault(folder, member.position)
    exact[member.name] = member.position
    folded[key] = member.position


def _check_sizes(member: _Member, limits: ZipLimits, expanded: int) -> None:
    """Raise S3 if the member's declared sizes break a limit or a record cap.

    ``expanded`` is the declared size of this member and all before it.
    """
    info, label = member.info, f"Member {member.position}"
    cap = package.record_cap(member.name)
    if cap is not None and info.file_size > cap:
        raise _UnsafeZipError(
            "S3",
            f"{label} is a record member of {info.file_size:,} bytes, over its {cap:,}-byte cap.",
        )
    if info.compress_type == zipfile.ZIP_DEFLATED and (
        info.file_size > info.compress_size * limits.max_member_ratio
    ):
        raise _UnsafeZipError(
            "S3",
            f"{label} declares {info.file_size:,} bytes from {info.compress_size:,} stored "
            f"bytes, over the max_member_ratio limit of {limits.max_member_ratio}.",
        )
    if info.compress_type == zipfile.ZIP_STORED and info.compress_size > info.file_size:
        raise _UnsafeZipError("S3", f"{label} holds more bytes than its declared size.")
    if expanded > limits.max_expanded_bytes:
        raise _UnsafeZipError(
            "S3",
            f"The members up to member {member.position} expand to {expanded:,} bytes, over "
            f"the max_expanded_bytes limit of {limits.max_expanded_bytes:,}.",
        )


def _check_layout(handle: BinaryIO, members: list[_Member], end: _End) -> dict[int, int]:
    """Walk the members in file order and check that their bytes tile the ZIP.

    Every byte before the central directory must belong to exactly one member:
    its local header, its data or its data descriptor. A gap is S1, and so is an
    overlap or a local header whose name differs from the central directory.

    Returns:
        Where each member's data starts, by position.
    """
    starts: dict[int, int] = {}
    expected = 0
    for member in sorted(members, key=lambda member: member.info.header_offset):
        label, offset = f"Member {member.position}", member.info.header_offset
        if offset < expected:
            raise _UnsafeZipError("S1", f"{label}'s local header overlaps the member before it.")
        if offset > expected:
            raise _UnsafeZipError(
                "S1",
                f"The ZIP has {offset - expected:,} bytes that belong to no member, "
                f"before member {member.position}.",
            )
        if offset + _LOCAL_HEADER.size > end.directory_offset:
            raise _UnsafeZipError("S1", f"{label}'s local header runs into the central directory.")
        header = _LOCAL_HEADER.unpack(_read_at(handle, offset, _LOCAL_HEADER.size))
        signature, _, flags, method, _, _, _, compressed, expanded, name_length, extra_length = (
            header
        )
        if signature != _LOCAL_SIGNATURE:
            raise _UnsafeZipError(
                "S1", f"{label} has no local header where the central directory says."
            )
        name_at = offset + _LOCAL_HEADER.size
        if _read_at(handle, name_at, name_length) != member.name.encode("utf-8"):
            raise _UnsafeZipError(
                "S1", f"{label}'s local header name differs from the central directory."
            )
        extra = _read_at(handle, name_at + name_length, extra_length)
        _check_local_header(member, method, flags, (compressed, expanded), extra)
        start = name_at + name_length + extra_length
        stop = start + member.info.compress_size
        if flags & _FLAG_DESCRIPTOR:
            stop += _descriptor_length(handle, member, stop, zip64=_has_zip64_extra(extra))
        if stop > end.directory_offset:
            raise _UnsafeZipError("S1", f"{label}'s data runs into the central directory.")
        starts[member.position] = start
        expected = stop
    if expected != end.directory_offset:
        raise _UnsafeZipError(
            "S1",
            f"The ZIP has {end.directory_offset - expected:,} bytes that belong to no member, "
            "before its central directory.",
        )
    return starts


def _check_local_header(
    member: _Member, method: int, flags: int, sizes: tuple[int, int], extra: bytes
) -> None:
    """Raise S1 if the local header describes the member differently.

    A reader that walks local headers, such as a streaming unzip, would
    otherwise see other bytes than the screen measured. The method must always
    match. The sizes must match unless a data descriptor carries them; sizes of
    0xFFFFFFFF are read from the ZIP64 extra field.
    """
    info, label = member.info, f"Member {member.position}"
    if method != info.compress_type:
        raise _UnsafeZipError("S1", f"{label}'s local header names another compression method.")
    if flags & _FLAG_DESCRIPTOR:
        return
    compressed, expanded = sizes
    if _ZIP64_SIZE in (compressed, expanded):
        values = iter(_zip64_values(extra))
        expanded = next(values, -1) if expanded == _ZIP64_SIZE else expanded
        compressed = next(values, -1) if compressed == _ZIP64_SIZE else compressed
    if (compressed, expanded) != (info.compress_size, info.file_size):
        raise _UnsafeZipError(
            "S1", f"{label}'s local header gives other sizes than the central directory."
        )


def _descriptor_length(handle: BinaryIO, member: _Member, at: int, *, zip64: bool) -> int:
    """Return the length of the data descriptor at ``at``, checked against the directory.

    The descriptor uses 8-byte sizes when the local header has a ZIP64 extra
    field, and may start with its own signature.
    """
    layout = _ZIP64_DESCRIPTOR if zip64 else _DESCRIPTOR
    data = _read_at(handle, at, len(_DESCRIPTOR_SIGNATURE) + layout.size)
    skip = len(_DESCRIPTOR_SIGNATURE) if data.startswith(_DESCRIPTOR_SIGNATURE) else 0
    if len(data) >= skip + layout.size:
        _, compressed, expanded = layout.unpack_from(data, skip)
        if (compressed, expanded) == (member.info.compress_size, member.info.file_size):
            return skip + layout.size
    raise _UnsafeZipError(
        "S1", f"Member {member.position}'s data descriptor does not match the central directory."
    )


def _measure(handle: BinaryIO, member: _Member, start: int, deadline: _Deadline) -> ObservedFile:
    """Stream one member's data and return its measured size and digest."""
    reader = _MemberReader(handle, member, start, deadline)
    sha256, size = codec.digest_stream(io.BufferedReader(reader, CHUNK_BYTES))
    return ObservedFile(path=member.name, size=size, sha256=sha256)


# ---------------------------------------------------------------------------
# Readers handed to codec.digest_stream
# ---------------------------------------------------------------------------


class _Copy(io.RawIOBase):
    """Read the input for hashing, writing every chunk to the frozen copy."""

    def __init__(self, source: BinaryIO, target: BinaryIO, deadline: _Deadline) -> None:
        super().__init__()
        self._source = source
        self._target = target
        self._deadline = deadline

    def readable(self) -> bool:
        """Return True: this is a read stream."""
        return True

    def readinto(self, buffer: Buffer, /) -> int:
        """Copy the next chunk of the input into ``buffer`` and the frozen copy."""
        self._deadline.check()
        view = memoryview(buffer).cast("B")
        try:
            chunk = self._source.read(len(view))
        except OSError as exc:
            raise UnsafeInputError(
                f"The ZIP could not be read while being frozen: {exc.strerror}."
            ) from exc
        try:
            self._target.write(chunk)
        except OSError as exc:
            raise StorageError(f"The frozen copy cannot be written: {exc.strerror}.") from exc
        view[: len(chunk)] = chunk
        return len(chunk)


class _MemberReader(io.RawIOBase):
    """Read one member's data, inflating deflate data no further than its declared size.

    Corrupt deflate data, or data that ends early, ends the member: the bytes
    read so far are hashed and package_members reports the mismatch as T1.
    Output past the declared size is S3, and compressed bytes left after the
    deflate stream ends are S1.
    """

    def __init__(self, handle: BinaryIO, member: _Member, start: int, deadline: _Deadline) -> None:
        super().__init__()
        self._handle = handle
        self._member = member
        self._position = start
        self._input_left = member.info.compress_size
        self._output_left = member.info.file_size
        self._deadline = deadline
        deflated = member.info.compress_type == zipfile.ZIP_DEFLATED
        self._inflate = zlib.decompressobj(-zlib.MAX_WBITS) if deflated else None
        self._broken = False

    def readable(self) -> bool:
        """Return True: this is a read stream."""
        return True

    def readinto(self, buffer: Buffer, /) -> int:
        """Fill ``buffer`` with the member's next bytes; 0 at the end."""
        view = memoryview(buffer).cast("B")
        chunk = self._next(len(view))
        view[: len(chunk)] = chunk
        return len(chunk)

    def _next(self, size: int) -> bytes:
        self._deadline.check()
        if self._inflate is None:
            return self._read_input(min(size, self._input_left))
        while not (self._inflate.eof or self._broken):
            # Once the input is used up, zlib can still hold output from a match
            # it stopped in at max_length, so it is asked again with b"" until
            # it gives nothing more.
            source = self._inflate.unconsumed_tail or self._read_input(
                min(CHUNK_BYTES, self._input_left)
            )
            try:
                output = self._inflate.decompress(source, min(size, self._output_left + 1))
            except zlib.error:
                self._broken = True
                return b""
            if len(output) > self._output_left:
                raise _UnsafeZipError(
                    "S3",
                    f"Member {self._member.position} expands past its declared size of "
                    f"{self._member.info.file_size:,} bytes.",
                )
            self._output_left -= len(output)
            if output:
                return output
            if not source:
                return b""
            self._deadline.check()
        if self._inflate.eof and (self._inflate.unused_data or self._input_left):
            raise _UnsafeZipError(
                "S1",
                f"Member {self._member.position} has bytes after its deflate stream ends.",
            )
        return b""

    def _read_input(self, size: int) -> bytes:
        if size <= 0:
            return b""
        data = _read_at(self._handle, self._position, size)
        self._position += len(data)
        self._input_left -= len(data)
        return data


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _read_at(handle: BinaryIO, offset: int, size: int) -> bytes:
    handle.seek(offset)
    return handle.read(size)


def _is_control(character: str) -> bool:
    return unicodedata.category(character) == "Cc"


def _is_directory(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return (
        info.orig_filename.endswith("/")
        or bool(info.external_attr & _DOS_DIRECTORY)
        or (info.create_system == _UNIX and stat.S_ISDIR(mode))
    )


def _is_special(info: zipfile.ZipInfo) -> bool:
    """Return True for a link, device, pipe or socket recorded by a Unix tool."""
    file_type = stat.S_IFMT(info.external_attr >> 16)
    return info.create_system == _UNIX and file_type not in (0, stat.S_IFREG)


def _fold(name: str) -> str:
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def _zip64_field(extra: bytes) -> bytes | None:
    """Return the data of the ZIP64 record in an extra field, or None."""
    at = 0
    while at + _EXTRA_HEADER.size <= len(extra):
        field_id, length = _EXTRA_HEADER.unpack_from(extra, at)
        if field_id == _ZIP64_EXTRA_ID:
            return extra[at + _EXTRA_HEADER.size : at + _EXTRA_HEADER.size + length]
        at += _EXTRA_HEADER.size + length
    return None


def _has_zip64_extra(extra: bytes) -> bool:
    """Return True if a local header's extra field holds a ZIP64 record."""
    return _zip64_field(extra) is not None


def _zip64_values(extra: bytes) -> list[int]:
    """Return the 8-byte values of the ZIP64 record in an extra field, in order."""
    data = _zip64_field(extra) or b""
    return [value for (value,) in struct.iter_unpack("<Q", data[: len(data) // 8 * 8])]
