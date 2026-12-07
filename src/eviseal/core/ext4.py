"""Ext4Inventory: file index of a raw ext4 image and checks of extraction claims.

This is the Ext4Inventory interface from A4 view 07. At intake the server lists
the files in a supported raw ext4 image and binds the coverage, profile, leaf
count and Merkle root to the item in its certificate. On receipt the CLI
rebuilds the root from the signed inventory's rows and checks a claimed
extraction against those rows (check_claim).

Profile rules (A4 Appendix B.7): one raw ext4 partition; list every path to an
allocated regular file or symbolic link; leave out deleted and carved files,
directories and virtual entries; one row per hard-link path; never follow a
symbolic link. fls lists paths, inodes and sizes, icat reads content and
istat reads link targets, all without mounting the image. Unreadable or
ambiguous paths are left out and make coverage incomplete.

The tree rules (ordering, leaf encoding, root) come from eviseal.core.merkle.

Scenarios: N3, I1a, I1b, I2, I3, I4.

Owner: Adel Alrashdi (@adel14saad), tasks ADL-3 and ADL-4
Design: A4 section 3.4, Appendix B.7 and view 07, docs/records.md (trees)
"""

import re
import shutil
import subprocess
import threading
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Final, cast

from eviseal.core import codec, merkle
from eviseal.core.errors import EvisealError, RecordFormatError, UnsafeInputError
from eviseal.core.package import ObservedFile
from eviseal.core.records import (
    Coverage,
    ExtractionClaim,
    FileEntry,
    FileType,
    IntakeCertificate,
    Inventory,
    RecordType,
)
from eviseal.core.results import CheckResult

# Name of the one supported profile (docs/records.md, freeze decisions). A later
# profile gets a new name, so an inventory always says which rules built it.
RAW_EXT4_PROFILE: Final = "raw-ext4-1"

SUPPORTED_PROFILES: Final = frozenset({RAW_EXT4_PROFILE})

# Check name in a VerificationReport for check_claim (docs/records.md, checks in
# a report). The receiver's check catalogue imports it from here.
CLAIM_CHECK: Final = "image_claim"

# The ext4 superblock starts 1024 bytes in. Its magic number sits at offset 56
# and the incompatible feature flags at offset 96.
_SUPERBLOCK_OFFSET: Final = 1024
_MAGIC: Final = b"\x53\xef"
_MAGIC_AT: Final = 56
_INCOMPAT_AT: Final = 96
# INCOMPAT_EXTENTS: the image uses extents, which marks ext4 rather than ext2 or ext3.
_INCOMPAT_EXTENTS: Final = 0x40

# The whole listing must finish within this many seconds. A4 sets 10 seconds as
# the target for DFR-15; the limit leaves room for a slower machine.
LISTING_TIME_LIMIT_SECONDS: Final = 60
# Most in-scope paths one image may have. A larger inventory would not fit
# MAX_INVENTORY_BYTES anyway.
MAX_ENTRIES: Final = 100_000
# Longest single line fls may print, so one entry cannot fill memory.
_MAX_LINE_BYTES: Final = 64 * 1024
_READ_CHUNK: Final = 1024 * 1024
_ROOT_INODE: Final = 2
# The virtual folder The Sleuth Kit adds for orphan inodes. Never in scope.
_ORPHANS: Final = "$OrphanFiles"
# fls and istat print a control character in a name as "^". A real "^" looks
# the same, so such a name is checked with debugfs before it is used.
_UNPRINTABLE: Final = "^"

# One line of "fls -r -p -l": type, an optional "*" for a deleted entry, the
# inode (with "-type-id" for an attribute), then tab-separated fields.
_FLS_HEAD: Final = re.compile(r"^(?P<types>[^ ]+/[^ ]+) (?P<deleted>\* )?(?P<inode>\d+)[^:]*:$")
_LINK_TARGET: Final = re.compile(rb"^symbolic link to: (.*)$", re.MULTILINE)
_FAST_LINK: Final = re.compile(rb'^Fast link dest: "(.*)"$', re.MULTILINE)


@dataclass(frozen=True)
class Listing:
    """What enumerate_files found.

    Attributes:
        entries: One row per in-scope path, in image tree order.
        complete: False if anything in scope could not be read or confirmed;
            coverage is then incomplete.
        problems: Why the listing is incomplete, naming inodes but never
            file names, so the text is safe to log.
    """

    entries: list[FileEntry]
    complete: bool
    problems: tuple[str, ...] = ()


class ToolsMissingError(EvisealError):
    """fls, icat or istat is not installed, so indexing cannot run."""


@dataclass(frozen=True)
class FlsEntry:
    """One parsed line of "fls -r -p -l"."""

    kind: str
    deleted: bool
    inode: int
    path: str
    size: int


def is_raw_ext4(image: Path) -> bool:
    """Say whether ``image`` starts with an ext4 superblock (raw-ext4-1 input).

    A partition table, ext2, ext3 or any other file gives False, and the item
    stays opaque.
    """
    try:
        with image.open("rb") as stream:
            stream.seek(_SUPERBLOCK_OFFSET)
            block = stream.read(_INCOMPAT_AT + 4)
    except OSError:
        return False
    if len(block) < _INCOMPAT_AT + 4 or block[_MAGIC_AT : _MAGIC_AT + 2] != _MAGIC:
        return False
    incompat = int.from_bytes(block[_INCOMPAT_AT : _INCOMPAT_AT + 4], "little")
    return bool(incompat & _INCOMPAT_EXTENTS)


def parse_fls_line(line: str) -> FlsEntry | None:
    """Parse one line of "fls -r -p -l", or return None if it has another shape.

    The name may hold a tab, so the fixed fields are split from the right: a
    line ends with mtime, atime, ctime, crtime, size, uid and gid.
    """
    head, separator, rest = line.partition("\t")
    match = _FLS_HEAD.match(head)
    fields = rest.rsplit("\t", 7)
    if not separator or match is None or len(fields) != 8 or not fields[5].isdigit():
        return None
    return FlsEntry(
        kind=match["types"].rpartition("/")[2],
        deleted=match["deleted"] is not None,
        inode=int(match["inode"]),
        path=fields[0],
        size=int(fields[5]),
    )


def link_target(istat_output: bytes) -> bytes | None:
    """Return the target istat prints for a symbolic link, or None."""
    found = _LINK_TARGET.search(istat_output)
    return found.group(1) if found else None


def enumerate_files(
    image: Path, profile: str, *, time_limit: float = LISTING_TIME_LIMIT_SECONDS
) -> Listing:
    """List the in-scope files of a read-only image copy under ``profile``.

    The caller passes an isolated read-only copy, never the stored original.
    fls lists paths, inodes and sizes; icat reads each regular file; istat
    reads each symbolic link's target, which is never followed. Each tool runs
    with fixed arguments, no shell, and the time left of ``time_limit``.

    A path is left out, and the listing marked incomplete, when its name or
    target is not valid UTF-8, holds "^" that debugfs cannot confirm, or its
    size differs between fls and what icat or istat returned. A tool that fails
    or runs out of time also makes the listing incomplete.

    Raises:
        RecordFormatError: If ``profile`` is not supported.
        ToolsMissingError: If fls, icat or istat is not installed.
        UnsafeInputError: If the image has more than MAX_ENTRIES paths in scope.
    """
    if profile not in SUPPORTED_PROFILES:
        raise RecordFormatError("The image profile is not supported.")
    tools = _Tools(image, time.monotonic() + time_limit)
    lister = _Lister(tools)
    try:
        lister.run()
    except _ToolFailedError as exc:
        lister.problems.append(str(exc))
    entries = order(lister.entries, profile)
    return Listing(entries, complete=not lister.problems, problems=tuple(lister.problems))


class _ToolFailedError(Exception):
    """A tool failed or ran out of time; the message names the tool only."""


class _Tools:
    """Runs fls, icat, istat and (to confirm names) debugfs on one image."""

    def __init__(self, image: Path, deadline: float) -> None:
        self.image = str(image)
        self.deadline = deadline
        found = {name: shutil.which(name) for name in ("fls", "icat", "istat")}
        missing = sorted(name for name, path in found.items() if path is None)
        if missing:
            raise ToolsMissingError(f"The Sleuth Kit is not installed: {', '.join(missing)}.")
        self.paths = {name: str(path) for name, path in found.items()}
        self.debugfs = shutil.which("debugfs")

    def _left(self, tool: str) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise _ToolFailedError(f"{tool} ran out of time.")
        return left

    def output(self, tool: str, *args: str) -> bytes:
        """Run a tool and return what it printed."""
        program = self.debugfs if tool == "debugfs" else self.paths[tool]
        if program is None:
            raise _ToolFailedError("debugfs is not installed.")
        try:
            result = subprocess.run(  # noqa: S603  Fixed arguments, no shell.
                [program, *args],
                capture_output=True,
                timeout=self._left(tool),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise _ToolFailedError(f"{tool} ran out of time.") from exc
        if result.returncode != 0:
            raise _ToolFailedError(f"{tool} failed with exit status {result.returncode}.")
        return result.stdout

    def fls(self) -> bytes:
        """List every entry with full paths, sizes and deleted marks."""
        return self.output("fls", "-r", "-p", "-l", "-f", "ext4", self.image)

    def istat(self, inode: int) -> bytes:
        """Return istat's description of one inode."""
        return self.output("istat", "-f", "ext4", self.image, str(inode))

    def hash_content(self, inode: int) -> tuple[int, str]:
        """Stream one file's content from icat and return its length and SHA-256.

        A timer kills icat when the time runs out, so a run that stops printing
        cannot hold the read open.
        """
        left = self._left("icat")
        with subprocess.Popen(  # noqa: S603  Fixed arguments, no shell.
            [self.paths["icat"], "-f", "ext4", self.image, str(inode)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as process:
            timer = threading.Timer(left, process.kill)
            timer.start()
            try:
                assert process.stdout is not None  # noqa: S101  Set by stdout=PIPE.
                # Popen types its pipe as IO[bytes]; it is a binary stream.
                stdout = cast(BinaryIO, process.stdout)
                sha256, length = codec.digest_stream(stdout, chunk_size=_READ_CHUNK)
                status = process.wait()
            finally:
                timer.cancel()
        if time.monotonic() >= self.deadline:
            raise _ToolFailedError("icat ran out of time.")
        if status != 0:
            raise _ToolFailedError(f"icat failed with exit status {status}.")
        return length, sha256


@dataclass
class _Lister:
    """Turns fls output into FileEntry rows, collecting why any were left out."""

    tools: _Tools
    entries: list[FileEntry] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    # Directory path to inode, for confirming names with debugfs.
    directories: dict[str, int] = field(default_factory=lambda: {"": _ROOT_INODE})

    def run(self) -> None:
        """Read the fls listing and add a row for each in-scope path."""
        wanted: list[FlsEntry] = []
        for raw in self.tools.fls().splitlines():
            entry = self._parse(raw)
            if entry is None:
                continue
            if entry.kind == "d":
                self.directories[entry.path] = entry.inode
            elif entry.kind in ("r", "l"):
                wanted.append(entry)
                if len(wanted) > MAX_ENTRIES:
                    raise UnsafeInputError(f"The image has more than {MAX_ENTRIES} files.")
        for entry in wanted:
            if _UNPRINTABLE in entry.path and not self._confirm_name(entry):
                self.problems.append(f"The name of inode {entry.inode} could not be confirmed.")
            elif entry.kind == "r":
                self._add_file(entry)
            else:
                self._add_link(entry)

    def _parse(self, raw: bytes) -> FlsEntry | None:
        """Decode and parse one fls line, noting a name that is not valid UTF-8."""
        if len(raw) > _MAX_LINE_BYTES:
            self.problems.append("fls printed a line longer than the limit.")
            return None
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError:
            self.problems.append("A name in the image is not valid UTF-8.")
            return None
        entry = parse_fls_line(line)
        if entry is None:
            if line.strip():
                self.problems.append("fls printed a line that could not be read.")
            return None
        top = entry.path.split("/", 1)[0]
        if entry.deleted or top == _ORPHANS:
            return None
        return entry

    def _add_file(self, entry: FlsEntry) -> None:
        length, sha256 = self.tools.hash_content(entry.inode)
        if length != entry.size:
            self.problems.append(f"fls and icat disagree on the size of inode {entry.inode}.")
            return
        self.entries.append(
            FileEntry(
                path=entry.path,
                inode=entry.inode,
                type=FileType.REGULAR,
                size=length,
                sha256=sha256,
                link_target=None,
            )
        )

    def _add_link(self, entry: FlsEntry) -> None:
        target = link_target(self.tools.istat(entry.inode))
        if target is not None and _UNPRINTABLE.encode() in target:
            target = self._debugfs_target(entry.inode)
        if target is None or len(target) != entry.size:
            self.problems.append(f"The link target of inode {entry.inode} could not be read.")
            return
        try:
            text = target.decode("utf-8")
        except UnicodeDecodeError:
            self.problems.append(f"The link target of inode {entry.inode} is not valid UTF-8.")
            return
        self.entries.append(
            FileEntry(
                path=entry.path,
                inode=entry.inode,
                type=FileType.SYMLINK,
                size=entry.size,
                sha256=None,
                link_target=text,
            )
        )

    def _confirm_name(self, entry: FlsEntry) -> bool:
        """Say whether debugfs lists the name exactly as fls printed it."""
        parent, _, name = entry.path.rpartition("/")
        directory = self.directories.get(parent)
        if directory is None or self.tools.debugfs is None:
            return False
        try:
            listing = self.tools.output("debugfs", "-R", f"ls -p <{directory}>", self.tools.image)
        except _ToolFailedError:
            return False
        wanted = name.encode("utf-8")
        for line in listing.splitlines():
            fields = line.split(b"/")
            if len(fields) == 8 and fields[1] == str(entry.inode).encode() and fields[5] == wanted:
                return True
        return False

    def _debugfs_target(self, inode: int) -> bytes | None:
        """Read a link target holding "^" with debugfs, which prints it as stored."""
        if self.tools.debugfs is None:
            return None
        try:
            stat = self.tools.output("debugfs", "-R", f"stat <{inode}>", self.tools.image)
        except _ToolFailedError:
            return None
        found = _FAST_LINK.search(stat)
        return found.group(1) if found else None


def order(entries: Iterable[FileEntry], profile: str) -> list[FileEntry]:
    """Return ``entries`` in image tree order for ``profile`` (UTF-8 path bytes).

    raw-ext4-1 sorts with merkle.order_by_path, the same rule as the package
    tree. Hard links stay as separate rows, one per path. Duplicate paths are
    kept: ext4 cannot hold two entries with one path, so the indexer never
    makes them, and a claim check that finds them reports it.

    Raises:
        RecordFormatError: If ``profile`` is not supported, or a path is not
            valid UTF-8.
    """
    if profile not in SUPPORTED_PROFILES:
        raise RecordFormatError("The image profile is not supported.")
    return merkle.order_by_path(entries, lambda entry: entry.path)


def encode_entry(entry: FileEntry) -> bytes:
    """Return the leaf bytes of one inventory row: a file-entry TreeLeaf in JCS."""
    return merkle.encode_leaf(RecordType.FILE_ENTRY, entry)


def root(ordered_entries: Sequence[FileEntry]) -> str:
    """Return the Merkle root of rows already in image tree order.

    The caller orders the rows with ``order`` first. Hashing them in any other
    order gives a different root, so the order is bound by the signature on the
    certificate or inventory that holds the root. An empty image gives the root
    of an empty tree, the SHA-256 of no bytes.
    """
    return merkle.merkle_root([encode_entry(entry) for entry in ordered_entries])


def check_claim(
    claim: ExtractionClaim,
    inventory: Inventory,
    copy: ObservedFile,
    certificate: IntakeCertificate | None = None,
) -> CheckResult:
    """Check a claimed extraction against a verified inventory (A4 Appendix B.7).

    The caller has verified the inventory's signature and, if it passes one,
    the certificate's. ``copy`` is the exhibit as the verifier measured it.
    Coverage comes from the certificate, which binds the inventory's root; the
    Inventory record has no coverage field. Without a certificate coverage is
    unknown, so a path the inventory does not list stays Inconclusive.

    Checks, in order, returning the first that does not pass:

        claim_mismatch      the exhibit's size or SHA-256 is not the claimed one
        inventory_mismatch  the inventory or certificate is for another item,
                            version or image, or they disagree on the tree
        I1b                 the profile is not supported, or the path is not
                            one the profile lists (Inconclusive)
        inventory_root_mismatch  the rows are not in tree order, or do not
                            give the leaf count and root the inventory signs
        I2                  the path is listed with another size or SHA-256
        I1b                 the path is a symbolic link, which is never
                            followed, or is not listed and coverage is not
                            complete (Inconclusive)
        I3                  not listed under complete coverage, but another
                            path has these bytes
        I1a                 not listed under complete coverage
        ok                  the path is listed with these bytes (N3; I4 for
                            one of several hard-link paths)
    """
    source = f"item {claim.source_item_id} v{claim.source_version}"
    if copy.size != claim.size or copy.sha256 != claim.sha256:
        # A manifest path can run to 4,096 characters, past the limit on a
        # result message, so the exhibit is named by the item it came from.
        return CheckResult.failed(
            CLAIM_CHECK,
            "claim_mismatch",
            f"The exhibit is not the file its extraction claim from {source} describes.",
        )
    if (inventory.item_id, inventory.version) != (claim.source_item_id, claim.source_version):
        return CheckResult.failed(
            CLAIM_CHECK,
            "inventory_mismatch",
            f"The inventory is for item {inventory.item_id} v{inventory.version}, not {source}.",
        )
    if certificate is not None and not _binds(certificate, inventory):
        return CheckResult.failed(
            CLAIM_CHECK,
            "inventory_mismatch",
            f"The intake certificate of {source} does not bind this inventory.",
        )
    if inventory.profile not in SUPPORTED_PROFILES:
        return CheckResult.inconclusive(
            CLAIM_CHECK, "I1b", f"Profile {inventory.profile} is not supported."
        )
    if not _listable(claim.path):
        return CheckResult.inconclusive(
            CLAIM_CHECK, "I1b", f"The claimed path is outside the {inventory.profile} profile."
        )
    if not _tree_matches(inventory):
        return CheckResult.failed(
            CLAIM_CHECK,
            "inventory_root_mismatch",
            f"The rows of the inventory of {source} do not give its signed root.",
        )
    coverage = certificate.coverage if certificate is not None else None
    return _match_path(claim, inventory.files, coverage, source)


def _binds(certificate: IntakeCertificate, inventory: Inventory) -> bool:
    """Say whether the certificate names the same item, image and tree as the inventory."""
    return (
        certificate.case_id,
        certificate.item_id,
        certificate.version,
        certificate.sha256,
        certificate.profile,
        certificate.leaf_count,
        certificate.merkle_root,
    ) == (
        inventory.case_id,
        inventory.item_id,
        inventory.version,
        inventory.image_sha256,
        inventory.profile,
        inventory.leaf_count,
        inventory.merkle_root,
    )


def _listable(path: str) -> bool:
    """Say whether raw-ext4-1 could list ``path``: relative, plain names, not virtual."""
    names = path.split("/")
    return names[0] != _ORPHANS and all(name not in ("", ".", "..") for name in names)


def _tree_matches(inventory: Inventory) -> bool:
    """Rebuild the root from the rows and compare it, with the order and count."""
    try:
        ordered = order(inventory.files, inventory.profile)
    except RecordFormatError:
        return False
    return (
        ordered == inventory.files
        and len(ordered) == inventory.leaf_count
        and root(ordered) == inventory.merkle_root
    )


def _match_path(
    claim: ExtractionClaim, files: Sequence[FileEntry], coverage: Coverage | None, source: str
) -> CheckResult:
    """Compare the claimed path and bytes with the rows (I1a, I1b, I2, I3, N3, I4)."""
    listed = next((row for row in files if row.path == claim.path), None)
    if listed is not None and listed.file_type == FileType.SYMLINK:
        return CheckResult.inconclusive(
            CLAIM_CHECK,
            "I1b",
            f"The claimed path in {source} is a symbolic link, which is never followed.",
        )
    if listed is not None:
        if (listed.size, listed.sha256) != (claim.size, claim.sha256):
            return CheckResult.failed(
                CLAIM_CHECK,
                "I2",
                f"The claimed file differs from its inventory row in {source} "
                f"(inode {listed.inode}).",
            )
        links = sum(1 for row in files if row.inode == listed.inode)
        shared = f", one of {links} hard-link paths to inode {listed.inode}" if links > 1 else ""
        return CheckResult.verified(
            CLAIM_CHECK, f"The claimed file matches its inventory row in {source}{shared}."
        )
    if coverage != Coverage.COMPLETE:
        known = "unknown" if coverage is None else str(coverage)
        return CheckResult.inconclusive(
            CLAIM_CHECK,
            "I1b",
            f"The inventory of {source} does not list the claimed path, and its coverage is "
            f"{known}.",
        )
    if any((row.size, row.sha256) == (claim.size, claim.sha256) for row in files):
        return CheckResult.failed(
            CLAIM_CHECK,
            "I3",
            f"The claimed bytes are in {source}, but not at the claimed path.",
        )
    return CheckResult.failed(
        CLAIM_CHECK, "I1a", f"The complete inventory of {source} does not list the claimed path."
    )
