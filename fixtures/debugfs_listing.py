"""List an ext4 image with debugfs, the second parser, and compare it with a reference.

Usage:
    python fixtures/debugfs_listing.py IMAGE [--expect SOURCE_JSON] [--out LISTING_JSON]

debugfs (from e2fsprogs) reads the image without mounting it. The listing
has one row per path to a regular file or symbolic link, in the raw-ext4-1
form of docs/records.md: path relative to the root with "/" between names,
size, SHA-256 of a file's content, a link's target, and the inode. With
--expect, the rows are compared with the reference written before the image
was built (ext4_image.py), and any difference makes the exit status 1.

A4 section 5.1 asks for this check: the Sleuth Kit inventory from ADL-3 is
only used as an answer once a second parser agrees with it.

Owner: Adel Alrashdi (@adel14saad), task ADL-6
Design: docs/records.md (The raw-ext4-1 profile), docs/testing.md (Fixtures)
"""

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final

from fixture_common import (
    FixtureError,
    e2fsprogs_version,
    run_tool,
    sha256_chunks,
    tool,
    write_json,
)

ROOT_INODE: Final = 2
# File type bits of the mode, as debugfs prints it in octal.
_TYPE_MASK: Final = 0o170000
_DIRECTORY: Final = 0o040000
_REGULAR: Final = 0o100000
_SYMLINK: Final = 0o120000
_FAST_LINK: Final = re.compile(rb'^Fast link dest: "(.*)"$', re.MULTILINE)
# Guards against a loop in a damaged image.
MAX_ENTRIES: Final = 100_000


@dataclass(frozen=True)
class Entry:
    """One path to a regular file or symbolic link."""

    path: str
    kind: str
    size: int
    sha256: str | None
    link_target: str | None
    inode: int


@dataclass(frozen=True)
class DirEntry:
    """One line of ``debugfs ls -p``."""

    inode: int
    mode: int
    name: bytes
    size: int


def parse_ls(output: bytes) -> list[DirEntry]:
    """Parse ``ls -p`` output: one ``/inode/mode/uid/gid/name/size/`` line per entry.

    Raises:
        FixtureError: If a line does not have that form.
    """
    entries: list[DirEntry] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        fields = line.split(b"/")
        if len(fields) != 8 or fields[0] or fields[7]:
            raise FixtureError(f"debugfs printed a line this script cannot read: {line!r}")
        inode, mode, _uid, _gid, name, size = fields[1:7]
        entries.append(DirEntry(int(inode), int(mode, 8), name, int(size or b"0")))
    return entries


def link_target(stat_output: bytes) -> bytes | None:
    """Return a fast symbolic link's target from ``stat`` output, or None."""
    found = _FAST_LINK.search(stat_output)
    return found.group(1) if found else None


class Debugfs:
    """Runs read-only debugfs commands on one image."""

    def __init__(self, image: Path) -> None:
        """Keep the image path and find debugfs."""
        self.image = image
        self.debugfs = tool("debugfs")

    def run(self, command: str) -> bytes:
        """Run one debugfs request and return what it printed."""
        return run_tool([self.debugfs, "-R", command, str(self.image)]).stdout

    def entries(self) -> list[tuple[str, DirEntry]]:
        """Return every entry below the root with its path, directories included.

        Raises:
            FixtureError: If a name is not valid UTF-8 or the image has too
                many entries.
        """
        found: list[tuple[str, DirEntry]] = []
        pending: list[tuple[int, str]] = [(ROOT_INODE, "")]
        while pending:
            inode, prefix = pending.pop()
            for entry in parse_ls(self.run(f"ls -p <{inode}>")):
                if entry.name in (b".", b".."):
                    continue
                if len(found) >= MAX_ENTRIES:
                    raise FixtureError(f"The image has more than {MAX_ENTRIES} entries.")
                try:
                    name = entry.name.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise FixtureError(f"A name under '{prefix}' is not valid UTF-8.") from exc
                path = f"{prefix}{name}"
                found.append((path, entry))
                if entry.mode & _TYPE_MASK == _DIRECTORY:
                    pending.append((entry.inode, f"{path}/"))
        return found

    def walk(self) -> list[Entry]:
        """Return every regular file and symbolic link, sorted by path."""
        found: list[Entry] = []
        for path, entry in self.entries():
            kind = entry.mode & _TYPE_MASK
            if kind == _REGULAR:
                content = self.run(f"cat <{entry.inode}>")
                found.append(
                    Entry(path, "file", len(content), sha256_chunks([content]), None, entry.inode)
                )
            elif kind == _SYMLINK:
                found.append(self._symlink(path, entry))
        return sorted(found, key=lambda item: item.path.encode("utf-8"))

    def _symlink(self, path: str, entry: DirEntry) -> Entry:
        """Return the row for a symbolic link, which is never followed."""
        target = link_target(self.run(f"stat <{entry.inode}>"))
        if target is None:
            # A target too long for the inode is stored in a block, and cat prints it.
            target = self.run(f"cat <{entry.inode}>")
        try:
            text = target.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FixtureError(f"The link target of {path} is not valid UTF-8.") from exc
        return Entry(path, "symlink", len(target), None, text, entry.inode)


def hard_link_groups(rows: list[dict[str, object]]) -> set[frozenset[str]]:
    """Return the sets of paths that share an inode, for groups of two or more."""
    by_inode: dict[object, set[str]] = {}
    for row in rows:
        by_inode.setdefault(row["inode"], set()).add(str(row["path"]))
    return {frozenset(paths) for paths in by_inode.values() if len(paths) > 1}


def compare(expected: list[dict[str, object]], listed: list[dict[str, object]]) -> list[str]:
    """Return each difference between the reference rows and the debugfs rows.

    Inode numbers differ between the source folder and the image, so only
    which paths share an inode is compared.
    """
    fields = ("kind", "size", "sha256", "link_target")
    want = {str(row["path"]): row for row in expected}
    have = {str(row["path"]): row for row in listed}
    problems = [f"Missing from the image: {path}" for path in sorted(want.keys() - have.keys())]
    problems += [f"Not in the reference: {path}" for path in sorted(have.keys() - want.keys())]
    for path in sorted(want.keys() & have.keys()):
        for field in fields:
            if want[path][field] != have[path][field]:
                problems.append(
                    f"{path}: {field} is {have[path][field]!r}, expected {want[path][field]!r}"
                )
    if hard_link_groups(expected) != hard_link_groups(listed):
        problems.append("The paths that share an inode differ from the reference.")
    return problems


def list_image(image: Path) -> list[dict[str, object]]:
    """Return the debugfs rows of ``image`` as dictionaries."""
    return [asdict(entry) for entry in Debugfs(image).walk()]


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("image", type=Path)
    parser.add_argument("--expect", type=Path, help="reference rows written by ext4_image.py")
    parser.add_argument("--out", type=Path, help="where to write the listing as JSON")
    args = parser.parse_args(argv)
    try:
        rows = list_image(args.image)
        version = e2fsprogs_version()
    except FixtureError as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.out:
        write_json(args.out, {"tool": version, "image": args.image.name, "entries": rows})
    print(f"{len(rows)} files and links listed with {version}.")
    if not args.expect:
        return 0
    reference = json.loads(args.expect.read_text(encoding="utf-8"))
    problems = compare(reference["entries"], rows)
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print("debugfs agrees with the reference on every path.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
