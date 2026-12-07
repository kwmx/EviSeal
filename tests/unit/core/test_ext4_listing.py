"""Tests for listing an ext4 image: ext4.is_raw_ext4 and ext4.enumerate_files.

Most tests run everywhere with a fake set of tools that prints what fls,
istat, icat and debugfs would. The needs_sleuthkit tests run the real tools on
the generated fixtures (fixtures/README.md) and compare with debugfs.

Owner: Adel Alrashdi (@adel14saad), task ADL-3
Design: A4 Appendix B.7, docs/records.md (the raw-ext4-1 profile)
"""

import hashlib
import json
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from eviseal.core import ext4
from eviseal.core.errors import RecordFormatError, UnsafeInputError
from eviseal.core.records import FileEntry, FileType

PROFILE = ext4.RAW_EXT4_PROFILE
REPO_ROOT = Path(__file__).resolve().parents[3]
SYNTHETIC_IMAGE = REPO_ROOT / "fixtures" / "generated" / "ext4" / "synthetic-8mib.ext4"
SYNTHETIC_LISTING = REPO_ROOT / "fixtures" / "generated" / "ext4" / "debugfs.json"
DFR15_IMAGE = REPO_ROOT / "fixtures" / "generated" / "dfr-15-ext.dd"
# The DFR-15 root, pinned so a change in listing, ordering or hashing shows up.
DFR15_ROOT = "5f17cf7505040698712bbcedba3f5df80fda08c17e52ede0d831bf76eb1945a3"
# A4 Appendix B.7 sets 10 seconds for DFR-15.
DFR15_SECONDS = 10
# fls -l prints mtime, atime, ctime, crtime, size, uid and gid after the name.
TIMES = "\t".join(["2025-12-06 00:00:00 (UTC)"] * 4)
CONTROL_TAB = chr(9)


def fls_line(kind: str, inode: int, path: str, size: int, *, deleted: bool = False) -> bytes:
    mark = "* " if deleted else ""
    line = f"{kind}/{kind} {mark}{inode}:\t{path}\t{TIMES}\t{size}\t0\t0"
    return line.encode("utf-8")


def debugfs_row(inode: int, name: bytes) -> bytes:
    return b"/" + str(inode).encode() + b"/100644/0/0/" + name + b"/4/"


class FakeTools:
    """Stands in for ext4._Tools: answers from tables instead of running tools."""

    def __init__(
        self,
        fls: list[bytes],
        *,
        content: dict[int, bytes] | None = None,
        targets: dict[int, bytes] | None = None,
        debugfs: dict[str, bytes] | None = None,
        fail: str | None = None,
    ) -> None:
        self.image = "image.ext4"
        self.lines = fls
        self.content = content or {}
        self.targets = targets or {}
        self.listings = debugfs or {}
        self.debugfs = "debugfs" if debugfs is not None else None
        self.fail = fail

    def _check(self, tool: str) -> None:
        if tool == self.fail:
            raise ext4._ToolFailedError(f"{tool} failed with exit status 1.")

    def fls(self) -> bytes:
        self._check("fls")
        return b"\n".join(self.lines) + b"\n"

    def istat(self, inode: int) -> bytes:
        self._check("istat")
        return b"inode: " + str(inode).encode() + b"\nsymbolic link to: " + self.targets[inode]

    def hash_content(self, inode: int) -> tuple[int, str]:
        self._check("icat")
        data = self.content[inode]
        return len(data), hashlib.sha256(data).hexdigest()

    def output(self, tool: str, *args: str) -> bytes:
        self._check(tool)
        return self.listings.get(args[1], b"")


Install = Callable[[FakeTools], None]


@pytest.fixture
def install(monkeypatch: pytest.MonkeyPatch) -> Install:
    """Make enumerate_files use a FakeTools instead of the real tools."""

    def use(tools: FakeTools) -> None:
        monkeypatch.setattr(ext4, "_Tools", lambda image, deadline: tools)

    return use


def regular(path: str, inode: int, data: bytes) -> FileEntry:
    return FileEntry(
        path=path,
        inode=inode,
        type=FileType.REGULAR,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        link_target=None,
    )


def superblock(*, magic: bytes = b"\x53\xef", incompat: int = 0x2C2) -> bytes:
    block = bytearray(2048)
    block[1024 + 56 : 1024 + 58] = magic
    block[1024 + 96 : 1024 + 100] = incompat.to_bytes(4, "little")
    return bytes(block)


# --- is_raw_ext4 -------------------------------------------------------------


def test_an_ext4_superblock_is_recognised(tmp_path: Path) -> None:
    image = tmp_path / "image"
    image.write_bytes(superblock())

    assert ext4.is_raw_ext4(image)


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(superblock(magic=b"\x00\x00"), id="no magic"),
        pytest.param(superblock(incompat=0x2), id="ext2 or ext3, no extents"),
        pytest.param(b"\x00" * 1100, id="too short"),
        pytest.param(b"", id="empty"),
    ],
)
def test_anything_else_is_not_raw_ext4(tmp_path: Path, data: bytes) -> None:
    image = tmp_path / "image"
    image.write_bytes(data)

    assert not ext4.is_raw_ext4(image)


def test_a_missing_file_is_not_raw_ext4(tmp_path: Path) -> None:
    assert not ext4.is_raw_ext4(tmp_path / "missing")


# --- parsing tool output -----------------------------------------------------


def test_an_fls_line_is_parsed() -> None:
    entry = ext4.parse_fls_line(fls_line("r", 12, "docs/notes.txt", 49).decode())

    assert entry == ext4.FlsEntry(kind="r", deleted=False, inode=12, path="docs/notes.txt", size=49)


def test_a_deleted_entry_is_marked() -> None:
    entry = ext4.parse_fls_line(fls_line("r", 13, "gone.txt", 4, deleted=True).decode())

    assert entry is not None
    assert entry.deleted


def test_a_name_with_a_tab_keeps_it() -> None:
    path = f"odd{CONTROL_TAB}name.txt"

    entry = ext4.parse_fls_line(fls_line("r", 14, path, 1).decode())

    assert entry is not None
    assert entry.path == path


@pytest.mark.parametrize(
    "line",
    [
        "",
        "r/r 12:\tno fields",
        "r/r twelve:\tname\t" + TIMES + "\t4\t0\t0",
        "r/r 12:\tname\t" + TIMES + "\tfour\t0\t0",
    ],
)
def test_other_lines_are_not_parsed(line: str) -> None:
    assert ext4.parse_fls_line(line) is None


def test_istat_link_target_is_read() -> None:
    output = b"inode: 15\nType: symbolic link\nsymbolic link to: target.txt\nsize: 10\n"

    assert ext4.link_target(output) == b"target.txt"
    assert ext4.link_target(b"inode: 15\n") is None


# --- enumerate_files with fake tools -----------------------------------------


def test_files_and_links_are_listed_in_tree_order(install: Install) -> None:
    install(
        FakeTools(
            [
                fls_line("d", 11, "lost+found", 4096),
                fls_line("r", 13, "z.txt", 3),
                fls_line("d", 14, "docs", 4096),
                fls_line("r", 12, "docs/a.txt", 2),
                fls_line("r", 12, "docs/a-link.txt", 2),
                fls_line("l", 15, "docs/to-z", 5),
            ],
            content={12: b"hi", 13: b"zzz"},
            targets={15: b"../z."},
        )
    )

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert listing.complete
    assert listing.problems == ()
    assert [entry.path for entry in listing.entries] == [
        "docs/a-link.txt",
        "docs/a.txt",
        "docs/to-z",
        "z.txt",
    ]
    assert listing.entries[1] == regular("docs/a.txt", 12, b"hi")
    link = listing.entries[2]
    assert (link.file_type, link.size, link.sha256, link.link_target) == (
        FileType.SYMLINK,
        5,
        None,
        "../z.",
    )


def test_out_of_scope_entries_are_left_out_without_a_gap(install: Install) -> None:
    install(
        FakeTools(
            [
                fls_line("r", 12, "kept.txt", 1),
                fls_line("r", 13, "deleted.txt", 1, deleted=True),
                fls_line("c", 14, "dev/null", 0),
                fls_line("p", 16, "pipe", 0),
                b"V/V 32657:\t$OrphanFiles\t" + TIMES.encode() + b"\t0\t0\t0",
                fls_line("r", 17, "$OrphanFiles/OrphanFile-17", 1),
            ],
            content={12: b"k"},
        )
    )

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert listing.complete
    assert [entry.path for entry in listing.entries] == ["kept.txt"]


def test_a_name_that_is_not_utf8_makes_the_listing_incomplete(install: Install) -> None:
    install(
        FakeTools(
            [
                fls_line("r", 12, "kept.txt", 1),
                b"r/r 13:\tbad-\xff.txt\t" + TIMES.encode() + b"\t1\t0\t0",
            ],
            content={12: b"k", 13: b"b"},
        )
    )

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert not listing.complete
    assert [entry.path for entry in listing.entries] == ["kept.txt"]
    assert listing.problems == ("A name in the image is not valid UTF-8.",)


def test_a_size_that_fls_and_icat_disagree_on_is_left_out(install: Install) -> None:
    install(FakeTools([fls_line("r", 12, "short.txt", 10)], content={12: b"only five"[:5]}))

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert not listing.complete
    assert listing.entries == []
    assert "inode 12" in listing.problems[0]


def test_a_link_target_of_the_wrong_length_is_left_out(install: Install) -> None:
    install(FakeTools([fls_line("l", 15, "link", 9)], targets={15: b"short"}))

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert not listing.complete
    assert listing.entries == []


def test_a_link_target_that_is_not_utf8_is_left_out(install: Install) -> None:
    install(FakeTools([fls_line("l", 15, "link", 2)], targets={15: b"\xff\xfe"}))

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert not listing.complete
    assert listing.problems == ("The link target of inode 15 is not valid UTF-8.",)


def test_a_caret_name_confirmed_by_debugfs_is_kept(install: Install) -> None:
    install(
        FakeTools(
            [fls_line("d", 20, "docs", 4096), fls_line("r", 21, "docs/a^b.txt", 1)],
            content={21: b"c"},
            debugfs={"ls -p <20>": debugfs_row(21, b"a^b.txt")},
        )
    )

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert listing.complete
    assert [entry.path for entry in listing.entries] == ["docs/a^b.txt"]


@pytest.mark.parametrize(
    "debugfs",
    [
        pytest.param({"ls -p <2>": debugfs_row(21, b"a" + bytes([1]) + b"b.txt")}, id="control"),
        pytest.param({}, id="not listed"),
        pytest.param(None, id="no debugfs"),
    ],
)
def test_a_caret_name_debugfs_cannot_confirm_is_left_out(
    install: Install, debugfs: dict[str, bytes] | None
) -> None:
    install(FakeTools([fls_line("r", 21, "a^b.txt", 1)], content={21: b"c"}, debugfs=debugfs))

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert not listing.complete
    assert listing.entries == []
    assert listing.problems == ("The name of inode 21 could not be confirmed.",)


@pytest.mark.parametrize("tool", ["fls", "icat", "istat"])
def test_a_failing_tool_makes_the_listing_incomplete(install: Install, tool: str) -> None:
    install(
        FakeTools(
            [fls_line("r", 12, "a.txt", 1), fls_line("l", 13, "b", 1)],
            content={12: b"a"},
            targets={13: b"a"},
            fail=tool,
        )
    )

    listing = ext4.enumerate_files(Path("image.ext4"), PROFILE)

    assert not listing.complete
    assert listing.problems == (f"{tool} failed with exit status 1.",)


def test_too_many_files_are_refused(install: Install, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ext4, "MAX_ENTRIES", 2)
    install(FakeTools([fls_line("r", n, f"f{n}", 1) for n in range(12, 15)]))

    with pytest.raises(UnsafeInputError):
        ext4.enumerate_files(Path("image.ext4"), PROFILE)


def test_an_unknown_profile_is_refused() -> None:
    with pytest.raises(RecordFormatError):
        ext4.enumerate_files(Path("image.ext4"), "raw-ext4-2")


def test_missing_tools_are_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)

    with pytest.raises(ext4.ToolsMissingError, match="fls, icat, istat"):
        ext4.enumerate_files(Path("image.ext4"), PROFILE)


# --- the real tools on the generated fixtures --------------------------------


def _need(path: Path) -> Path:
    if not path.is_file():
        pytest.skip(f"Build {path.name} first (fixtures/README.md).")
    return path


@pytest.mark.needs_sleuthkit
def test_the_synthetic_image_matches_debugfs() -> None:
    image = _need(SYNTHETIC_IMAGE)
    expected = json.loads(_need(SYNTHETIC_LISTING).read_text(encoding="utf-8"))["entries"]

    listing = ext4.enumerate_files(image, PROFILE)

    assert listing.complete, listing.problems
    found = [
        {
            "inode": entry.inode,
            "kind": "file" if entry.file_type is FileType.REGULAR else "symlink",
            "link_target": entry.link_target,
            "path": entry.path,
            "sha256": entry.sha256,
            "size": entry.size,
        }
        for entry in listing.entries
    ]
    assert sorted(found, key=lambda row: row["path"]) == sorted(
        expected, key=lambda row: row["path"]
    )


@pytest.mark.slow
@pytest.mark.needs_sleuthkit
def test_dfr15_is_listed_in_time_with_a_stable_root() -> None:
    image = _need(DFR15_IMAGE)

    started = time.monotonic()
    listing = ext4.enumerate_files(image, PROFILE)
    elapsed = time.monotonic() - started
    again = ext4.enumerate_files(image, PROFILE)

    assert elapsed <= DFR15_SECONDS
    assert listing.complete, listing.problems
    assert len(listing.entries) == 7
    by_path = {entry.path: entry for entry in listing.entries}
    assert by_path["Canopus-X4.txt"].inode == by_path["Canopus-hard-link-X4.txt"].inode == 12
    assert by_path["Mintaka-symbolic-link-X4.txt"].link_target == "Mintaka-X4.txt"
    assert by_path["Lyra-sym-linkToDir-X4"].link_target == "Lyra-dir-X4"
    assert ext4.root(listing.entries) == ext4.root(again.entries) == DFR15_ROOT
