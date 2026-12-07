"""Tests for the fixture scripts in fixtures/: synthetic files, ext4 image, debugfs and DFR-15.

The scripts use only the standard library and import each other as plain
modules, so the tests put fixtures/ on the import path. Building the ext4
image needs Linux, e2fsprogs and a tmpfs /dev/shm; that test is skipped
elsewhere.

Owner: Adel Alrashdi (@adel14saad), task ADL-6
Design: fixtures/README.md, docs/testing.md (Fixtures)
"""

import bz2
import importlib
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

FIXTURES_DIR = Path(__file__).resolve().parents[3] / "fixtures"
sys.path.insert(0, str(FIXTURES_DIR))
common: ModuleType = importlib.import_module("fixture_common")
synthetic: ModuleType = importlib.import_module("synthetic")
listing: ModuleType = importlib.import_module("debugfs_listing")
dfr15: ModuleType = importlib.import_module("dfr15")
ext4_image: ModuleType = importlib.import_module("ext4_image")


# ---------------------------------------------------------------------------
# Synthetic files
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 31, 32, 33, 4096 * 32 - 1, 4096 * 32 + 5])
def test_synthetic_chunks_give_exactly_the_size(size: int) -> None:
    chunks = list(synthetic.synthetic_chunks("x.bin", size))

    assert sum(len(chunk) for chunk in chunks) == size
    assert b"".join(chunks) == synthetic.synthetic_bytes("x.bin", size)


def test_synthetic_bytes_depend_on_the_name() -> None:
    assert synthetic.synthetic_bytes("a.bin", 64) == synthetic.synthetic_bytes("a.bin", 64)
    assert synthetic.synthetic_bytes("a.bin", 64) != synthetic.synthetic_bytes("b.bin", 64)
    # A shorter file is a prefix of a longer one with the same name.
    assert synthetic.synthetic_bytes("a.bin", 100).startswith(
        synthetic.synthetic_bytes("a.bin", 40)
    )


def test_the_1kib_file_matches_its_recorded_hash() -> None:
    size, expected = synthetic.RECORDED["synthetic-1kib.bin"]
    data = synthetic.synthetic_bytes("synthetic-1kib.bin", size)

    assert common.sha256_chunks([data]) == expected


@pytest.mark.slow
@pytest.mark.parametrize("name", ["synthetic-8mib.bin", "synthetic-128mib.bin"])
def test_the_large_files_match_their_recorded_hashes(name: str) -> None:
    size, expected = synthetic.RECORDED[name]

    assert common.sha256_chunks(synthetic.synthetic_chunks(name, size)) == expected


def test_generate_and_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = synthetic.synthetic_bytes("small.bin", 100)
    monkeypatch.setattr(synthetic, "RECORDED", {"small.bin": (100, common.sha256_chunks([data]))})

    assert synthetic.check(tmp_path) == [
        "small.bin is missing. Run: python fixtures/synthetic.py generate"
    ]
    synthetic.generate(tmp_path)
    assert (tmp_path / "small.bin").read_bytes() == data
    assert synthetic.check(tmp_path) == []

    (tmp_path / "small.bin").write_bytes(data[:-1])
    assert synthetic.check(tmp_path) == ["small.bin is 99 bytes, not 100."]
    (tmp_path / "small.bin").write_bytes(bytes(100))
    assert synthetic.check(tmp_path) == ["small.bin does not match its recorded SHA-256."]


def test_generate_refuses_a_file_that_differs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(synthetic, "RECORDED", {"small.bin": (10, "0" * 64)})

    with pytest.raises(common.FixtureError, match=r"small.bin has SHA-256"):
        synthetic.generate(tmp_path)


# ---------------------------------------------------------------------------
# debugfs listing
# ---------------------------------------------------------------------------

LS_OUTPUT = (
    b"/2/040755/0/0/.//\n"
    b"/2/040755/0/0/..//\n"
    b"/11/040700/0/0/lost+found//\n"
    b"/12/0100644/0/0/case notes.txt/21/\n"
    b"/13/0120777/0/0/readme-link/13/\n"
)


def test_parse_ls_reads_each_entry() -> None:
    entries = listing.parse_ls(LS_OUTPUT)

    assert [entry.name for entry in entries] == [
        b".",
        b"..",
        b"lost+found",
        b"case notes.txt",
        b"readme-link",
    ]
    assert entries[3] == listing.DirEntry(12, 0o100644, b"case notes.txt", 21)
    assert entries[2].size == 0


@pytest.mark.parametrize("line", [b"/12/0100644/0/0/name/21", b"not a listing", b"/1/2/3/"])
def test_parse_ls_refuses_a_line_it_cannot_read(line: bytes) -> None:
    with pytest.raises(common.FixtureError, match="cannot read"):
        listing.parse_ls(line)


def test_link_target_reads_a_fast_link() -> None:
    stat = b'Inode: 13   Type: symlink\nFast link dest: "../readme.txt"\n'

    assert listing.link_target(stat) == b"../readme.txt"
    assert listing.link_target(b"Inode: 13   Type: symlink\n") is None


def row(path: str, inode: int, sha256: str | None = "a" * 64) -> dict[str, object]:
    kind = "file" if sha256 else "symlink"
    return {
        "path": path,
        "kind": kind,
        "size": 3,
        "sha256": sha256,
        "link_target": None if sha256 else "x",
        "inode": inode,
    }


def test_compare_ignores_inode_numbers_but_not_hard_links() -> None:
    reference = [row("a", 100), row("b", 100), row("c", 101)]
    same = [row("a", 12), row("b", 12), row("c", 13)]
    split = [row("a", 12), row("b", 14), row("c", 13)]

    assert listing.compare(reference, same) == []
    assert listing.compare(reference, split) == [
        "The paths that share an inode differ from the reference."
    ]


def test_compare_names_every_difference() -> None:
    reference = [row("a", 1), row("gone", 2), row("link", 3, None)]
    listed = [row("a", 1, "b" * 64), row("extra", 2), row("link", 3, None)]

    assert listing.compare(reference, listed) == [
        "Missing from the image: gone",
        "Not in the reference: extra",
        f"a: sha256 is {'b' * 64!r}, expected {'a' * 64!r}",
    ]


# ---------------------------------------------------------------------------
# DFR-15 partition
# ---------------------------------------------------------------------------


def test_partition_offset() -> None:
    start = dfr15.PARTITION_START * dfr15.SECTOR_BYTES

    assert dfr15.partition_offset(dfr15.PARTITION_BYTES) == 0
    assert dfr15.partition_offset(start + dfr15.PARTITION_BYTES) == start
    with pytest.raises(common.FixtureError, match="too small"):
        dfr15.partition_offset(start + dfr15.PARTITION_BYTES - 1)


def test_extract_keeps_a_matching_partition(tmp_path: Path) -> None:
    disk = tmp_path / "disk.dd"
    partition = synthetic.synthetic_bytes("partition", 3000)
    disk.write_bytes(b"\x00" * 1024 + partition + b"\xff" * 512)
    output = tmp_path / "out" / "part.dd"

    sha256 = dfr15.extract(
        disk,
        output,
        expected=common.sha256_chunks([partition]),
        length=len(partition),
        offset=1024,
    )

    assert sha256 == common.sha256_chunks([partition])
    assert output.read_bytes() == partition
    assert sorted(path.name for path in output.parent.iterdir()) == ["part.dd"]


def test_extract_leaves_nothing_when_the_hash_differs(tmp_path: Path) -> None:
    disk = tmp_path / "disk.dd"
    disk.write_bytes(bytes(4096))
    output = tmp_path / "out" / "part.dd"

    with pytest.raises(common.FixtureError, match="Download the image again"):
        dfr15.extract(disk, output, expected="0" * 64, length=2048, offset=0)

    assert list(output.parent.iterdir()) == []


def test_extract_refuses_a_short_read(tmp_path: Path) -> None:
    disk = tmp_path / "disk.dd"
    disk.write_bytes(bytes(100))
    output = tmp_path / "part.dd"

    with pytest.raises(common.FixtureError, match="Only 50 of 2048 bytes"):
        dfr15.extract(disk, output, expected="0" * 64, length=2048, offset=50)

    assert not output.exists()


# ---------------------------------------------------------------------------
# ext4 image
# ---------------------------------------------------------------------------


def test_the_source_folder_covers_the_profile_cases() -> None:
    files = ext4_image.SOURCE_FILES

    assert files["empty.txt"] == b""
    assert files["data/sample-1k.bin"] == files["data/archive/copy-of-sample-1k.bin"]
    assert set(ext4_image.SOURCE_HARD_LINKS.values()) <= set(files)
    assert any(" " in path for path in files)
    assert any(not path.isascii() for path in files)
    # Every name and target is valid UTF-8, so coverage stays complete.
    for text in [*files, *ext4_image.SOURCE_SYMLINKS, *ext4_image.SOURCE_SYMLINKS.values()]:
        text.encode("utf-8")


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_source_rows_hash_files_and_read_links(tmp_path: Path) -> None:
    folder = tmp_path / "source"
    ext4_image.make_source(folder)

    rows = {row["path"]: row for row in ext4_image.source_rows(folder)}

    assert len(rows) == (
        len(ext4_image.SOURCE_FILES)
        + len(ext4_image.SOURCE_HARD_LINKS)
        + len(ext4_image.SOURCE_SYMLINKS)
    )
    assert rows["empty.txt"]["sha256"] == common.sha256_chunks([b""])
    assert rows["links/readme-link"] == {
        "path": "links/readme-link",
        "kind": "symlink",
        "size": len("../readme.txt"),
        "sha256": None,
        "link_target": "../readme.txt",
        "inode": rows["links/readme-link"]["inode"],
    }
    hard = rows["docs/notes/interview-hardlink.txt"]
    assert hard["inode"] == rows["docs/notes/interview.txt"]["inode"]
    assert (folder / "readme.txt").stat().st_mtime == ext4_image.EPOCH


def _can_build_ext4() -> bool:
    if sys.platform != "linux" or not (shutil.which("mkfs.ext4") and shutil.which("debugfs")):
        return False
    try:
        ext4_image.tmpfs_folder()
    except common.FixtureError:
        return False
    return True


@pytest.mark.skipif(not _can_build_ext4(), reason="needs Linux, e2fsprogs and tmpfs /dev/shm")
def test_the_image_builds_and_debugfs_agrees(tmp_path: Path) -> None:
    first = ext4_image.build(tmp_path / "first")
    second = ext4_image.build(tmp_path / "second")

    assert first["sha256"] == second["sha256"]
    assert first["size"] == 8 * 1024 * 1024
    recorded = ext4_image.RECORDED_IMAGES.get(first["e2fsprogs"])
    if recorded is not None:
        assert first["sha256"] == recorded
    assert listing.main([str(tmp_path / "first" / ext4_image.IMAGE_NAME)]) == 0


def test_extract_reads_a_bz2_download(tmp_path: Path) -> None:
    partition = synthetic.synthetic_bytes("partition", 3000)
    disk = tmp_path / "disk.dd.bz2"
    disk.write_bytes(bz2.compress(b"\x00" * 1024 + partition + b"\xff" * 512))
    output = tmp_path / "part.dd"

    dfr15.extract(
        disk, output, expected=common.sha256_chunks([partition]), length=3000, offset=1024
    )

    assert output.read_bytes() == partition
