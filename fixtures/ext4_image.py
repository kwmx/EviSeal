"""Build the 8 MiB raw ext4 fixture image with ``mkfs.ext4 -d`` from files hashed first.

Usage (Linux only, with e2fsprogs; see fixtures/README.md for Docker and WSL):
    python fixtures/ext4_image.py

Steps, writing to fixtures/generated/ext4/ unless --out says otherwise:
    1. Write the source folder (SOURCE_FILES) in a fresh folder on tmpfs
       (/dev/shm) and set every time stamp to EPOCH. mkfs.ext4 -d adds files
       in the order the folder lists them. On ext4 or NTFS that order depends
       on the host disk, but tmpfs lists entries newest first, so the order
       depends only on the order this script writes them in.
    2. Hash every file and link and write source.json, the reference rows.
    3. Build synthetic-8mib.ext4 with mkfs.ext4 -d, using fixtures/mke2fs.conf,
       a fixed UUID and hash seed, and E2FSPROGS_FAKE_TIME.
    4. Set the owner and every time stamp of each inode in the image to fixed
       values with debugfs -w, and clear the superblock's count of kilobytes
       written, which depends on the host disk. mkfs.ext4 before 1.47.1 copies each source
       file's change time, which cannot be set from outside, so without this
       step no two builds would match.
    5. List the image with debugfs and stop if it differs from source.json.
    6. Write ext4-image.json with the image's SHA-256 and the e2fsprogs version.

The source folder covers the cases the raw-ext4-1 profile names: nested
folders, an empty file, a name with spaces and one in Arabic, two paths with
the same bytes (I3), a hard link (I4) and symbolic links, one of them
dangling. Every name and link target is valid UTF-8, so coverage is complete.

Owner: Adel Alrashdi (@adel14saad), task ADL-6
Design: docs/records.md (The raw-ext4-1 profile), A3 section 5.6, fixtures/README.md
"""

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Final

from debugfs_listing import Debugfs, compare, list_image
from fixture_common import (
    FIXTURES_DIR,
    GENERATED_DIR,
    FixtureError,
    e2fsprogs_version,
    run_tool,
    sha256_file,
    tool,
    write_json,
)
from synthetic import KIB, MIB, synthetic_bytes

EXT4_DIR: Final = GENERATED_DIR / "ext4"
# The source folder is staged here; mkdtemp gives each build its own private folder.
TMPFS: Final = Path("/dev/shm")  # noqa: S108
IMAGE_NAME: Final = "synthetic-8mib.ext4"
IMAGE_SIZE: Final = "8M"

# 2025-12-06 00:00:00 UTC, for every time stamp in the source folder and image.
EPOCH: Final = 1_764_979_200
EPOCH_DEBUGFS: Final = "20251206000000"
VOLUME_UUID: Final = "6f1d1e8a-5e1a-4d6e-8a6b-ad1600000001"
HASH_SEED: Final = "6f1d1e8a-5e1a-4d6e-8a6b-ad1600000002"
LABEL: Final = "eviseal-fixture"

_ARABIC_REPORT: Final = "".join(map(chr, (0x062A, 0x0642, 0x0631, 0x064A, 0x0631)))
_SAMPLE_1K: Final = synthetic_bytes("ext4/sample-1k.bin", KIB)

# Regular files: path and content.
SOURCE_FILES: Final[dict[str, bytes]] = {
    "readme.txt": b"Synthetic eviSeal test image. No real case data.\n",
    "empty.txt": b"",
    "docs/case notes.txt": b"A name with a space.\n",
    f"docs/{_ARABIC_REPORT}.txt": b"A name in Arabic.\n",
    "docs/notes/interview.txt": b"Synthetic interview notes for the ADL-6 fixture.\n",
    "data/sample-1k.bin": _SAMPLE_1K,
    "data/sample-2m.bin": synthetic_bytes("ext4/sample-2m.bin", 2 * MIB),
    # Same bytes as data/sample-1k.bin at another path (I3).
    "data/archive/copy-of-sample-1k.bin": _SAMPLE_1K,
}
# Hard links: new path and the existing path it shares an inode with (I4).
SOURCE_HARD_LINKS: Final[dict[str, str]] = {
    "docs/notes/interview-hardlink.txt": "docs/notes/interview.txt",
}
# Symbolic links: path and target text. The last one points at nothing.
SOURCE_SYMLINKS: Final[dict[str, str]] = {
    "links/readme-link": "../readme.txt",
    "links/sample-link": "../data/sample-1k.bin",
    "links/dangling-link": "../no-such-file.txt",
}

# Image SHA-256 by e2fsprogs version, for builds that have been repeated.
# A version not listed here still builds; add its hash once two builds agree.
RECORDED_IMAGES: Final[dict[str, str]] = {
    # Ubuntu 24.04 under WSL, built into /tmp and into a folder on the Windows disk.
    "mke2fs 1.47.0 (5-Feb-2023)": (
        "1094d8aba720a8fb6a0f735744474b232aa1137ec8c70eb3762541c43d1278fd"
    ),
}


def make_source(folder: Path) -> None:
    """Write the source folder from scratch, with every time stamp set to EPOCH."""
    if folder.exists():
        shutil.rmtree(folder)
    for relative, content in SOURCE_FILES.items():
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o644)
    for relative, existing in SOURCE_HARD_LINKS.items():
        os.link(folder / existing, folder / relative)
    for relative, target in SOURCE_SYMLINKS.items():
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target)
    for path in [folder, *folder.rglob("*")]:
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o755)
        os.utime(path, ns=(EPOCH * 10**9, EPOCH * 10**9), follow_symlinks=False)


def source_rows(folder: Path) -> list[dict[str, object]]:
    """Hash every file and link in ``folder`` into rows like debugfs_listing.Entry."""
    rows: list[dict[str, object]] = []
    for path in folder.rglob("*"):
        relative = path.relative_to(folder).as_posix()
        status = path.lstat()
        if path.is_symlink():
            target = path.readlink().as_posix()
            rows.append(
                {
                    "path": relative,
                    "kind": "symlink",
                    "size": len(target.encode("utf-8")),
                    "sha256": None,
                    "link_target": target,
                    "inode": status.st_ino,
                }
            )
        elif path.is_file():
            rows.append(
                {
                    "path": relative,
                    "kind": "file",
                    "size": status.st_size,
                    "sha256": sha256_file(path),
                    "link_target": None,
                    "inode": status.st_ino,
                }
            )
    return sorted(rows, key=lambda row: str(row["path"]).encode("utf-8"))


def tmpfs_folder() -> Path:
    """Return /dev/shm if it is a tmpfs mount, or stop.

    Raises:
        FixtureError: If /dev/shm is missing or not tmpfs.
    """
    mounts = Path("/proc/mounts")
    if mounts.is_file():
        for line in mounts.read_text(encoding="utf-8").splitlines():
            fields = line.split()
            if len(fields) > 2 and fields[1] == TMPFS.as_posix() and fields[2] == "tmpfs":
                return TMPFS
    raise FixtureError(f"{TMPFS} is not a tmpfs mount, so the file order would not be fixed.")


def mkfs_args(source: Path, image: Path) -> list[str]:
    """Return the mkfs.ext4 command line, fixed apart from the two paths."""
    options = f"hash_seed={HASH_SEED},root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0"
    return [
        tool("mkfs.ext4"),
        "-q",
        "-F",
        "-t",
        "ext4",
        "-L",
        LABEL,
        "-U",
        VOLUME_UUID,
        "-m",
        "0",
        "-E",
        options,
        "-d",
        str(source),
        str(image),
        IMAGE_SIZE,
    ]


def fixed_env() -> dict[str, str]:
    """Return the settings that make mkfs.ext4 and debugfs repeatable."""
    return {
        "MKE2FS_CONFIG": str(FIXTURES_DIR / "mke2fs.conf"),
        "E2FSPROGS_FAKE_TIME": str(EPOCH),
        "SOURCE_DATE_EPOCH": str(EPOCH),
    }


def pin_inodes(image: Path, commands: Path) -> None:
    """Set the owner and time stamps of every inode, and clear the write counter."""
    debugfs = Debugfs(image)
    inodes = sorted({2, *(entry.inode for _path, entry in debugfs.entries())})
    lines = []
    for inode in inodes:
        lines += [f"sif <{inode}> {field} 0" for field in ("uid", "gid")]
        lines += [
            f"sif <{inode}> {field} {EPOCH_DEBUGFS}"
            for field in ("atime", "ctime", "mtime", "crtime")
        ]
    # The superblock counts the kilobytes ever written, which depends on how
    # much mkfs had to zero on the host disk.
    lines.append("ssv kbytes_written 0")
    commands.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    run_tool([debugfs.debugfs, "-w", "-f", str(commands), str(image)], env=fixed_env())


def build(folder: Path = EXT4_DIR) -> dict[str, object]:
    """Build the image in ``folder`` and return what ext4-image.json records.

    Raises:
        FixtureError: If a tool is missing or fails, debugfs disagrees with the
            source rows, or the image differs from the hash recorded for this
            e2fsprogs version.
    """
    if sys.platform != "linux":
        raise FixtureError("Build the image on Linux: in the backend Docker image or WSL.")
    image = folder / IMAGE_NAME
    folder.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="eviseal-ext4-", dir=tmpfs_folder()))
    try:
        source = staging / "source"
        make_source(source)
        rows = source_rows(source)
        write_json(folder / "source.json", {"epoch": EPOCH, "entries": rows})
        image.unlink(missing_ok=True)
        run_tool(mkfs_args(source, image), env=fixed_env())
    finally:
        shutil.rmtree(staging)
    pin_inodes(image, folder / "pin-inodes.debugfs")

    listed = list_image(image)
    problems = compare(rows, listed)
    if problems:
        raise FixtureError("debugfs disagrees with the source files:\n" + "\n".join(problems))
    write_json(folder / "debugfs.json", {"image": IMAGE_NAME, "entries": listed})

    version = e2fsprogs_version()
    sha256 = sha256_file(image)
    record: dict[str, object] = {
        "image": IMAGE_NAME,
        "size": image.stat().st_size,
        "sha256": sha256,
        "e2fsprogs": version,
        "mkfs_args": ["mkfs.ext4", *mkfs_args(Path("source"), Path(IMAGE_NAME))[1:]],
        "epoch": EPOCH,
        "files_and_links": len(rows),
    }
    write_json(folder / "ext4-image.json", record)
    expected = RECORDED_IMAGES.get(version)
    if expected is not None and sha256 != expected:
        raise FixtureError(
            f"{IMAGE_NAME} has SHA-256 {sha256}, but {expected} is recorded for {version}."
        )
    return record


def main(argv: list[str] | None = None) -> int:
    """Build the image and print its SHA-256, or say why it failed."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out", type=Path, default=EXT4_DIR, help=f"output folder (default {EXT4_DIR})"
    )
    args = parser.parse_args(argv)
    try:
        record = build(args.out)
    except FixtureError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"{record['sha256']}  {IMAGE_NAME}")
    print(
        f"Built with {record['e2fsprogs']}; debugfs agrees with all "
        f"{record['files_and_links']} source files and links."
    )
    if record["e2fsprogs"] not in RECORDED_IMAGES:
        print("No image hash is recorded for this e2fsprogs version yet.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
