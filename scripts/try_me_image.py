"""Build try-me.ext4, a small raw ext4 image to upload by hand in the pilot demo.

It runs inside the backend container, which has e2fsprogs (scripts/demo_setup.py
starts it with `docker run`), and writes two files to the folder it is given:

    try-me.ext4           a 16 MiB raw ext4 filesystem with no partition table
    try-me.expected.txt   the rows the raw-ext4-1 profile should list for it

The image holds what an analyst might seize from a laptop folder, and a few
cases the profile has rules for: nested folders, a name with spaces and one in
Arabic, two paths with the same bytes, a hard link, a symbolic link, a dangling
one, an empty file and a hidden one. One file is deleted after the image is
built, so it is in the image's unallocated space but not in the listing.
Compare the expected rows with what eviSeal lists after upload
(scripts/show_inventory.py).

Test data only: every file is made up here.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/records.md (The raw-ext4-1 profile), docs/setup.md (a demo in one step)
"""

import argparse
import hashlib
import io
import os
import random
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final

IMAGE_NAME: Final = "try-me.ext4"
EXPECTED_NAME: Final = "try-me.expected.txt"
IMAGE_SIZE: Final = "16M"
# Built into the image, then removed with debugfs: deleted entries are out of scope.
DELETED: Final = "Documents/deleted-draft.txt"
# A fixed seed, so the made-up photo has the same bytes in every build.
PHOTO_SEED: Final = 2026


def photo_bytes() -> bytes:
    """A made-up JPEG-looking file: the JPEG start marker, then fixed random bytes."""
    rng = random.Random(PHOTO_SEED)  # noqa: S311 - test data, not security
    return b"\xff\xd8\xff\xe0" + rng.randbytes(200_000) + b"\xff\xd9"


def tools_zip() -> bytes:
    """A small ZIP of made-up tool notes."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("tools/README.txt", date_time=(2026, 12, 1, 9, 0, 0))
        archive.writestr(info, "Portable tools copied for the investigation.\n")
    return buffer.getvalue()


# Regular files: path inside the image, then content.
FILES: Final[tuple[tuple[str, bytes], ...]] = (
    ("Documents/case-notes.txt", b"Interview with the site manager, 1 December 2026.\n"),
    ("Documents/Reports/summary 2026-12-01.txt", b"Summary: two laptops seized, both sealed.\n"),
    ("Documents/Reports/تقرير-أولي.txt", "تقرير أولي\n".encode()),
    ("Photos/IMG_0001.jpg", photo_bytes()),
    ("Photos/IMG_0001 (copy).jpg", photo_bytes()),
    ("Downloads/tools.zip", tools_zip()),
    ("home/analyst/.bash_history", b"ls -la\nsha256sum evidence.dd\n"),
    ("empty.log", b""),
    (DELETED, b"Draft that the suspect deleted.\n"),
)
# Hard links: new path, then the existing file it shares an inode with.
HARD_LINKS: Final = (("Documents/case-notes (link).txt", "Documents/case-notes.txt"),)
# Symbolic links: path, then target. The second target does not exist.
SYMLINKS: Final = (
    ("latest-report", "Documents/Reports/summary 2026-12-01.txt"),
    ("old-shortcut", "Documents/missing.txt"),
)


def write_source(folder: Path) -> None:
    """Write every file, hard link and symbolic link under ``folder``."""
    for relative, data in FILES:
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for relative, existing in HARD_LINKS:
        (folder / relative).hardlink_to(folder / existing)
    for relative, target in SYMLINKS:
        (folder / relative).symlink_to(target)


def expected_rows() -> list[tuple[str, int, str, str, str]]:
    """The rows raw-ext4-1 should list: type, size, SHA-256 or "-", path, link target.

    Sorted by the UTF-8 bytes of the path, as inventories are. The deleted file
    and the folders themselves are not rows.
    """
    contents = dict(FILES)
    files = [(path, data) for path, data in FILES if path != DELETED]
    files += [(path, contents[existing]) for path, existing in HARD_LINKS]
    rows = [
        ("regular", len(data), hashlib.sha256(data).hexdigest(), path, "") for path, data in files
    ]
    rows += [("symlink", len(target.encode()), "-", path, target) for path, target in SYMLINKS]
    return sorted(rows, key=lambda row: row[3].encode())


def expected_text() -> str:
    """try-me.expected.txt: the expected rows as a plain table."""
    lines = [
        "Rows the raw-ext4-1 profile should list for try-me.ext4, sorted by path.",
        f"Not listed: folders, and {DELETED}, which was deleted after the image was built.",
        "",
        f"{'TYPE':<8} {'SIZE':>7}  {'SHA-256':<16}  PATH",
    ]
    for kind, size, digest, path, target in expected_rows():
        shown = path + (f" -> {target}" if target else "")
        lines.append(f"{kind:<8} {size:>7}  {digest[:16]:<16}  {shown}")
    return "\n".join(lines) + "\n"


def run(command: Sequence[str]) -> None:
    """Run one e2fsprogs command; stop with its message if it fails."""
    tool = shutil.which(command[0])
    if tool is None:
        sys.exit(f"{command[0]} is not installed; run this inside the backend image.")
    result = subprocess.run(  # noqa: S603 - fixed tools and arguments
        [tool, *command[1:]], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        sys.exit(f"{command[0]} failed: {result.stderr.strip() or result.stdout.strip()}")


def build(out: Path) -> Path:
    """Build try-me.ext4 and its expected listing in ``out``; return the image path."""
    out.mkdir(parents=True, exist_ok=True)
    image = out / IMAGE_NAME
    partial = out / (IMAGE_NAME + ".partial")
    partial.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "source"
        write_source(source)
        run(["mkfs.ext4", "-q", "-F", "-L", "try-me", "-d", str(source), str(partial), IMAGE_SIZE])
    run(["debugfs", "-w", "-R", f"rm {DELETED}", str(partial)])
    partial.replace(image)
    (out / EXPECTED_NAME).write_text(expected_text(), encoding="utf-8")
    return image


def main(argv: Sequence[str] | None = None) -> int:
    """Build the image in the folder given; optionally give the files to a host user."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("out", type=Path, help="folder to write the image and listing to")
    parser.add_argument("--owner", help="UID:GID to give the files to, when run as root")
    options = parser.parse_args(argv)
    image = build(options.out)
    if options.owner:
        uid, gid = (int(part) for part in options.owner.split(":"))
        for path in (image, options.out / EXPECTED_NAME):
            os.chown(path, uid, gid)
    print(f"Built {image.name} and {EXPECTED_NAME}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
