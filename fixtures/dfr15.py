"""Extract the NIST CFReDS DFR-15 EXT partition and check its SHA-256.

Usage:
    python fixtures/dfr15.py DOWNLOADED_IMAGE

DOWNLOADED_IMAGE is dfr-15-ext.dd.bz2 as NIST serves it (DOWNLOAD_URL), the
same image decompressed, or a copy of the partition alone. A .bz2 file is
read as a stream, so the 1 GiB disk image never has to be written out.
The script copies sectors PARTITION_START to PARTITION_START + PARTITION_SECTORS
into fixtures/generated/dfr-15-ext.dd and keeps the copy only if its SHA-256
equals PARTITION_SHA256 (A3 section 3). Works on Windows, macOS and Linux.

Owner: Adel Alrashdi (@adel14saad), task ADL-6
Design: fixtures/README.md (Inputs used in the pilot), A3 section 3
"""

import argparse
import bz2
import hashlib
import io
import sys
from pathlib import Path
from typing import Final

from fixture_common import GENERATED_DIR, FixtureError, read_chunks

SECTOR_BYTES: Final = 512
PARTITION_START: Final = 1_302_472
PARTITION_SECTORS: Final = 651_236
PARTITION_BYTES: Final = PARTITION_SECTORS * SECTOR_BYTES
PARTITION_SHA256: Final = "ca7cfcffcbba74771c8a484d8bd6f920ad37e301692b060ac9ebae8bc7152e37"
OUTPUT: Final = GENERATED_DIR / "dfr-15-ext.dd"
DOWNLOAD_URL: Final = "https://cfreds-archive.nist.gov/dfr-images/dfr-15-ext.dd.bz2"


def partition_offset(source_size: int) -> int:
    """Return where the partition starts in a file of ``source_size`` bytes.

    A file exactly the partition's size is taken to be the partition alone.

    Raises:
        FixtureError: If the file is too small to hold the partition.
    """
    if source_size == PARTITION_BYTES:
        return 0
    offset = PARTITION_START * SECTOR_BYTES
    if source_size < offset + PARTITION_BYTES:
        raise FixtureError(
            f"The file is {source_size} bytes, too small for the DFR-15 EXT partition. "
            "Check that it is the decompressed EXT image."
        )
    return offset


def extract(
    source: Path,
    output: Path = OUTPUT,
    *,
    expected: str = PARTITION_SHA256,
    length: int = PARTITION_BYTES,
    offset: int | None = None,
) -> str:
    """Copy the partition out of ``source`` into ``output`` and return its SHA-256.

    The copy is written next to ``output`` under a temporary name and renamed
    only once its SHA-256 matches, so a wrong download never leaves a file
    that looks right. An existing ``output`` is replaced.

    Raises:
        FixtureError: If the file is too small or the partition's SHA-256 differs.
    """
    compressed = source.suffix == ".bz2"
    if offset is not None:
        start = offset
    elif compressed:
        # The decompressed size is unknown until the end; a short image fails the read.
        start = PARTITION_START * SECTOR_BYTES
    else:
        start = partition_offset(source.stat().st_size)
    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(output.name + ".partial")
    digest = hashlib.sha256()
    written = 0
    try:
        with _open_source(source, compressed) as reader, partial.open("wb") as writer:
            reader.seek(start)
            for chunk in read_chunks(reader, length):
                digest.update(chunk)
                writer.write(chunk)
                written += len(chunk)
        if written != length:
            raise FixtureError(f"Only {written} of {length} bytes could be read.")
        sha256 = digest.hexdigest()
        if sha256 != expected:
            raise FixtureError(
                f"The partition's SHA-256 is {sha256}, not {expected}. "
                "Download the image again and check that it is DFR-15 EXT."
            )
        partial.replace(output)
    finally:
        partial.unlink(missing_ok=True)
    return sha256


def _open_source(source: Path, compressed: bool) -> io.BufferedIOBase:
    """Open the image, decompressing it on the fly if it is a .bz2 file."""
    if compressed:
        return bz2.open(source, "rb")
    return source.open("rb")


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "image", type=Path, help="dfr-15-ext.dd.bz2 from NIST, or that image decompressed"
    )
    args = parser.parse_args(argv)
    try:
        sha256 = extract(args.image)
    except (FixtureError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"{sha256}  {OUTPUT.name}")
    print("The DFR-15 EXT partition matches its recorded SHA-256.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
