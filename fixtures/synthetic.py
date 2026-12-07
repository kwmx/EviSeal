"""Generate the synthetic test files (1 KiB, 8 MiB, 128 MiB) and check their hashes.

Usage:
    python fixtures/synthetic.py generate   write the files to fixtures/generated/synthetic/
    python fixtures/synthetic.py check      check files already there against RECORDED

Each file's bytes come from SHA-256 in counter mode over a fixed seed and the
file's name, so every machine and Python version produces the same bytes
without a random number library. The SHA-256 of each file is recorded below;
``generate`` refuses to finish if a file comes out different.

Owner: Adel Alrashdi (@adel14saad), task ADL-6
Design: fixtures/README.md (Inputs used in the pilot), docs/testing.md (Fixtures)
"""

import argparse
import hashlib
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Final

from fixture_common import GENERATED_DIR, FixtureError, sha256_file

SEED: Final = b"eviseal-adl6-fixtures-v1"
KIB: Final = 1024
MIB: Final = 1024 * KIB

# Name, size in bytes and the SHA-256 every build must give.
RECORDED: Final[dict[str, tuple[int, str]]] = {
    "synthetic-1kib.bin": (
        KIB,
        "0f039fcfa42688d11f781dce7562388d79d0fd73188796822f5de331918638b8",
    ),
    "synthetic-8mib.bin": (
        8 * MIB,
        "c1ea68387d3d74035074c5c97cfc1c462e8b629d6f42f13fe7aa35c6a3ad42cf",
    ),
    "synthetic-128mib.bin": (
        128 * MIB,
        "265dc46f4a73460d06227bee5541c176adc5f2da4d22ffffc4ea287eb7aae0f3",
    ),
}

SYNTHETIC_DIR: Final = GENERATED_DIR / "synthetic"
# Blocks per write, so a 128 MiB file never sits in memory whole.
_BLOCKS_PER_CHUNK: Final = 4096


def synthetic_chunks(name: str, size: int) -> Iterator[bytes]:
    """Yield the ``size`` bytes of the synthetic file ``name``.

    Block ``i`` is SHA-256(seed, name, i), so the bytes depend only on the
    name and the position.
    """
    prefix = SEED + b"\x00" + name.encode("utf-8") + b"\x00"
    block = hashlib.sha256().digest_size
    count = -(-size // block)
    left = size
    for start in range(0, count, _BLOCKS_PER_CHUNK):
        stop = min(start + _BLOCKS_PER_CHUNK, count)
        chunk = b"".join(
            hashlib.sha256(prefix + index.to_bytes(8, "big")).digest()
            for index in range(start, stop)
        )
        piece = chunk[:left]
        left -= len(piece)
        yield piece


def synthetic_bytes(name: str, size: int) -> bytes:
    """Return a whole synthetic file. Use only for small files."""
    return b"".join(synthetic_chunks(name, size))


def write_synthetic(path: Path, name: str, size: int) -> str:
    """Write the synthetic file ``name`` at ``path`` and return its SHA-256."""
    digest = hashlib.sha256()
    with path.open("wb") as stream:
        for chunk in synthetic_chunks(name, size):
            digest.update(chunk)
            stream.write(chunk)
    return digest.hexdigest()


def generate(folder: Path = SYNTHETIC_DIR) -> dict[str, str]:
    """Write every recorded file into ``folder`` and check each against RECORDED.

    Raises:
        FixtureError: If a file's SHA-256 differs from the recorded value.
    """
    folder.mkdir(parents=True, exist_ok=True)
    made: dict[str, str] = {}
    for name, (size, expected) in RECORDED.items():
        made[name] = write_synthetic(folder / name, name, size)
        if made[name] != expected:
            raise FixtureError(f"{name} has SHA-256 {made[name]}, but {expected} is recorded.")
    return made


def check(folder: Path = SYNTHETIC_DIR) -> list[str]:
    """Return a problem for each recorded file that is missing or differs."""
    problems: list[str] = []
    for name, (size, expected) in RECORDED.items():
        path = folder / name
        if not path.is_file():
            problems.append(f"{name} is missing. Run: python fixtures/synthetic.py generate")
        elif path.stat().st_size != size:
            problems.append(f"{name} is {path.stat().st_size} bytes, not {size}.")
        elif sha256_file(path) != expected:
            problems.append(f"{name} does not match its recorded SHA-256.")
    return problems


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["generate", "check"])
    args = parser.parse_args(argv)
    if args.command == "generate":
        try:
            made = generate()
        except FixtureError as exc:
            print(exc, file=sys.stderr)
            return 1
        for name, sha256 in made.items():
            print(f"{sha256}  {name}")
        return 0
    problems = check()
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print(f"All {len(RECORDED)} synthetic files match their recorded SHA-256.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
