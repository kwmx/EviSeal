"""Helpers shared by the fixture scripts: output folder, hashing and tool versions.

The fixture scripts use only the standard library, so they run with the
system Python inside the backend Docker image or WSL without installing
eviSeal.

Owner: Adel Alrashdi (@adel14saad), task ADL-6
Design: docs/testing.md (Fixtures), fixtures/README.md
"""

import hashlib
import io
import json
import os
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Final

FIXTURES_DIR: Final = Path(__file__).resolve().parent
# Git ignores this folder; every script writes only below it.
GENERATED_DIR: Final = FIXTURES_DIR / "generated"

READ_CHUNK: Final = 1024 * 1024
# Each tool call gets this long before it is stopped.
TOOL_TIMEOUT_SECONDS: Final = 120


class FixtureError(Exception):
    """A fixture could not be built or did not match what was recorded."""


def sha256_chunks(chunks: Iterable[bytes]) -> str:
    """Return the SHA-256 of the bytes in ``chunks``, as lowercase hex."""
    digest = hashlib.sha256()
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path, limit: int | None = None) -> str:
    """Return the SHA-256 of a file, or of its first ``limit`` bytes."""
    with path.open("rb") as stream:
        return sha256_chunks(read_chunks(stream, limit))


def read_chunks(stream: io.BufferedIOBase, limit: int | None = None) -> Iterable[bytes]:
    """Yield a binary stream in chunks, stopping after ``limit`` bytes if given."""
    left = limit
    while left is None or left > 0:
        size = READ_CHUNK if left is None else min(READ_CHUNK, left)
        chunk = stream.read(size)
        if not chunk:
            return
        if left is not None:
            left -= len(chunk)
        yield chunk


def tool(name: str) -> str:
    """Return the full path of a command, or stop if it is not installed."""
    found = shutil.which(name)
    if found is None:
        raise FixtureError(
            f"{name} is not installed. Run this script in the backend Docker image "
            "or in a Linux shell with e2fsprogs (see fixtures/README.md)."
        )
    return found


def run_tool(
    args: list[str], env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[bytes]:
    """Run a command with fixed arguments and no shell, and stop if it fails."""
    full_env = {**os.environ, "LC_ALL": "C", **(env or {})}
    try:
        result = subprocess.run(  # noqa: S603  Fixed arguments, no shell.
            args,
            capture_output=True,
            env=full_env,
            timeout=TOOL_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise FixtureError(f"{Path(args[0]).name} did not finish in time.") from exc
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise FixtureError(f"{Path(args[0]).name} failed: {message}")
    return result


def e2fsprogs_version() -> str:
    """Return the e2fsprogs version line, such as "mke2fs 1.47.0 (5-Feb-2023)"."""
    result = run_tool([tool("mkfs.ext4"), "-V"])
    lines = (result.stderr or result.stdout).decode("utf-8", "replace").splitlines()
    return lines[0].strip() if lines else "unknown"


def write_json(path: Path, data: object) -> None:
    """Write ``data`` as sorted, indented JSON with a final newline."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False)
    path.write_text(text + "\n", encoding="utf-8", newline="\n")
