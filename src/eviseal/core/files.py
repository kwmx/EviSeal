"""Write files that must never be replaced, and read small files with a size cap.

Key files, checkpoint files and later export ZIPs and receipts are written once
and never overwritten: a second write would silently replace evidence or a key.
``write_new_file`` creates the file exclusively, with the given permissions,
and flushes it to disk before returning.

``read_limited`` reads a small file whole, such as a key file, a passphrase
file or a receipt, and refuses one larger than the caller's cap before holding
more than that in memory.

Owner: Faisal Alhisan (@kwmx), tasks FAI-2 and FAI-9
Design: docs/security.md (keys and secrets), docs/conventions.md (files)
"""

import os
from pathlib import Path

from eviseal.core.errors import ConflictError, StorageError, TooLargeError, UnsafeInputError


def read_limited(path: Path, max_bytes: int) -> bytes:
    """Return the whole content of ``path``, which may hold at most ``max_bytes``.

    At most ``max_bytes + 1`` bytes are read, so an oversized or endless file
    (a device, a FIFO) never fills memory.

    Raises:
        TooLargeError: If the file holds more than ``max_bytes``.
        UnsafeInputError: If the file is missing or cannot be read.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise UnsafeInputError(f"Could not read {path}.") from exc
    if len(data) > max_bytes:
        raise TooLargeError(f"{path} is larger than the {max_bytes}-byte limit.")
    return data


def write_new_file(path: Path, content: bytes, *, mode: int = 0o644) -> None:
    """Create ``path`` with ``mode``, write ``content`` and flush it to disk.

    On Windows the mode has no effect; protect private files with Windows
    folder permissions instead (docs/security.md).

    Raises:
        ConflictError: If ``path`` already exists. Nothing is written.
        StorageError: If the file cannot be created or written.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise ConflictError(f"{path} already exists and is never overwritten.") from exc
    except OSError as exc:
        raise StorageError(f"Could not create {path}.") from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise StorageError(f"Could not write {path}.") from exc
