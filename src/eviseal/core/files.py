"""Write files that must never replace an existing file.

Key files, checkpoint files and later export ZIPs and receipts are written once
and never overwritten: a second write would silently replace evidence or a key.
``write_new_file`` creates the file exclusively, with the given permissions,
and flushes it to disk before returning.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: docs/security.md (keys and secrets), docs/conventions.md (files)
"""

import os
from pathlib import Path

from eviseal.core.errors import ConflictError, StorageError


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
