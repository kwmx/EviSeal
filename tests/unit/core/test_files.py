"""Tests for the write-once file helper and the capped reader.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (files)
"""

import os
import stat
from pathlib import Path

import pytest

from eviseal.core.errors import ConflictError, StorageError, TooLargeError, UnsafeInputError
from eviseal.core.files import read_limited, write_new_file


def test_writes_once_and_never_replaces(tmp_path: Path) -> None:
    path = tmp_path / "record.json"
    write_new_file(path, b"first")
    with pytest.raises(ConflictError, match="never overwritten"):
        write_new_file(path, b"second")
    assert path.read_bytes() == b"first"


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_applies_the_requested_mode(tmp_path: Path) -> None:
    path = tmp_path / "private"
    write_new_file(path, b"secret", mode=0o600)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_missing_folder_is_a_storage_error(tmp_path: Path) -> None:
    with pytest.raises(StorageError):
        write_new_file(tmp_path / "missing" / "file", b"data")


def test_read_limited_returns_a_file_up_to_the_cap(tmp_path: Path) -> None:
    path = tmp_path / "small"
    path.write_bytes(b"x" * 10)
    assert read_limited(path, 10) == b"x" * 10


def test_read_limited_refuses_a_larger_file(tmp_path: Path) -> None:
    path = tmp_path / "large"
    path.write_bytes(b"x" * 11)
    with pytest.raises(TooLargeError, match="10-byte limit"):
        read_limited(path, 10)


def test_read_limited_reports_a_missing_file_as_unsafe_input(tmp_path: Path) -> None:
    with pytest.raises(UnsafeInputError, match="Could not read"):
        read_limited(tmp_path / "absent", 10)
