"""Tests for scripts/try_me_image.py, the image to upload by hand in the demo.

Building the image needs e2fsprogs, which only the backend image has, so these
tests check the source folder and the expected listing. scripts/demo_setup.py
builds the image itself, and debugfs agreed with the listing when it was made.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/records.md (The raw-ext4-1 profile)
"""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))

import try_me_image
from try_me_image import DELETED, expected_rows, expected_text, write_source


def test_the_listing_leaves_out_the_deleted_file_and_folders() -> None:
    paths = [path for _, _, _, path, _ in expected_rows()]
    assert DELETED not in paths
    assert "Documents" not in paths
    assert len(paths) == len(set(paths)) == 11


def test_the_listing_is_sorted_by_the_utf8_bytes_of_each_path() -> None:
    paths = [path for _, _, _, path, _ in expected_rows()]
    assert paths == sorted(paths, key=str.encode)


def test_a_hard_link_and_a_copy_list_the_same_hash_under_their_own_paths() -> None:
    rows = {path: (kind, size, digest) for kind, size, digest, path, _ in expected_rows()}
    assert rows["Documents/case-notes (link).txt"] == rows["Documents/case-notes.txt"]
    assert rows["Photos/IMG_0001 (copy).jpg"] == rows["Photos/IMG_0001.jpg"]
    assert rows["empty.log"] == ("regular", 0, hashlib.sha256(b"").hexdigest())


def test_symbolic_links_list_their_target_and_no_hash() -> None:
    links = {
        path: (size, digest, target)
        for kind, size, digest, path, target in expected_rows()
        if kind == "symlink"
    }
    assert links == {
        "latest-report": (40, "-", "Documents/Reports/summary 2026-12-01.txt"),
        "old-shortcut": (21, "-", "Documents/missing.txt"),
    }


def test_the_expected_file_names_what_is_left_out() -> None:
    text = expected_text()
    assert DELETED in text.splitlines()[1]
    assert "تقرير-أولي.txt" in text


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need extra rights on Windows")
def test_the_source_folder_holds_every_file_and_link(tmp_path: Path) -> None:
    write_source(tmp_path)
    for path, data in try_me_image.FILES:
        assert (tmp_path / path).read_bytes() == data
    notes = tmp_path / "Documents" / "case-notes.txt"
    assert (tmp_path / "Documents" / "case-notes (link).txt").stat().st_ino == notes.stat().st_ino
    assert (tmp_path / "old-shortcut").readlink() == Path("Documents/missing.txt")
    assert not (tmp_path / "old-shortcut").exists()
