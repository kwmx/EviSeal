"""Tests for scripts/show_inventory.py, which prints the files eviSeal listed in an image.

The read itself runs in the backend container against the real database; it
was checked against the demo stack. These tests cover the host side: the
command it sends, how it reports a failure, and the table it prints.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/records.md (The raw-ext4-1 profile)
"""

import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))

import show_inventory
from show_inventory import IN_CONTAINER, fetch, render

INDEXED: dict[str, Any] = {
    "item_id": "item-abc",
    "version": 1,
    "file_name": "disk.ext4",
    "size": 8_388_608,
    "coverage": "complete",
    "inventory": {
        "profile": "raw-ext4-1",
        "merkle_root": "cd354fc12b4b25fa" + "0" * 48,
        "files": [
            {
                "path": "docs/a.txt",
                "type": "regular",
                "size": 49,
                "sha256": "20fd" + "0" * 60,
                "inode": 20,
                "link_target": None,
            },
            {
                "path": "links/a",
                "type": "symlink",
                "size": 10,
                "sha256": None,
                "inode": 24,
                "link_target": "../docs/a.txt",
            },
        ],
    },
}
OPAQUE: dict[str, Any] = {
    "item_id": "item-zip",
    "version": 1,
    "file_name": "tools.zip",
    "size": 175,
    "coverage": "opaque",
    "inventory": None,
}


def replying(code: int, out: bytes, err: bytes = b"") -> tuple[list[Any], Any]:
    calls: list[Any] = []

    def run(command: Sequence[str], stdin: bytes) -> subprocess.CompletedProcess[bytes]:
        calls.append((list(command), stdin))
        return subprocess.CompletedProcess(list(command), code, out, err)

    return calls, run


def test_it_sends_itself_into_the_backend_container() -> None:
    calls, run = replying(0, json.dumps([INDEXED]).encode())
    assert fetch("case-demo-001", "item-abc", run) == [INDEXED]
    command, stdin = calls[0]
    assert command[: len(IN_CONTAINER)] == list(IN_CONTAINER)
    assert command[len(IN_CONTAINER) :] == [
        "--inside", "--case-id", "case-demo-001", "--item-id", "item-abc",
    ]  # fmt: skip
    assert stdin == Path(show_inventory.__file__).read_bytes()


def test_a_stopped_stack_is_reported_plainly() -> None:
    _, run = replying(1, b"", b'service "backend" is not running')
    with pytest.raises(SystemExit, match="Could not read the inventories: service"):
        fetch("case-demo-001", None, run)


def test_an_indexed_image_prints_one_row_per_path() -> None:
    text = render([INDEXED])
    assert "item-abc v1  disk.ext4  8,388,608 bytes  Indexed" in text
    assert "Profile raw-ext4-1, 2 paths, Merkle root cd354fc12b4b25fa…" in text
    assert "regular         49  20fd000000000000      20  docs/a.txt" in text
    assert "symlink         10  -                     24  links/a -> ../docs/a.txt" in text


def test_an_opaque_item_says_nothing_was_listed() -> None:
    text = render([OPAQUE])
    assert "Not indexed" in text
    assert "listed nothing inside" in text
    assert render([]) == "No items in this case.\n"


def test_main_prints_the_table(capsys: pytest.CaptureFixture[str]) -> None:
    _, run = replying(0, json.dumps([OPAQUE, INDEXED]).encode())
    assert show_inventory.main(["--case-id", "case-demo-001"], run=run) == 0
    out = capsys.readouterr().out
    assert out.index("item-zip") < out.index("item-abc")
