"""Tests for the archive screen: the freeze, every S1 to S3 rule, and what passes.

Unsafe ZIPs are written byte by byte with build_zip, so each test controls the
exact field it breaks. ZIPs that must pass are written with zipfile or come
from the N1 transfer. Scenario-level tests for S1, S2 and S3 are in
tests/scenarios/test_screening.py.

Owner: Saeed Alzahrani (@salza93), task SAE-1
Design: A4 section 3.5 and Appendix B.7, docs/security.md (ZIP handling)
"""

import io
import os
import random
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from eviseal.cli import screen
from eviseal.cli.screen import (
    DEFAULT_ZIP_LIMITS,
    SCREEN_CHECK,
    Screened,
    ZipLimits,
    freeze,
    screen_zip,
)
from eviseal.core import codec, package
from eviseal.core.constants import MAX_RECORD_MEMBER_BYTES
from eviseal.core.errors import StorageError, UnsafeInputError
from eviseal.core.results import CheckStatus
from support.transfers import build_n1

LOCAL = struct.Struct("<4s5H3L2H")
CENTRAL = struct.Struct("<4s6H3L5H2L")
END = struct.Struct("<4s4H2LH")
UTF8_FLAG = 0x0800
REGULAR = stat.S_IFREG | 0o644
OK_NAME = b"exhibits/item-001-v1"
# Content that deflate cannot shrink 100 times.
MIXED = bytes(range(256)) * 20


@dataclass
class Entry:
    """One member for build_zip. Defaults give a safe stored member.

    ``payload`` replaces the member data as written, for broken deflate data.
    ``local_method`` and ``local_sizes`` (compressed, expanded) change only the
    local header.
    """

    name: bytes
    data: bytes = b"exhibit bytes"
    method: int = zipfile.ZIP_STORED
    flags: int = UTF8_FLAG
    mode: int = REGULAR
    local_name: bytes | None = None
    declared_size: int | None = None
    crc: int | None = None
    extra: bytes = b""
    offset: int | None = None
    payload: bytes | None = None
    local_method: int | None = None
    local_sizes: tuple[int, int] | None = None


def build_zip(
    entries: list[Entry],
    *,
    before: bytes = b"",
    gap: bytes = b"",
    after_directory: bytes = b"",
    comment: bytes = b"",
    after: bytes = b"",
    declared_count: int | None = None,
    declared_comment: int | None = None,
) -> bytes:
    """Write a ZIP by hand, so a test can break any single field."""
    out = bytearray(before)
    directory = bytearray()
    for index, entry in enumerate(entries):
        if index:
            out += gap
        if entry.payload is not None:
            stored = entry.payload
        elif entry.method == zipfile.ZIP_DEFLATED:
            packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
            stored = packer.compress(entry.data) + packer.flush()
        else:
            stored = entry.data
        crc = zlib.crc32(entry.data) if entry.crc is None else entry.crc
        size = len(entry.data) if entry.declared_size is None else entry.declared_size
        offset = len(out) if entry.offset is None else entry.offset
        local_name = entry.name if entry.local_name is None else entry.local_name
        local_method = entry.method if entry.local_method is None else entry.local_method
        local_sizes = (len(stored), size) if entry.local_sizes is None else entry.local_sizes
        out += LOCAL.pack(
            b"PK\x03\x04",
            20,
            entry.flags,
            local_method,
            0,
            0x21,
            crc,
            *local_sizes,
            len(local_name),
            0,
        )
        out += local_name + stored
        directory += CENTRAL.pack(
            b"PK\x01\x02",
            (3 << 8) | 20,
            20,
            entry.flags,
            entry.method,
            0,
            0x21,
            crc,
            len(stored),
            size,
            len(entry.name),
            len(entry.extra),
            0,
            0,
            0,
            entry.mode << 16,
            offset,
        )
        directory += entry.name + entry.extra
    count = len(entries) if declared_count is None else declared_count
    directory_offset = len(out)
    comment_length = len(comment) if declared_comment is None else declared_comment
    out += directory + after_directory
    out += END.pack(
        b"PK\x05\x06", 0, 0, count, count, len(directory), directory_offset, comment_length
    )
    return bytes(out + comment + after)


def run(tmp_path: Path, data: bytes, limits: ZipLimits = DEFAULT_ZIP_LIMITS) -> Screened:
    source = tmp_path / "received.zip"
    source.write_bytes(data)
    return screen_zip(source, tmp_path / "frozen.zip", limits)


def limits(**change: int) -> ZipLimits:
    return DEFAULT_ZIP_LIMITS.model_copy(update=change)


def assert_failed(screened: Screened, reason: str) -> str:
    assert screened.result.check == SCREEN_CHECK
    assert (screened.result.status, screened.result.reason) == (CheckStatus.FAILED, reason)
    assert screened.observed == ()
    return screened.result.message


def assert_passed(screened: Screened) -> None:
    assert screened.result.check == SCREEN_CHECK
    assert (screened.result.status, screened.result.reason) == (CheckStatus.VERIFIED, "ok")


def deflated_size(size: int) -> int:
    """Return how many bytes ``size`` zero bytes take after deflate."""
    packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    return len(packer.compress(bytes(size)) + packer.flush())


class FakeClock:
    """A clock that moves ``step`` seconds each time it is read."""

    def __init__(self, step: float = 0.0) -> None:
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        value = self.now
        self.now += self.step
        return value


# ---------------------------------------------------------------------------
# A valid ZIP passes and is measured
# ---------------------------------------------------------------------------


def test_n1_passes_with_one_row_per_member(tmp_path: Path) -> None:
    n1 = build_n1(tmp_path)
    screened = screen_zip(n1.zip_path, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert_passed(screened)
    rows = {row.path: (row.size, row.sha256) for row in n1.package.manifest.members}
    observed = {member.path: (member.size, member.sha256) for member in screened.observed}
    assert len(screened.observed) == 5
    assert set(observed) == set(rows) | {package.MANIFEST_PATH}
    assert all(observed[path] == rows[path] for path in rows)


def test_the_frozen_copy_is_the_received_bytes(tmp_path: Path) -> None:
    data = build_zip([Entry(OK_NAME)])
    screened = run(tmp_path, data)
    assert screened.frozen.path.read_bytes() == data
    assert (screened.frozen.sha256, screened.frozen.size) == (codec.digest_bytes(data), len(data))


@pytest.mark.parametrize(
    "write",
    [
        pytest.param({}, id="stored"),
        pytest.param({"compression": zipfile.ZIP_DEFLATED}, id="deflate"),
    ],
)
def test_zipfile_output_passes(tmp_path: Path, write: dict[str, Any]) -> None:
    content = MIXED
    source = tmp_path / "received.zip"
    with zipfile.ZipFile(source, "w", **write) as archive:
        archive.writestr("exhibits/a", content)
        archive.writestr("records/custody.jsonl", b"{}\n")
    screened = screen_zip(source, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert_passed(screened)
    assert screened.observed[0] == package.ObservedFile(
        path="exhibits/a", size=len(content), sha256=codec.digest_bytes(content)
    )


class Unseekable(io.RawIOBase):
    """A write-only stream that cannot seek, so zipfile adds data descriptors."""

    def __init__(self) -> None:
        super().__init__()
        self.data = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, data: Any) -> int:
        self.data += bytes(data)
        return len(data)


def test_data_descriptors_pass(tmp_path: Path) -> None:
    stream = Unseekable()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("exhibits/a", MIXED)
        with archive.open("exhibits/b", "w", force_zip64=True) as member:
            member.write(MIXED)
    screened = run(tmp_path, bytes(stream.data))
    assert_passed(screened)
    assert [member.size for member in screened.observed] == [len(MIXED), len(MIXED)]


def test_zip64_local_sizes_pass(tmp_path: Path) -> None:
    source = tmp_path / "received.zip"
    with (
        zipfile.ZipFile(source, "w") as archive,
        archive.open("exhibits/a", "w", force_zip64=True) as member,
    ):
        member.write(MIXED)
    assert_passed(screen_zip(source, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS))


@pytest.mark.parametrize("extra", [1, 2, 4, 61])
def test_a_deflate_member_just_over_one_chunk_is_measured_whole(tmp_path: Path, extra: int) -> None:
    # Half random, half zero: zlib can stop mid-match at the 1 MiB read limit
    # with all input used, and the screen must still collect the rest.
    size = screen.CHUNK_BYTES + extra
    data = random.Random(size).randbytes(size // 2)  # noqa: S311  Test data, not a secret.
    data += bytes(size - size // 2)
    source = tmp_path / "received.zip"
    with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("exhibits/a", data)
    screened = screen_zip(source, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert_passed(screened)
    assert screened.observed[0] == package.ObservedFile(
        path="exhibits/a", size=size, sha256=codec.digest_bytes(data)
    )


def test_zip64_end_records_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "received.zip"
    with monkeypatch.context() as patch:
        # zipfile writes ZIP64 end records once the member count reaches this.
        patch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("exhibits/a", b"a")
            archive.writestr("exhibits/b", b"b")
    assert b"PK\x06\x06" in source.read_bytes()
    assert_passed(screen_zip(source, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS))


def test_a_wrong_crc_is_measured_not_failed(tmp_path: Path) -> None:
    screened = run(tmp_path, build_zip([Entry(OK_NAME, data=b"changed", crc=0)]))
    assert_passed(screened)
    assert screened.observed[0].sha256 == codec.digest_bytes(b"changed")


def test_a_short_member_is_measured_as_read(tmp_path: Path) -> None:
    screened = run(tmp_path, build_zip([Entry(OK_NAME, data=b"abc", declared_size=10)]))
    assert_passed(screened)
    assert screened.observed[0].size == 3


def test_corrupt_deflate_data_is_measured_as_read(tmp_path: Path) -> None:
    # 0xff starts a deflate block of the reserved type 3, which zlib refuses.
    entry = Entry(OK_NAME, data=b"x" * 100, method=zipfile.ZIP_DEFLATED, payload=b"\xff" * 20)
    screened = run(tmp_path, build_zip([entry]))
    assert_passed(screened)
    assert screened.observed[0].size == 0


# ---------------------------------------------------------------------------
# Freeze: input errors end the run with exit 2
# ---------------------------------------------------------------------------


def test_a_missing_input_is_an_input_error(tmp_path: Path) -> None:
    with pytest.raises(UnsafeInputError, match="cannot be opened"):
        screen_zip(tmp_path / "absent.zip", tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert not (tmp_path / "frozen.zip").exists()


def test_a_folder_is_an_input_error(tmp_path: Path) -> None:
    with pytest.raises(UnsafeInputError):
        screen_zip(tmp_path, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert not (tmp_path / "frozen.zip").exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Named pipes need POSIX.")
def test_a_pipe_is_refused_without_blocking(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe.zip"
    os.mkfifo(pipe)
    # With no writer, a blocking open would hang here forever.
    with pytest.raises(UnsafeInputError, match="not a regular file"):
        screen_zip(pipe, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert not (tmp_path / "frozen.zip").exists()


def test_an_input_over_max_archive_bytes_is_an_input_error(tmp_path: Path) -> None:
    data = build_zip([Entry(OK_NAME)])
    with pytest.raises(UnsafeInputError, match="max_archive_bytes"):
        run(tmp_path, data, limits(max_archive_bytes=len(data) - 1))
    assert not (tmp_path / "frozen.zip").exists()


def test_an_existing_frozen_copy_is_never_overwritten(tmp_path: Path) -> None:
    (tmp_path / "frozen.zip").write_bytes(b"earlier")
    with pytest.raises(StorageError):
        run(tmp_path, build_zip([Entry(OK_NAME)]))
    assert (tmp_path / "frozen.zip").read_bytes() == b"earlier"


def test_a_slow_freeze_stops_at_max_screen_seconds(tmp_path: Path) -> None:
    source = tmp_path / "received.zip"
    source.write_bytes(build_zip([Entry(OK_NAME)]))
    slow = FakeClock(step=200)  # every chunk takes 200 seconds
    with pytest.raises(UnsafeInputError, match="max_screen_seconds"):
        freeze(source, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS, clock=slow)
    assert not (tmp_path / "frozen.zip").exists()


def test_a_slow_screen_stops_at_max_screen_seconds(tmp_path: Path) -> None:
    source = tmp_path / "received.zip"
    source.write_bytes(build_zip([Entry(OK_NAME)]))
    clock = FakeClock()
    frozen = freeze(source, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS, clock=clock)
    clock.now = DEFAULT_ZIP_LIMITS.max_screen_seconds + 1
    with pytest.raises(UnsafeInputError, match="max_screen_seconds"):
        screen.screen(frozen, DEFAULT_ZIP_LIMITS, clock=clock)


def test_not_a_zip_is_an_input_error_and_leaves_no_copy(tmp_path: Path) -> None:
    with pytest.raises(UnsafeInputError, match="not a readable ZIP"):
        run(tmp_path, b"this is not a zip file" * 10)
    assert not (tmp_path / "frozen.zip").exists()


# ---------------------------------------------------------------------------
# S1: unsafe members and bytes outside them
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "message"),
    [
        pytest.param(b"/secret/evil", "absolute path", id="absolute"),
        pytest.param(b"../secret/evil", "'..' segment", id="dot-dot"),
        pytest.param(b"exhibits/../../evil", "'..' segment", id="inner-dot-dot"),
        pytest.param(b"exhibits//evil", "empty segment", id="empty-segment"),
        pytest.param(b"C:/secret/evil", "drive letter", id="drive-letter"),
        pytest.param(b"exhibits\\evil", "backslash", id="backslash"),
        pytest.param(b"exhibits/evil\x01", "control character", id="control"),
        pytest.param(b"exhibits/evil\x00.txt", "control character", id="nul"),
        pytest.param(b"exhibits/evil/", "directory entry", id="directory"),
        pytest.param("exhibits/\u0085evil".encode(), "control character", id="c1-control"),
    ],
)
def test_an_unsafe_name_is_s1(tmp_path: Path, name: bytes, message: str) -> None:
    screened = run(tmp_path, build_zip([Entry(OK_NAME), Entry(name)]))
    found = assert_failed(screened, "S1")
    assert found.startswith("Member 2") and message in found
    assert "evil" not in found  # names are not authenticated, so never quoted


def test_a_name_over_max_name_bytes_is_s1(tmp_path: Path) -> None:
    screened = run(tmp_path, build_zip([Entry(b"exhibits/" + b"e" * 504)]))
    assert "max_name_bytes" in assert_failed(screened, "S1")


@pytest.mark.parametrize("flags", [UTF8_FLAG, 0], ids=["utf8-flag", "no-flag"])
def test_a_name_that_is_not_utf8_is_s1(tmp_path: Path, flags: int) -> None:
    screened = run(tmp_path, build_zip([Entry(b"exhibits/\xff\xfe", flags=flags)]))
    assert "not valid UTF-8" in assert_failed(screened, "S1")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        pytest.param({"mode": stat.S_IFLNK | 0o777}, "link", id="symlink"),
        pytest.param({"mode": stat.S_IFIFO | 0o644}, "special file", id="pipe"),
        pytest.param({"mode": stat.S_IFDIR | 0o755}, "directory entry", id="directory-mode"),
        pytest.param({"flags": UTF8_FLAG | 0x0001}, "encrypted", id="encrypted"),
        pytest.param({"flags": UTF8_FLAG | 0x0040}, "encrypted", id="strong-encryption"),
        pytest.param({"method": 99}, "encrypted", id="aes"),
        pytest.param({"method": zipfile.ZIP_BZIP2}, "compression method 12", id="bzip2"),
        pytest.param({"local_name": b"exhibits/other"}, "local header name", id="local-name"),
    ],
)
def test_an_unsafe_member_is_s1(tmp_path: Path, change: dict[str, Any], message: str) -> None:
    screened = run(tmp_path, build_zip([Entry(OK_NAME, **change)]))
    assert message in assert_failed(screened, "S1")


@pytest.mark.parametrize(
    ("layout", "message"),
    [
        pytest.param(
            {"before": b"junk"},
            "4 bytes that belong to no member, before member 1",
            id="before-first",
        ),
        pytest.param(
            {"gap": b"junk!"},
            "5 bytes that belong to no member, before member 2",
            id="between-members",
        ),
        pytest.param(
            {"after_directory": b"junk"}, "between its central directory", id="before-end-record"
        ),
        pytest.param({"after": b"junk"}, "4 bytes after its end record", id="after-end"),
        pytest.param({"comment": b"hello"}, "archive comment", id="comment"),
        pytest.param(
            {"declared_comment": 5},
            "declares an archive comment that is not there",
            id="declared-comment-missing",
        ),
        pytest.param({"declared_count": 1}, "end record says 1", id="count-mismatch"),
    ],
)
def test_bytes_outside_every_member_are_s1(
    tmp_path: Path, layout: dict[str, Any], message: str
) -> None:
    screened = run(tmp_path, build_zip([Entry(OK_NAME), Entry(b"exhibits/second")], **layout))
    assert message in assert_failed(screened, "S1")


@pytest.mark.parametrize(
    "trailing",
    [
        pytest.param(60, id="in-unused-data"),
        pytest.param(screen.CHUNK_BYTES, id="not-read-yet"),
    ],
)
def test_bytes_after_a_deflate_stream_are_s1(tmp_path: Path, trailing: int) -> None:
    packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    stream = packer.compress(MIXED) + packer.flush()
    entry = Entry(
        OK_NAME, data=MIXED, method=zipfile.ZIP_DEFLATED, payload=stream + bytes(trailing)
    )
    message = assert_failed(run(tmp_path, build_zip([entry])), "S1")
    assert "after its deflate stream ends" in message


@pytest.mark.parametrize(
    ("change", "message"),
    [
        pytest.param({"local_method": zipfile.ZIP_DEFLATED}, "compression method", id="method"),
        pytest.param({"local_sizes": (13, 99)}, "other sizes", id="expanded-size"),
        pytest.param({"local_sizes": (12, 13)}, "other sizes", id="compressed-size"),
    ],
)
def test_a_local_header_that_disagrees_is_s1(
    tmp_path: Path, change: dict[str, Any], message: str
) -> None:
    screened = run(tmp_path, build_zip([Entry(OK_NAME, **change)]))
    assert message in assert_failed(screened, "S1")


def test_a_local_zip64_size_that_disagrees_is_s1(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with (
        zipfile.ZipFile(buffer, "w") as archive,
        archive.open("exhibits/a", "w", force_zip64=True) as member,
    ):
        member.write(MIXED)
    data = bytearray(buffer.getvalue())
    name_length, extra_length = struct.unpack_from("<2H", data, 26)
    extra_at = LOCAL.size + name_length
    field_id, _, expanded = struct.unpack_from("<2HQ", data, extra_at)
    assert field_id == 1 and data[22:26] == b"\xff" * 4 and extra_length >= 12
    struct.pack_into("<Q", data, extra_at + 4, expanded + 1)
    message = assert_failed(run(tmp_path, bytes(data)), "S1")
    assert "other sizes" in message


def test_overlapping_members_are_s1(tmp_path: Path) -> None:
    data = build_zip([Entry(OK_NAME), Entry(b"exhibits/second", offset=0)])
    assert "overlaps" in assert_failed(run(tmp_path, data), "S1")


def test_a_missing_data_descriptor_is_s1(tmp_path: Path) -> None:
    data = build_zip([Entry(OK_NAME, flags=UTF8_FLAG | 0x0008), Entry(b"exhibits/second")])
    assert "data descriptor" in assert_failed(run(tmp_path, data), "S1")


# ---------------------------------------------------------------------------
# S2: duplicate and colliding names
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("first", "second", "message"),
    [
        pytest.param(OK_NAME, OK_NAME, "same name as member 1", id="duplicate"),
        pytest.param(b"exhibits/Photo", b"exhibits/photo", "case folding", id="case"),
        pytest.param(
            "exhibits/caf\u00e9".encode(),
            "exhibits/cafe\u0301".encode(),
            "normalization",
            id="nfc",
        ),
        pytest.param(b"exhibits/a", b"exhibits/A/b", "folder of member 2", id="file-then-folder"),
        pytest.param(b"exhibits/a/b", b"exhibits/a", "folder of member 1", id="folder-then-file"),
    ],
)
def test_colliding_names_are_s2(tmp_path: Path, first: bytes, second: bytes, message: str) -> None:
    screened = run(tmp_path, build_zip([Entry(first), Entry(second)]))
    assert message in assert_failed(screened, "S2")


# ---------------------------------------------------------------------------
# S3: limits
# ---------------------------------------------------------------------------


def test_too_many_members_is_s3(tmp_path: Path) -> None:
    data = build_zip([Entry(OK_NAME), Entry(b"exhibits/second")])
    assert "max_entries" in assert_failed(run(tmp_path, data, limits(max_entries=1)), "S3")


def test_a_central_directory_too_large_for_max_entries_is_s3(tmp_path: Path) -> None:
    padding = struct.pack("<2H", 0xCAFE, 2000) + bytes(2000)
    data = build_zip([Entry(OK_NAME, extra=padding)])
    message = assert_failed(run(tmp_path, data, limits(max_entries=1)), "S3")
    assert "central directory" in message


def test_too_many_expanded_bytes_is_s3(tmp_path: Path) -> None:
    data = build_zip([Entry(OK_NAME, data=b"a" * 60), Entry(b"exhibits/second", data=b"b" * 60)])
    message = assert_failed(run(tmp_path, data, limits(max_expanded_bytes=100)), "S3")
    assert "up to member 2" in message and "max_expanded_bytes" in message


def test_a_stored_member_longer_than_declared_is_s3(tmp_path: Path) -> None:
    data = build_zip([Entry(OK_NAME, data=b"abcdef", declared_size=3)])
    assert "more bytes than its declared size" in assert_failed(run(tmp_path, data), "S3")


def test_a_record_member_over_its_cap_is_s3(tmp_path: Path) -> None:
    data = build_zip([Entry(b"manifest.json", data=bytes(MAX_RECORD_MEMBER_BYTES + 1))])
    assert "record member" in assert_failed(run(tmp_path, data), "S3")


def test_a_bomb_is_stopped_before_it_is_expanded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bomb = Entry(OK_NAME, data=bytes(10 * 1024 * 1024), method=zipfile.ZIP_DEFLATED)
    data = build_zip([bomb])

    def refuse(*args: object) -> None:
        raise AssertionError("The screen started inflating a bomb.")

    monkeypatch.setattr(zlib, "decompressobj", refuse)
    message = assert_failed(run(tmp_path, data), "S3")
    assert "max_member_ratio" in message


def test_a_member_that_lies_about_its_size_stops_at_the_declared_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    declared = 1000
    real = 64 * 1024
    assert declared <= deflated_size(real) * DEFAULT_ZIP_LIMITS.max_member_ratio
    data = build_zip(
        [Entry(OK_NAME, data=bytes(real), method=zipfile.ZIP_DEFLATED, declared_size=declared)]
    )
    produced: list[int] = []
    original = zlib.decompressobj

    class Counting:
        def __init__(self, wbits: int) -> None:
            self._inner = original(wbits)

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            output = self._inner.decompress(data, max_length)
            produced.append(len(output))
            return output

    monkeypatch.setattr(zlib, "decompressobj", Counting)
    message = assert_failed(run(tmp_path, data), "S3")
    assert "expands past its declared size" in message
    assert sum(produced) <= declared + 1


# ---------------------------------------------------------------------------
# The limits model
# ---------------------------------------------------------------------------


def test_default_limits_follow_docs_security() -> None:
    assert DEFAULT_ZIP_LIMITS.model_dump() == {
        "max_archive_bytes": 2 * 1024**3,
        "max_entries": 1000,
        "max_expanded_bytes": 2 * 1024**3,
        "max_member_ratio": 100,
        "max_name_bytes": 512,
        "max_screen_seconds": 300,
    }


@pytest.mark.parametrize("value", [0, -1, True, "10"])
def test_a_limit_must_be_a_positive_integer(value: object) -> None:
    with pytest.raises(ValidationError):
        ZipLimits.model_validate(DEFAULT_ZIP_LIMITS.model_dump() | {"max_entries": value})


# ---------------------------------------------------------------------------
# Reading record members back
# ---------------------------------------------------------------------------


def test_read_member_returns_a_record_member_as_stored(tmp_path: Path) -> None:
    n1 = build_n1(tmp_path)
    screened = run(tmp_path, n1.zip_path.read_bytes())
    with zipfile.ZipFile(n1.zip_path) as source:
        for path in (package.MANIFEST_PATH, package.CUSTODY_LOG_PATH):
            assert screen.read_member(screened, path) == source.read(path)


def test_read_member_returns_none_for_a_record_the_zip_lacks(tmp_path: Path) -> None:
    screened = run(tmp_path, build_n1(tmp_path).zip_path.read_bytes())
    assert screen.read_member(screened, package.approval_path("approval-999")) is None


def test_read_member_refuses_an_exhibit_path(tmp_path: Path) -> None:
    n1 = build_n1(tmp_path)
    screened = run(tmp_path, n1.zip_path.read_bytes())
    exhibit = next(row.path for row in n1.package.manifest.members if row.item_id is not None)
    with pytest.raises(ValueError, match="not a record member"):
        screen.read_member(screened, exhibit)


def test_read_member_finds_nothing_after_a_failed_screen(tmp_path: Path) -> None:
    screened = run(tmp_path, build_n1(tmp_path).zip_path.read_bytes() + b"junk")
    assert screened.result.status == CheckStatus.FAILED
    assert screen.read_member(screened, package.MANIFEST_PATH) is None
