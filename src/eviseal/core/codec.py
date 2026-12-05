"""RecordCodec: canonical JSON, SHA-256 digests and Ed25519 signatures.

This is the RecordCodec interface from A4 view 07. The central server signs with
it and the companion CLI verifies with it, so both ends produce the same bytes
for the same record.

Rules (docs/records.md):
    Canonical bytes are the RFC 8785 (JCS) encoding of the record's JSON form,
    produced with rfc8785 0.1.4. JSON names come from the model aliases.
    A signature covers the canonical bytes of every field except "signature".
    Digests and signatures are lowercase hex.
    Only JSON records are canonicalized. Evidence bytes are hashed as they are.

Field names passed in ``exclude`` are JSON names, for example "signature" or
"report_sha256".

Owner: Faisal Alhisan (@kwmx), task FAI-1
Design: A4 section 3.1 and view 07, docs/records.md
"""

from collections.abc import Collection
from typing import BinaryIO, Final

from eviseal.core.errors import NotBuiltError
from eviseal.core.keys import SigningKey, VerificationKey
from eviseal.core.records import Record, SignedRecord
from eviseal.core.results import CheckResult

# Read size for hashing streams. Large evidence files are hashed in pieces of
# this size so memory use stays flat whatever the file size.
DEFAULT_CHUNK_SIZE: Final = 1024 * 1024


def parse_record[T: Record](data: bytes, model: type[T]) -> T:
    """Parse untrusted JSON bytes into ``model``.

    Use this for every record read from outside the process: ZIP members,
    checkpoint files and stored records. It rejects duplicate object keys
    (Python's json module and pydantic would both keep the last one silently),
    then validates under the JSON field names only.

    Raises:
        RecordFormatError: If the bytes are not valid UTF-8 JSON, contain a
            duplicate key, or do not match ``model``.
    """
    raise NotBuiltError("FAI-1", "codec.parse_record")


def canonicalize(record: Record, *, exclude: Collection[str] = ()) -> bytes:
    """Return the RFC 8785 canonical JSON bytes of ``record``.

    Args:
        record: Any eviSeal record model.
        exclude: Top-level JSON field names to leave out, such as "signature"
            when building the signing input.

    Raises:
        RecordFormatError: If the record holds a value JCS cannot encode exactly.
    """
    raise NotBuiltError("FAI-1", "codec.canonicalize")


def record_digest(record: Record, *, exclude: Collection[str] = ()) -> str:
    """Return the SHA-256 hex digest of ``canonicalize(record, exclude=exclude)``."""
    raise NotBuiltError("FAI-1", "codec.record_digest")


def digest_bytes(data: bytes) -> str:
    """Return the SHA-256 hex digest of ``data``."""
    raise NotBuiltError("FAI-1", "codec.digest_bytes")


def digest_stream(
    stream: BinaryIO, *, chunk_size: int = DEFAULT_CHUNK_SIZE, max_bytes: int | None = None
) -> tuple[str, int]:
    """Hash a binary stream in fixed-size chunks.

    Args:
        stream: Open binary stream, read from its current position to the end.
        chunk_size: Bytes read per step.
        max_bytes: Stop with UnsafeInputError once more than this many bytes
            have been read. None means no limit.

    Returns:
        The SHA-256 hex digest and the number of bytes read.

    Raises:
        UnsafeInputError: If the stream is longer than ``max_bytes``.
    """
    raise NotBuiltError("FAI-1", "codec.digest_stream")


def sign[T: SignedRecord](record: T, key: SigningKey) -> T:
    """Return a copy of ``record`` with signer_key_id and signature set by ``key``.

    Raises:
        SigningError: If signing fails. The caller must publish nothing.
    """
    raise NotBuiltError("FAI-1", "codec.sign")


def verify(record: SignedRecord, key: VerificationKey) -> CheckResult:
    """Check the signature on ``record`` with an authorized public key.

    The caller picks ``key`` from its trusted key ring by signer_key_id and
    checks the key's role first. A key that the ring does not hold gives
    Inconclusive in the caller (scenario T4); a signature that fails with the
    right key gives Failed (scenario T3).
    """
    raise NotBuiltError("FAI-1", "codec.verify")
