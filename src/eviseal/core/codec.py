"""RecordCodec: canonical JSON, SHA-256 digests and Ed25519 signatures.

This is the RecordCodec interface from A4 view 07. The central server signs with
it and the companion CLI verifies with it, so both ends produce the same bytes
for the same record.

Rules (docs/records.md):
    Canonical bytes are the RFC 8785 (JCS) encoding of the record's JSON form,
    produced with rfc8785 0.1.4. JSON names come from the model aliases.
    A signature covers the canonical bytes of every field except "signature".
    Each record type may be signed only by a key holding the matching role
    (SIGNER_ROLE below), and the verifier checks the same table.
    Digests and signatures are lowercase hex.
    Only JSON records are canonicalized. Evidence bytes are hashed as they are.

Field names passed in ``exclude`` are JSON names, for example "signature" or
"report_sha256".

Owner: Faisal Alhisan (@kwmx), task FAI-1
Design: A4 section 3.1 and view 07, docs/records.md
"""

import hashlib
from collections.abc import Collection, Mapping
from typing import BinaryIO, Final

import rfc8785
from cryptography.exceptions import InvalidSignature
from pydantic import ValidationError

from eviseal.core.errors import RecordFormatError, SigningError, UnsafeInputError
from eviseal.core.keys import KeyRing, KeyRole, SigningKey, VerificationKey
from eviseal.core.records import Record, RecordType, SignedRecord
from eviseal.core.results import CheckResult
from eviseal.core.strict_json import loads_strict

# Read size for hashing streams. Large evidence files are hashed in pieces of
# this size so memory use stays flat whatever the file size.
DEFAULT_CHUNK_SIZE: Final = 1024 * 1024

# Name used in every CheckResult this module returns.
SIGNATURE_CHECK: Final = "signature"

# The key role allowed to sign each signed record type. Signing refuses a key
# with another role, and verification reports such a signature as Failed (T5).
SIGNER_ROLE: Final[Mapping[RecordType, KeyRole]] = {
    RecordType.INTAKE_CERTIFICATE: KeyRole.SYSTEM,
    RecordType.INVENTORY: KeyRole.SYSTEM,
    RecordType.CUSTODY_ENTRY: KeyRole.SYSTEM,
    RecordType.APPROVAL: KeyRole.SYSTEM,
    RecordType.MANIFEST: KeyRole.SYSTEM,
    RecordType.CHECKPOINT: KeyRole.CHECKPOINT,
    RecordType.RECEIPT: KeyRole.RECEIVER,
}


def parse_record[T: Record](data: bytes, model: type[T]) -> T:
    """Parse untrusted JSON bytes into ``model``.

    Use this for every record read from outside the process: ZIP members,
    checkpoint files and stored records. It rejects duplicate object keys,
    floats, NaN and Infinity (eviseal.core.strict_json), then validates under
    the JSON field names only.

    Raises:
        RecordFormatError: If the bytes are not valid UTF-8 JSON, break one of
            the rules above, or do not match ``model``.
    """
    value = loads_strict(data)
    try:
        return model.model_validate(value)
    except ValidationError as exc:
        raise RecordFormatError(_describe_validation_error(model, exc)) from exc


def canonicalize(record: Record, *, exclude: Collection[str] = ()) -> bytes:
    """Return the RFC 8785 canonical JSON bytes of ``record``.

    Args:
        record: Any eviSeal record model.
        exclude: Top-level JSON field names to leave out, such as "signature"
            when building the signing input.

    Raises:
        RecordFormatError: If ``exclude`` names a field the record does not
            have (almost always a typo), or the record holds a value JCS cannot
            encode exactly.
    """
    data = record.model_dump(mode="json", by_alias=True)
    unknown = set(exclude) - data.keys()
    if unknown:
        names = ", ".join(sorted(unknown))
        raise RecordFormatError(
            f"Cannot exclude {names}: {type(record).__name__} has no such field."
        )
    for name in exclude:
        del data[name]
    try:
        return rfc8785.dumps(data)
    except rfc8785.CanonicalizationError as exc:
        raise RecordFormatError(f"{type(record).__name__} cannot be canonicalized: {exc}") from exc


def record_digest(record: Record, *, exclude: Collection[str] = ()) -> str:
    """Return the SHA-256 hex digest of ``canonicalize(record, exclude=exclude)``."""
    return digest_bytes(canonicalize(record, exclude=exclude))


def digest_bytes(data: bytes) -> str:
    """Return the SHA-256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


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
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive.")
    hasher = hashlib.sha256()
    length = 0
    while chunk := stream.read(chunk_size):
        length += len(chunk)
        if max_bytes is not None and length > max_bytes:
            raise UnsafeInputError(f"The input is larger than the {max_bytes}-byte limit.")
        hasher.update(chunk)
    return hasher.hexdigest(), length


def sign[T: SignedRecord](record: T, key: SigningKey) -> T:
    """Return a copy of ``record`` with signer_key_id and signature set by ``key``.

    Any existing signature is replaced. The copy is validated again, so the
    result is always a well-formed record.

    Raises:
        SigningError: If the key's role may not sign this record type, or
            signing fails. The caller must publish nothing.
    """
    required = SIGNER_ROLE.get(record.record_type)
    if required is None:
        raise SigningError(f"{record.record_type} records are not signed.")
    if key.role is not required:
        raise SigningError(
            f"A {key.role} key cannot sign a {record.record_type} record; it needs a "
            f"{required} key."
        )

    data = record.model_dump(mode="json", by_alias=True)
    data["signer_key_id"] = key.key_id
    data["signature"] = None
    try:
        unsigned = type(record).model_validate(data)
        signature = key.private_key.sign(canonicalize(unsigned, exclude={"signature"}))
        data["signature"] = signature.hex()
        return type(record).model_validate(data)
    except (ValidationError, RecordFormatError, ValueError) as exc:
        raise SigningError(f"Could not sign the {record.record_type} record.") from exc


def verify(record: SignedRecord, key: VerificationKey) -> CheckResult:
    """Check the signature on ``record`` with one trusted public key.

    Returns Failed for an unsigned record (P5), a key that does not match
    signer_key_id, a key without the role this record type needs (T5), or a
    signature that does not verify (T3). Returns Verified otherwise.
    """
    label = f"{record.record_type} signed by {record.signer_key_id}"
    if record.signature is None:
        return CheckResult.failed(SIGNATURE_CHECK, "unsigned", f"The {label} has no signature.")
    if key.key_id != record.signer_key_id:
        return CheckResult.failed(
            SIGNATURE_CHECK, "key_mismatch", f"The {label} was checked with key {key.key_id}."
        )
    required = SIGNER_ROLE.get(record.record_type)
    if required is None or required not in key.roles:
        return CheckResult.failed(
            SIGNATURE_CHECK, "T5", f"Key {key.key_id} is not authorized to sign a {label}."
        )
    try:
        key.public_key.verify(
            bytes.fromhex(record.signature), canonicalize(record, exclude={"signature"})
        )
    except InvalidSignature:
        return CheckResult.failed(
            SIGNATURE_CHECK, "T3", f"The signature on the {label} is invalid."
        )
    return CheckResult.verified(SIGNATURE_CHECK, f"The {label} verifies.")


def verify_with_ring(record: SignedRecord, ring: KeyRing) -> CheckResult:
    """Look up the signer in a trusted key ring, then verify.

    A record with no signature fails first (P5), whatever signer ID it names:
    a missing signature is a proven failure, and changing the ID must not turn
    it into missing proof. A signer that the ring does not hold gives
    Inconclusive (T4): without a trusted key the signature cannot be checked,
    which is missing proof rather than a proven failure. Everything else
    follows ``verify``.
    """
    if record.signature is None:
        return CheckResult.failed(
            SIGNATURE_CHECK,
            "unsigned",
            f"The {record.record_type} signed by {record.signer_key_id} has no signature.",
        )
    key = ring.get(record.signer_key_id)
    if key is None:
        return CheckResult.inconclusive(
            SIGNATURE_CHECK,
            "T4",
            f"No trusted key {record.signer_key_id} for the {record.record_type} record.",
        )
    return verify(record, key)


def _describe_validation_error(model: type[Record], exc: ValidationError) -> str:
    """Summarize a validation failure by field location, never by value.

    Values come from untrusted input, so they stay out of the message.
    """
    locations = sorted(
        {".".join(str(part) for part in error["loc"]) for error in exc.errors()} - {""}
    )
    shown = ", ".join(locations[:5]) or "the record as a whole"
    return f"The JSON does not match {model.__name__}: check {shown}."
