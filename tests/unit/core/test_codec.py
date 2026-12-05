"""Tests for canonical JSON, digests, signing, verification and strict parsing.

Known-answer tests pin the libraries to their standards: rfc8785 against the
RFC 8785 examples and Ed25519 against RFC 8032 test vector 1.

Owner: Faisal Alhisan (@kwmx)
Design: docs/records.md (encoding, signing)
"""

import io
import json

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from eviseal.core import codec
from eviseal.core.constants import ZERO_HASH
from eviseal.core.errors import RecordFormatError, SigningError, UnsafeInputError
from eviseal.core.keys import KeyRole, SigningKey, VerificationKey, generate_signing_key
from eviseal.core.records import (
    Checkpoint,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    VerificationReport,
)
from eviseal.core.results import CheckResult, CheckStatus, Decision
from eviseal.core.strict_json import loads_strict

DIGEST = "a" * 64

# RFC 8032 section 7.1, test 1: empty message.
RFC8032_SECRET = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC8032_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC8032_SIGNATURE = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
    "d25bf5f0595bbe24655141438e7a100b"
)


def custody_entry(**overrides: object) -> CustodyEntry:
    """An unsigned first custody entry."""
    fields: dict[str, object] = {
        "signer_key_id": "pending",
        "case_id": "case-001",
        "entry_number": 1,
        "previous_entry_hash": ZERO_HASH,
        "time": "2026-12-12T09:30:00Z",
        "actor": "officer.one",
        "action": CustodyAction.INTAKE,
        "result": CustodyResult.SUCCESS,
        "item_id": "item-001",
        "version": 1,
        "request_id": None,
        "details": {},
    }
    fields.update(overrides)
    return CustodyEntry(**fields)


@pytest.fixture(scope="module")
def system_key() -> SigningKey:
    return generate_signing_key("system-test", KeyRole.SYSTEM)


# ---------------------------------------------------------------------------
# RFC 8785 and RFC 8032 known answers
# ---------------------------------------------------------------------------


def test_rfc8785_string_and_literal_example() -> None:
    # RFC 8785 section 3.2.2 example, without the number array, which eviSeal
    # never uses because records hold no floats. The input string is written
    # with chr() so every character is visible: euro sign, "$", U+000F,
    # line feed, "A", "'", "B", '"', two backslashes, '"' and "/".
    characters = [0x20AC, 0x24, 0x0F, 0x0A, 0x41, 0x27, 0x42, 0x22, 0x5C, 0x5C, 0x22, 0x2F]
    value = {"string": "".join(chr(code) for code in characters), "literals": [None, True, False]}
    expected = (
        b'{"literals":[null,true,false],"string":"'
        + chr(0x20AC).encode("utf-8")
        + b'$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )
    assert rfc8785.dumps(value) == expected


def test_rfc8785_sorts_keys_by_utf16_code_units() -> None:
    # RFC 8785 section 3.2.3: the emoji's surrogate pair (D83D) sorts before U+FB33,
    # although its code point is higher.
    codes = [0x20AC, 0x0D, 0xFB33, 0x31, 0x1F600, 0x80, 0xF6]
    value = {chr(code): f"U+{code:04X}" for code in codes}
    keys = [ord(key) for key in json.loads(rfc8785.dumps(value))]
    assert keys == [0x0D, 0x31, 0x80, 0xF6, 0x20AC, 0x1F600, 0xFB33]


def test_ed25519_rfc8032_vector_one() -> None:
    private_key = Ed25519PrivateKey.from_private_bytes(RFC8032_SECRET)
    public = private_key.public_key().public_bytes_raw()
    assert public.hex() == RFC8032_PUBLIC
    assert private_key.sign(b"").hex() == RFC8032_SIGNATURE


# ---------------------------------------------------------------------------
# Canonical bytes and digests
# ---------------------------------------------------------------------------


def test_canonical_bytes_use_json_names_and_sorted_keys() -> None:
    data = codec.canonicalize(custody_entry())
    assert data.startswith(b'{"action":"intake","actor":"officer.one"')
    assert b'"type":"eviseal.custody-entry"' in data
    assert b'"schema":"eviseal-0.1"' in data
    assert b'"signature":null' in data


def test_canonicalize_excludes_named_fields() -> None:
    assert b'"signature"' not in codec.canonicalize(custody_entry(), exclude={"signature"})


def test_canonicalize_refuses_unknown_exclusion() -> None:
    with pytest.raises(RecordFormatError, match="signatur"):
        codec.canonicalize(custody_entry(), exclude={"signatur"})


def test_record_digest_matches_digest_of_canonical_bytes() -> None:
    entry = custody_entry()
    assert codec.record_digest(entry) == codec.digest_bytes(codec.canonicalize(entry))


def test_digest_bytes_known_value() -> None:
    expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert codec.digest_bytes(b"abc") == expected


def test_digest_stream_reads_in_chunks() -> None:
    data = b"x" * 10_000
    digest, length = codec.digest_stream(io.BytesIO(data), chunk_size=333)
    assert (digest, length) == (codec.digest_bytes(data), 10_000)


def test_digest_stream_enforces_limit() -> None:
    with pytest.raises(UnsafeInputError):
        codec.digest_stream(io.BytesIO(b"x" * 101), max_bytes=100)
    assert codec.digest_stream(io.BytesIO(b"x" * 100), max_bytes=100)[1] == 100


# ---------------------------------------------------------------------------
# Signing and verification
# ---------------------------------------------------------------------------


def test_sign_then_verify(system_key: SigningKey) -> None:
    signed = codec.sign(custody_entry(), system_key)
    assert signed.signer_key_id == "system-test"
    assert signed.signature is not None and len(signed.signature) == 128
    assert codec.verify(signed, system_key.verification_key()).status is CheckStatus.VERIFIED


def test_signature_covers_every_field(system_key: SigningKey) -> None:
    signed = codec.sign(custody_entry(), system_key)
    tampered = CustodyEntry.model_validate(
        {**signed.model_dump(mode="json"), "actor": "someone.else"}
    )
    result = codec.verify(tampered, system_key.verification_key())
    assert (result.status, result.reason) == (CheckStatus.FAILED, "T3")


def test_signature_covers_signer_key_id(system_key: SigningKey) -> None:
    signed = codec.sign(custody_entry(), system_key)
    relabelled = CustodyEntry.model_validate(
        {**signed.model_dump(mode="json"), "signer_key_id": "other-key"}
    )
    other = VerificationKey(
        "other-key", frozenset({KeyRole.SYSTEM}), system_key.private_key.public_key()
    )
    assert codec.verify(relabelled, other).reason == "T3"


def test_unsigned_record_fails() -> None:
    key = generate_signing_key("pending", KeyRole.SYSTEM)
    result = codec.verify(custody_entry(), key.verification_key())
    assert (result.status, result.reason) == (CheckStatus.FAILED, "unsigned")


def test_key_without_role_fails_as_unauthorized(system_key: SigningKey) -> None:
    signed = codec.sign(custody_entry(), system_key)
    checkpoint_only = system_key.verification_key(frozenset({KeyRole.CHECKPOINT}))
    result = codec.verify(signed, checkpoint_only)
    assert (result.status, result.reason) == (CheckStatus.FAILED, "T5")


def test_sign_refuses_wrong_role() -> None:
    checkpoint = Checkpoint(
        signer_key_id="pending",
        case_id="case-001",
        issuer="central-server",
        issue_time="2026-12-12T09:30:00Z",
        entry_number=3,
        entry_hash=DIGEST,
    )
    with pytest.raises(SigningError, match="checkpoint key"):
        codec.sign(checkpoint, generate_signing_key("system-test", KeyRole.SYSTEM))
    signed = codec.sign(checkpoint, generate_signing_key("cp-test", KeyRole.CHECKPOINT))
    assert signed.signer_key_id == "cp-test"


def test_sign_refuses_unsigned_record_type() -> None:
    report = VerificationReport(
        archive_sha256=DIGEST,
        archive_length=10,
        policy_version="pilot-1",
        roster_version="roster-1",
        checkpoint_sha256=None,
        checks=[CheckResult.verified("signature", "ok")],
        inapplicable_checks=[],
        decision=Decision.ACCEPT,
        reasons=[],
    )
    with pytest.raises(SigningError, match="are not signed"):
        codec.sign(report, generate_signing_key("system-test", KeyRole.SYSTEM))  # type: ignore[type-var]


def test_unsigned_record_fails_even_with_unknown_signer() -> None:
    # P5: changing the signer ID to one the ring lacks must not turn a missing
    # signature into missing proof (T4).
    result = codec.verify_with_ring(custody_entry(signer_key_id="not-in-ring"), {})
    assert (result.status, result.reason) == (CheckStatus.FAILED, "unsigned")


def test_verify_with_ring_unknown_signer_is_inconclusive(system_key: SigningKey) -> None:
    signed = codec.sign(custody_entry(), system_key)
    result = codec.verify_with_ring(signed, {})
    assert (result.status, result.reason) == (CheckStatus.INCONCLUSIVE, "T4")
    ring = {system_key.key_id: system_key.verification_key()}
    assert codec.verify_with_ring(signed, ring).status is CheckStatus.VERIFIED


def test_signing_is_stable_across_round_trip(system_key: SigningKey) -> None:
    signed = codec.sign(custody_entry(), system_key)
    reparsed = codec.parse_record(signed.model_dump_json().encode(), CustodyEntry)
    assert codec.canonicalize(reparsed) == codec.canonicalize(signed)
    assert codec.verify(reparsed, system_key.verification_key()).status is CheckStatus.VERIFIED


# ---------------------------------------------------------------------------
# Strict parsing of untrusted JSON
# ---------------------------------------------------------------------------


def entry_json(**changes: object) -> bytes:
    data = custody_entry().model_dump(mode="json")
    data.update(changes)
    return json.dumps(data).encode()


def test_parse_record_accepts_valid_json() -> None:
    assert codec.parse_record(entry_json(), CustodyEntry) == custody_entry()


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": 1, "a": 2}',  # duplicate key
        b'{"a": 1.5}',  # float
        b'{"a": 1e3}',  # exponent counts as a float
        b'{"a": NaN}',  # not JSON
        b'{"a": Infinity}',  # not JSON
        b"\xff\xfe{}",  # not UTF-8
        b"{",  # malformed
        b"[" * 100_000 + b"]" * 100_000,  # too deep
    ],
)
def test_parse_record_rejects_unsafe_json(raw: bytes) -> None:
    with pytest.raises(RecordFormatError):
        codec.parse_record(raw, CustodyEntry)


def test_parse_record_rejects_duplicate_keys_in_nested_objects() -> None:
    raw = entry_json().replace(b'"details": {}', b'"details": {"k": 1, "k": 2}')
    with pytest.raises(RecordFormatError, match="repeats"):
        codec.parse_record(raw, CustodyEntry)


def test_parse_record_rejects_python_field_names() -> None:
    data = json.loads(entry_json())
    data["record_type"] = data.pop("type")
    with pytest.raises(RecordFormatError):
        codec.parse_record(json.dumps(data).encode(), CustodyEntry)


def test_parse_error_never_echoes_values() -> None:
    with pytest.raises(RecordFormatError) as caught:
        codec.parse_record(entry_json(actor="Secret Value With Spaces"), CustodyEntry)
    assert "Secret Value" not in str(caught.value)
    assert "actor" in str(caught.value)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": ' + b"9" * 5000 + b"}",  # past Python's digit limit
        b'{"a": 123456789012345678}',  # 18 digits, longer than any safe integer
        b'{"a": -12345678901234567}',  # 17 digits after the sign
    ],
)
def test_oversized_integers_are_format_errors(raw: bytes) -> None:
    with pytest.raises(RecordFormatError, match="integer"):
        loads_strict(raw)


def test_safe_integer_limits_still_parse() -> None:
    assert loads_strict(b"[9007199254740991, -9007199254740991, 0]") == [
        9007199254740991,
        -9007199254740991,
        0,
    ]
