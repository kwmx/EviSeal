"""Tests for the build side of the custody chain: entry_hash, append, checkpoint.

The chain rules come from A4 section 3.2: entry 1 links to 64 zeros, every later
entry holds the hash of the previous signed entry, and a checkpoint names the
last entry. ``links_and_signatures_hold`` below is a small test-only check; the
real verifier is custody.check_chain (task SAE-3).

Owner: Faisal Alhisan (@kwmx)
Design: A4 section 3.2, docs/records.md (custody chain)
"""

from collections.abc import Sequence

import pytest

from eviseal.core import codec, custody
from eviseal.core.constants import ZERO_HASH
from eviseal.core.custody import CustodyEvent
from eviseal.core.errors import RecordFormatError, SigningError
from eviseal.core.keys import KeyRole, SigningKey, generate_signing_key
from eviseal.core.records import CustodyAction, CustodyEntry, CustodyResult
from eviseal.core.results import CheckStatus


@pytest.fixture(scope="module")
def system_key() -> SigningKey:
    return generate_signing_key("system-test", KeyRole.SYSTEM)


@pytest.fixture(scope="module")
def checkpoint_key() -> SigningKey:
    return generate_signing_key("checkpoint-test", KeyRole.CHECKPOINT)


def event(case_id: str = "case-001", action: CustodyAction = CustodyAction.REQUEST) -> CustodyEvent:
    return CustodyEvent(
        case_id=case_id,
        time="2026-12-12T09:30:00Z",
        actor="investigator.one",
        action=action,
        result=CustodyResult.SUCCESS,
        item_id="item-001",
        version=1,
        request_id="request-001",
        details={"note": "test"},
    )


def build_log(key: SigningKey, length: int) -> list[CustodyEntry]:
    log: list[CustodyEntry] = []
    for _ in range(length):
        log.append(custody.append(log, event(), key))
    return log


def links_and_signatures_hold(log: Sequence[CustodyEntry], key: SigningKey) -> bool:
    previous = ZERO_HASH
    for number, entry in enumerate(log, start=1):
        verified = codec.verify(entry, key.verification_key()).status is CheckStatus.VERIFIED
        if not verified or entry.entry_number != number or entry.previous_entry_hash != previous:
            return False
        previous = custody.entry_hash(entry)
    return True


def test_first_entry_links_to_zero_hash(system_key: SigningKey) -> None:
    first = custody.append([], event(), system_key)
    assert (first.entry_number, first.previous_entry_hash) == (1, ZERO_HASH)
    assert first.signer_key_id == "system-test"
    assert first.details == {"note": "test"}


def test_each_entry_links_to_the_previous_signed_entry(system_key: SigningKey) -> None:
    log = build_log(system_key, 5)
    assert [entry.entry_number for entry in log] == [1, 2, 3, 4, 5]
    assert links_and_signatures_hold(log, system_key)


def test_tip_alone_gives_the_same_next_entry(system_key: SigningKey) -> None:
    log = build_log(system_key, 3)
    from_full = custody.append(log, event(), system_key)
    from_tip = custody.append(log[-1:], event(), system_key)
    assert from_full == from_tip


def test_entry_hash_covers_the_signature(system_key: SigningKey) -> None:
    entry = custody.append([], event(), system_key)
    assert custody.entry_hash(entry) == codec.record_digest(entry)
    unsigned = CustodyEntry.model_validate({**entry.model_dump(mode="json"), "signature": None})
    assert custody.entry_hash(unsigned) != custody.entry_hash(entry)


def test_changing_an_old_entry_breaks_the_next_link(system_key: SigningKey) -> None:
    log = build_log(system_key, 3)
    altered = CustodyEntry.model_validate(
        {**log[1].model_dump(mode="json"), "actor": "someone.else"}
    )
    assert custody.entry_hash(altered) != log[2].previous_entry_hash


def test_event_from_another_case_is_refused(system_key: SigningKey) -> None:
    log = build_log(system_key, 1)
    with pytest.raises(ValueError, match="cannot follow"):
        custody.append(log, event(case_id="case-002"), system_key)


def test_malformed_event_is_a_format_error(system_key: SigningKey) -> None:
    bad = CustodyEvent(
        case_id="case-001",
        time="2026-12-12T09:30:00Z",
        actor="not a valid name",
        action=CustodyAction.INTAKE,
        result=CustodyResult.SUCCESS,
    )
    with pytest.raises(RecordFormatError, match="actor"):
        custody.append([], bad, system_key)


def test_only_system_keys_sign_entries(checkpoint_key: SigningKey) -> None:
    with pytest.raises(SigningError):
        custody.append([], event(), checkpoint_key)


def test_checkpoint_names_the_last_entry(
    system_key: SigningKey, checkpoint_key: SigningKey
) -> None:
    log = build_log(system_key, 4)
    signed = custody.checkpoint(
        log, checkpoint_key, issuer="eviseal-central", issue_time="2026-12-12T10:00:00Z"
    )
    assert (signed.case_id, signed.entry_number) == ("case-001", 4)
    assert signed.entry_hash == custody.entry_hash(log[-1])
    result = codec.verify(signed, checkpoint_key.verification_key())
    assert result.status is CheckStatus.VERIFIED


def test_checkpoint_needs_a_log_and_a_checkpoint_key(system_key: SigningKey) -> None:
    with pytest.raises(ValueError, match="at least one"):
        custody.checkpoint(
            [], system_key, issuer="eviseal-central", issue_time="2026-12-12T10:00:00Z"
        )
    with pytest.raises(SigningError):
        custody.checkpoint(
            build_log(system_key, 1),
            system_key,
            issuer="eviseal-central",
            issue_time="2026-12-12T10:00:00Z",
        )
