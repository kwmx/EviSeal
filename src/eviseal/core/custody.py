"""CustodyChain: the hash-linked, signed custody log of a case.

This is the CustodyChain interface from A4 view 07. The server uses the build
side to append events and issue checkpoints. The companion CLI uses check_chain
to confirm a ZIP's log from entry 1 to the tip that the manifest signs.

Chain rules (A4 section 3.2):
    Each entry holds the SHA-256 of the previous signed entry, signature
    included. Entry 1 uses ZERO_HASH.
    The manifest signs the last entry number and hash, so a removed final entry
    is detected even when the earlier links are intact (scenario T7).
    A checkpoint is a separately signed record of the case, sequence and entry
    hash. It travels outside the ZIP.

Split of work (A4 section 8):
    entry_hash, append, checkpoint  Faisal, task FAI-2
    check_chain                     Saeed, task SAE-3, built on entry_hash and
                                    codec.verify so no hashing rule is written twice

Owner: Faisal Alhisan (@kwmx) and Saeed Alzahrani (@salza93)
Design: A4 section 3.2, views 06 and 07, docs/records.md (custody)
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from pydantic import ValidationError

from eviseal.core import codec
from eviseal.core.constants import FIRST_ENTRY_NUMBER, ZERO_HASH
from eviseal.core.errors import NotBuiltError, RecordFormatError
from eviseal.core.keys import KeyRing, SigningKey
from eviseal.core.records import (
    Checkpoint,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    JsonScalar,
    LogExcerpt,
)
from eviseal.core.results import CheckResult


@dataclass(frozen=True)
class CustodyEvent:
    """An event before it is numbered, linked to the log and signed.

    ``case_id`` names the log the event belongs to, which append needs even
    when the log is still empty. ``time`` is a record timestamp from
    eviseal.core.clock.format_timestamp.
    """

    case_id: str
    time: str
    actor: str
    action: CustodyAction
    result: CustodyResult
    item_id: str | None = None
    version: int | None = None
    request_id: str | None = None
    details: Mapping[str, JsonScalar] = field(default_factory=dict)


def entry_hash(entry: CustodyEntry) -> str:
    """Return the SHA-256 hex digest of the canonical entry, signature included.

    This is the value the next entry stores as previous_entry_hash, the value a
    manifest signs as last_entry_hash and the value a checkpoint names.
    """
    return codec.record_digest(entry)


def append(log: Sequence[CustodyEntry], event: CustodyEvent, key: SigningKey) -> CustodyEntry:
    """Number, link and sign ``event`` as the next entry after ``log``.

    ``log`` is the case's log in order, possibly empty. Only its last entry is
    read, so the caller may pass the whole log or just its current tip. The
    caller stores the returned entry; this function does no I/O.

    Raises:
        ValueError: If ``event.case_id`` differs from the case of the log.
        RecordFormatError: If an event field breaks the record format, such as
            an actor name outside the identifier alphabet.
        SigningError: If ``key`` is not a system key, or signing fails.
    """
    if log:
        tip = log[-1]
        if tip.case_id != event.case_id:
            raise ValueError(
                f"An event for case {event.case_id} cannot follow the log of case {tip.case_id}."
            )
        entry_number, previous = tip.entry_number + 1, entry_hash(tip)
    else:
        entry_number, previous = FIRST_ENTRY_NUMBER, ZERO_HASH

    try:
        unsigned = CustodyEntry(
            signer_key_id=key.key_id,
            case_id=event.case_id,
            entry_number=entry_number,
            previous_entry_hash=previous,
            time=event.time,
            actor=event.actor,
            action=event.action,
            result=event.result,
            item_id=event.item_id,
            version=event.version,
            request_id=event.request_id,
            details=dict(event.details),
        )
    except ValidationError as exc:
        raise RecordFormatError(codec.describe_validation_error(CustodyEntry, exc)) from exc
    return codec.sign(unsigned, key)


def checkpoint(
    log: Sequence[CustodyEntry], key: SigningKey, *, issuer: str, issue_time: str
) -> Checkpoint:
    """Sign a checkpoint for the last entry of ``log``.

    As with ``append``, only the last entry is read.

    Raises:
        ValueError: If ``log`` is empty. There is no tip to vouch for.
        SigningError: If ``key`` is not a checkpoint key, or signing fails.
    """
    if not log:
        raise ValueError("A checkpoint needs at least one custody entry.")
    tip = log[-1]
    unsigned = Checkpoint(
        signer_key_id=key.key_id,
        case_id=tip.case_id,
        issuer=issuer,
        issue_time=issue_time,
        entry_number=tip.entry_number,
        entry_hash=entry_hash(tip),
    )
    return codec.sign(unsigned, key)


def check_chain(log: Sequence[CustodyEntry], tip: LogExcerpt, keys: KeyRing) -> CheckResult:
    """Check signatures and links from entry 1 to the manifest's signed tip.

    Returns Failed for a broken link, a bad signature, a gap or a tip mismatch,
    and Inconclusive when a signer's key is not in ``keys``.
    """
    raise NotBuiltError("SAE-3", "custody.check_chain")
