"""The history check: is the exported log current (A4 view 06)?

The checkpoint is the server's signed statement of a case log's tip. It
travels outside the ZIP, so the receiver can tell an older export from a
current one. check_history validates the checkpoint, then compares
authenticated hashes for the same case and entry number across the receiver
store's saved hashes, the checkpoint and the ZIP's verified custody log.

Order of the checks (docs/records.md, checks in a report). A proven fork comes
first, because no checkpoint problem or age makes an authenticated hash less
authentic:

    F5   Failed        the verified log contradicts a saved hash, on every path
    F0   Inconclusive  no checkpoint supplied, and none saved for the case
    P3   Inconclusive  no checkpoint supplied, and the saved one is too old
    F2   Inconclusive  the checkpoint is malformed, unsigned, signed by a key
                       that is not a pinned checkpoint key, fails its
                       signature, names another case or another issuer
    F3   Inconclusive  signed by a trusted key that is not a checkpoint key,
                       such as the system key: the package's own log tip
                       offered as the checkpoint
    F5   Failed        the authenticated checkpoint contradicts a saved hash or
                       the log, even when it is too old or dated ahead
    F1   Inconclusive  older than max_checkpoint_age_s, or dated in the future
    F4   Inconclusive  older than the highest checkpoint already trusted
    P2a  Inconclusive  the log ends before the checkpoint and before the last
                       accepted checkpoint
    P1   Inconclusive  the log ends before the checkpoint
    N2   Verified      the verified log reaches the checkpoint and matches it

A checkpoint problem never ends the run (exit 2 is for the ZIP, policy and
keys only), so a checkpoint file that cannot be read or is over
MAX_CHECKPOINT_BYTES is F2 as well. P2b is Not run for the pilot (#41): a checkpoint holds only an
entry number and hash, and nothing in the pilot format proves that a later
export superseded this one. Such an export gets P2a or P1, so it is held.

A supplied checkpoint that passes F2, F3 and F1 and proves no fork comes back
as HistoryResult.trusted. The verifier passes it to the store's commit, which
saves it even after Hold or Reject and moves last_accepted only on Accept.

The check name is defined here, where the check is built, and
eviseal.cli.policy imports it. This module takes the policy values as a
CheckpointTrust and never imports the policy module, which would be an import
cycle.

Owner: Saeed Alzahrani (@salza93), task SAE-4
Design: A4 view 06 and section A.4, docs/records.md (custody, checks in a report)
"""

import hmac
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

from eviseal.cli.store import ReceiverState
from eviseal.core import codec, custody
from eviseal.core.clock import parse_timestamp
from eviseal.core.constants import MAX_RECORD_MEMBER_BYTES
from eviseal.core.errors import RecordFormatError, TooLargeError, UnsafeInputError
from eviseal.core.files import read_limited
from eviseal.core.keys import KeyRing
from eviseal.core.records import Checkpoint, CustodyEntry
from eviseal.core.results import CheckResult, CheckStatus

# Check name in a VerificationReport (docs/records.md, checks in a report).
HISTORY_CHECK: Final = "history"
# The largest checkpoint file read: the same cap as a record member.
MAX_CHECKPOINT_BYTES: Final = MAX_RECORD_MEMBER_BYTES


@dataclass(frozen=True)
class CheckpointTrust:
    """What the receiver policy says about checkpoints.

    Attributes:
        key_ids: The pinned checkpoint key IDs (the policy's checkpoint_key_ids).
        issuer: The issuer a checkpoint must name: the sender that the
            manifest authenticates (#41). The server uses the same ID for both.
        max_age_s: The oldest a checkpoint may be, in seconds, inclusive.
    """

    key_ids: frozenset[str]
    issuer: str
    max_age_s: int


@dataclass(frozen=True)
class HistoryResult:
    """The history row and what the verifier does with the checkpoint.

    Attributes:
        result: The history check's row for the report.
        trusted: The supplied checkpoint to save at commit, or None.
        checkpoint_sha256: Digest of the authenticated checkpoint the check
            compared with the log, for the report's checkpoint_sha256, or None.
    """

    result: CheckResult
    trusted: Checkpoint | None = None
    checkpoint_sha256: str | None = None


def check_history(
    supplied: bytes | Path | None,
    *,
    case_id: str,
    log: Sequence[CustodyEntry],
    state: ReceiverState,
    keys: KeyRing,
    trust: CheckpointTrust,
    now: datetime,
) -> HistoryResult:
    """Check the checkpoint against the saved state and the verified log.

    Args:
        supplied: The checkpoint file, as its path or its bytes, or None when
            none was supplied. A path is read here, up to MAX_CHECKPOINT_BYTES.
        case_id: The case the manifest authenticates.
        log: The ZIP's custody log, which custody_chain verified. When that
            check does not verify, the verifier reports history as
            not_reached instead of calling this.
        state: The receiver store's state for ``case_id``, read at the start
            of the run.
        keys: The receiver's trusted key ring.
        trust: The policy's checkpoint settings.
        now: The receiver's current time, timezone-aware.

    Raises:
        ValueError: If ``state`` belongs to another case.
    """
    if state.case_id != case_id:
        raise ValueError(f"The saved state is for case {state.case_id}, not case {case_id}.")
    log_hashes = {entry.entry_number: custody.entry_hash(entry) for entry in log}
    # The saved hashes and the verified log need no checkpoint: compare them first,
    # so no checkpoint problem can hide a proven fork.
    fork = _saved_fork(state, log_hashes)
    if fork is not None:
        return HistoryResult(fork)
    if supplied is None:
        return _use_saved(state, len(log), trust, now)
    checkpoint = _read(supplied)
    if isinstance(checkpoint, CheckResult):
        return HistoryResult(checkpoint)
    problem = _authenticate(checkpoint, case_id, keys, trust)
    if problem is not None:
        return HistoryResult(problem)
    # The checkpoint's hash is authentic whatever its age, so a fork it proves
    # outranks F1.
    digest = codec.record_digest(checkpoint)
    fork = _checkpoint_fork(checkpoint, state, log_hashes)
    if fork is not None:
        return HistoryResult(fork, None, digest)
    stale = _check_age(checkpoint, trust, now)
    if stale is not None:
        return HistoryResult(stale, None, digest)
    return HistoryResult(_freshness(checkpoint, len(log), state), checkpoint, digest)


def _use_saved(
    state: ReceiverState, tip: int, trust: CheckpointTrust, now: datetime
) -> HistoryResult:
    """With no checkpoint supplied, fall back to the highest one already trusted.

    Its hash was compared with the log as one of the saved hashes, and it is
    not returned for saving again.
    """
    saved = state.highest_trusted
    if saved is None:
        return HistoryResult(
            _inconclusive(
                "F0", f"No checkpoint was supplied, and none is saved for case {state.case_id}."
            )
        )
    age = _age(saved, now)
    if not 0 <= age <= trust.max_age_s:
        return HistoryResult(
            _inconclusive(
                "P3",
                f"No checkpoint was supplied, and the saved checkpoint at entry "
                f"{saved.entry_number} is {age} seconds old, over the maximum of "
                f"{trust.max_age_s}.",
            )
        )
    return HistoryResult(_freshness(saved, tip, state), None, codec.record_digest(saved))


def _read(supplied: bytes | Path) -> Checkpoint | CheckResult:
    if isinstance(supplied, Path):
        try:
            supplied = read_limited(supplied, MAX_CHECKPOINT_BYTES)
        except TooLargeError:
            return _inconclusive(
                "F2",
                f"The checkpoint file is larger than the {MAX_CHECKPOINT_BYTES:,}-byte limit.",
            )
        except UnsafeInputError:
            return _inconclusive("F2", "The checkpoint file cannot be read.")
    try:
        return codec.parse_record(supplied, Checkpoint)
    except RecordFormatError as exc:
        return _inconclusive("F2", f"The checkpoint file is not a valid checkpoint: {exc}")


def _authenticate(
    checkpoint: Checkpoint, case_id: str, keys: KeyRing, trust: CheckpointTrust
) -> CheckResult | None:
    """Return F2 or F3 if the checkpoint is not a signed statement for this case, else None."""
    signer = checkpoint.signer_key_id
    if checkpoint.signature is None:
        return _inconclusive("F2", f"The checkpoint signed by {signer} has no signature.")
    if signer not in trust.key_ids:
        if signer in keys:
            return _inconclusive(
                "F3",
                f"The checkpoint is signed by {signer}, a trusted key that is not a checkpoint "
                "key. The package's own log tip is not an independent checkpoint.",
            )
        return _inconclusive(
            "F2", f"The checkpoint is signed by {signer}, which is not a pinned checkpoint key."
        )
    signature = codec.verify_with_ring(checkpoint, keys)
    if signature.status != CheckStatus.VERIFIED:
        return _inconclusive(
            "F2", f"The checkpoint's signature does not verify: {signature.message}"
        )
    # Case and issuer are read only after the signature verifies.
    if checkpoint.case_id != case_id:
        return _inconclusive(
            "F2", f"The checkpoint is for case {checkpoint.case_id}, not case {case_id}."
        )
    if checkpoint.issuer != trust.issuer:
        return _inconclusive(
            "F2",
            f"The checkpoint was issued by {checkpoint.issuer}, not by {trust.issuer}.",
        )
    return None


def _check_age(checkpoint: Checkpoint, trust: CheckpointTrust, now: datetime) -> CheckResult | None:
    """Return F1 if the checkpoint is older than the maximum or dated ahead, else None."""
    age = _age(checkpoint, now)
    if age < 0:
        return _inconclusive("F1", f"The checkpoint is dated {-age} seconds in the future.")
    if age > trust.max_age_s:
        return _inconclusive(
            "F1",
            f"The checkpoint is {age} seconds old, over the maximum of {trust.max_age_s}.",
        )
    return None


def _saved_fork(state: ReceiverState, log_hashes: Mapping[int, str]) -> CheckResult | None:
    """Return F5 if the verified log contradicts a hash the receiver already trusts."""
    for number, saved in sorted(state.saved_hashes.items()):
        in_log = log_hashes.get(number)
        if in_log is not None and not hmac.compare_digest(in_log, saved):
            return _fork(f"The ZIP's log entry {number} differs from the saved checkpoint.")
    return None


def _checkpoint_fork(
    checkpoint: Checkpoint, state: ReceiverState, log_hashes: Mapping[int, str]
) -> CheckResult | None:
    """Return F5 if an authenticated checkpoint contradicts a saved hash or the log."""
    number = checkpoint.entry_number
    saved = state.saved_hash(number)
    if saved is not None and not hmac.compare_digest(saved, checkpoint.entry_hash):
        return _fork(f"The checkpoint's hash for entry {number} differs from the saved one.")
    in_log = log_hashes.get(number)
    if in_log is not None and not hmac.compare_digest(in_log, checkpoint.entry_hash):
        return _fork(f"The ZIP's log entry {number} differs from the checkpoint.")
    return None


def _freshness(checkpoint: Checkpoint, tip: int, state: ReceiverState) -> CheckResult:
    """Compare a usable checkpoint that proves no fork with the log's tip and saved state."""
    number = checkpoint.entry_number
    highest, accepted = state.highest_trusted, state.last_accepted
    if highest is not None and number < highest.entry_number:
        return _inconclusive(
            "F4",
            f"The checkpoint is at entry {number}, behind entry {highest.entry_number} "
            "that the receiver already trusts.",
        )
    if tip < number and accepted is not None and tip < accepted.entry_number:
        return _inconclusive(
            "P2a",
            f"The ZIP's log ends at entry {tip}, before the checkpoint at entry {number} and "
            f"the accepted checkpoint at entry {accepted.entry_number}. Nothing proves it was "
            "superseded.",
        )
    if tip < number:
        return _inconclusive(
            "P1",
            f"The checkpoint is at entry {number}, past the ZIP's log, which ends at entry "
            f"{tip}. Nothing proves the export was superseded.",
        )
    return CheckResult.verified(
        HISTORY_CHECK,
        f"The verified log reaches the checkpoint at entry {number}, and its hash matches.",
    )


def _fork(detail: str) -> CheckResult:
    return CheckResult.failed(HISTORY_CHECK, "F5", f"{detail} The case log has forked.")


def _inconclusive(reason: str, message: str) -> CheckResult:
    return CheckResult.inconclusive(HISTORY_CHECK, reason, message)


def _age(checkpoint: Checkpoint, now: datetime) -> int:
    """Whole seconds from the checkpoint's issue time to ``now``, rounded down.

    Rounding down keeps a checkpoint dated even part of a second ahead out of
    bounds, at -1.
    """
    return math.floor((now - parse_timestamp(checkpoint.issue_time)).total_seconds())
