"""Receiver flow orchestration: from received ZIP to committed decision.

``run_verify`` follows A4 view 05 in order:
    1. Load the trusted inputs with load_inputs: the policy, the key ring, the
       roster and the receiver's signing key with its passphrase. Any problem
       ends with an input error before the ZIP is touched, so a run never
       screens for minutes and then stops on a mistyped passphrase.
    2. Freeze and hash the exact ZIP (screen). Missing, unreadable or oversized
       input ends with an input error and no decision.
    3. Screen paths and limits. Unsafe structure is recorded as Failed checks
       (S1 to S3) and leads to Reject; the run still signs and commits.
    4. Verify signatures, member list, count, root, hashes and custody chain.
    5. Check transfer context, grants, roles, history and image claims.
    6. Decide (decision), build and hash the report (report).
    7. Sign the receipt (eviseal.core.receipt) and commit durably (store).
    8. Publish only after the commit succeeds; return the decision's exit code.

How a run ends early (docs/records.md, checks in a report and freeze decisions):

- The screen fails: every other required check is not_reached.
- The manifest signature does not verify: nothing in the ZIP is
  authenticated, so every later check is not_reached, and the receipt and
  commit carry no case, sender or transfer ID.
- The manifest is missing, or a record member that arrived intact does not
  parse: exit 2, as for any malformed ZIP. Nothing is committed.
- A record member that arrived intact reads back from the frozen copy as
  other bytes than its manifest row lists: the copy changed after the
  screen, a fault on the receiver's side. StorageError, exit 1, and nothing
  is committed or published (#66).
- A record member that is missing or arrived changed (package_members fails
  for it): the checks that read it are not_reached, and the other checks
  still run. P8 needs this: history still reports F0 after T1.
- The same authenticated sender and transfer ID with the same archive (X1):
  the saved result is returned, and nothing new is committed. If the first
  run's report or receipt was never published, it is written now from the
  saved run (#66).
- Another archive under a held pair (X2): transfer_context fails, and the
  Reject is committed without reserving the pair again.

Owner: Saeed Alzahrani (@salza93), tasks SAE-2 (load_inputs) and SAE-3
Design: A4 views 05, 06 and 09
"""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

from eviseal.cli.context import check_context
from eviseal.cli.history import HISTORY_CHECK, CheckpointTrust, HistoryResult, check_history
from eviseal.cli.policy import (
    CATALOGUE,
    ReceiverPolicy,
    build_roster,
    load_key_ring,
    load_policy,
)
from eviseal.cli.report import NOT_REACHED, ItemKey, Row, build_report, not_reached
from eviseal.cli.screen import SCREEN_CHECK, Screened, read_member, screen_zip
from eviseal.cli.store import Attempt, Commit, ReceiverState, ReceiverStore, TransferRecord
from eviseal.core import approval, codec, custody, ext4, package
from eviseal.core.approval import Roster
from eviseal.core.clock import Clock, SystemClock, format_timestamp
from eviseal.core.errors import (
    KeyMaterialError,
    RecordFormatError,
    StorageError,
    UnsafeInputError,
)
from eviseal.core.keys import KeyRing, KeyRole, SigningKey, load_signing_key, read_passphrase
from eviseal.core.package import ObservedFile
from eviseal.core.receipt import sign_receipt
from eviseal.core.records import (
    Approval,
    CustodyAction,
    CustodyEntry,
    ExtractionClaim,
    GrantAction,
    IntakeCertificate,
    Inventory,
    Manifest,
    PackageMember,
    SignedRecord,
)
from eviseal.core.results import CheckResult, CheckStatus, ExitCode

# Environment variable that may hold the receiver key's passphrase. Without it,
# the passphrase is asked for at the terminal. It is never a command-line argument.
# This is the variable's name, not a secret.
RECEIVER_KEY_PASSPHRASE_ENV: Final = "EVISEAL_RECEIVER_KEY_PASSPHRASE"  # noqa: S105

# The checks that report on one exhibit row (docs/records.md, checks in a report).
_GRANT_CHECKS: Final = (approval.LEADER_CHECK, approval.REQUEST_CHECK, approval.ITEM_CHECK)


@dataclass(frozen=True)
class ReceiverInputs:
    """Everything the receiver trusts, loaded before the ZIP is frozen.

    Attributes:
        policy: The receiving team's policy.
        keys: Public keys trusted for the roles the policy gives them.
        roster: The case roster from the policy, for the grant checks.
        signing_key: The receiving team's private key, used for the receipt.
    """

    policy: ReceiverPolicy
    keys: KeyRing
    roster: Roster
    signing_key: SigningKey


def load_inputs(policy_path: Path, signing_key_path: Path) -> ReceiverInputs:
    """Load the policy, trusted keys, roster and receiver key, in that order.

    The passphrase comes from RECEIVER_KEY_PASSPHRASE_ENV or a terminal prompt.
    The policy and trusted keys load first, so a broken policy is reported
    before anyone types a passphrase.

    Raises:
        UnsafeInputError: If the policy or a trusted key cannot be used, or the
            receiver key file is missing, unreadable, too large or malformed,
            the passphrase is empty or wrong, or the key's role is not
            receiver. All of these end the run with exit 2.
    """
    policy = load_policy(policy_path)
    keys = load_key_ring(policy, policy_path)
    roster = build_roster(policy)
    if not signing_key_path.is_file():
        raise UnsafeInputError(f"Could not read the receiver key file {signing_key_path}.")
    try:
        passphrase = read_passphrase(env_var=RECEIVER_KEY_PASSPHRASE_ENV)
        signing_key = load_signing_key(signing_key_path, passphrase)
    except KeyMaterialError as exc:
        raise UnsafeInputError(str(exc)) from exc
    if signing_key.role != KeyRole.RECEIVER:
        raise UnsafeInputError(
            f"{signing_key_path} holds a {signing_key.role} key. Use the receiving team's "
            "receiver key, created with 'eviseal keys generate'."
        )
    return ReceiverInputs(policy=policy, keys=keys, roster=roster, signing_key=signing_key)


def run_verify(
    zip_path: Path,
    *,
    policy_path: Path,
    signing_key_path: Path,
    store_dir: Path,
    checkpoint_path: Path | None,
    clock: Clock | None = None,
) -> ExitCode:
    """Verify one exported ZIP and return the exit code for the committed decision.

    Args:
        zip_path: The ZIP exactly as received.
        policy_path: The receiving team's ReceiverPolicy file.
        signing_key_path: The receiving team's private key, used for the receipt.
        store_dir: The durable receiver store.
        checkpoint_path: The separately delivered checkpoint, if one was supplied.
        clock: The receiver's clock, for checkpoint ages and the receipt time.

    Raises:
        UnsafeInputError: If an input cannot be used, the ZIP included (exit 2).
        EvisealError: If signing, the store or the commit fails, or a check is
            not built yet (exit 1). Nothing is committed or published.
    """
    inputs = load_inputs(policy_path, signing_key_path)
    now = (clock or SystemClock()).now()
    with ReceiverStore.open(store_dir) as store:
        attempt = store.new_attempt()
        committed = False
        try:
            outcome = _verify(zip_path, attempt, store, inputs, checkpoint_path, now)
            if isinstance(outcome, Commit):
                store.commit(outcome)
                committed = True
        finally:
            if not committed:
                store.discard(attempt)
        if isinstance(outcome, TransferRecord):
            folder = store.republish(outcome)
            print(
                f"{outcome.decision}: the same archive was verified before, as attempt "
                f"{outcome.attempt_id}. Its report and receipt are in {folder}."
            )
            return outcome.decision.exit_code
        folder = store.publish(outcome)
    decision = outcome.receipt.decision
    print(f"{decision}: the report and receipt are in {folder}.")
    return decision.exit_code


# ---------------------------------------------------------------------------
# Choices Faisal settled on #48.
# ---------------------------------------------------------------------------


def _signed_records(exhibit: "_Exhibit") -> Iterator[tuple[str, type[SignedRecord]]]:
    """The signed record members the signature check verifies for one exhibit.

    The manifest is verified first and custody entries in custody_chain. This
    verifies every signed record the exhibit brings, each row tied to its item:
    its intake certificate (which no other check reads), its grant and, with a
    claim, the records of the claim's source image. The builder stores those
    under the source item, not under the exhibit: its inventory, and its
    intake certificate when the ZIP carries one.
    """
    yield package.certificate_path(*exhibit.item), IntakeCertificate
    if exhibit.row.approval_id is not None:
        yield package.approval_path(exhibit.row.approval_id), Approval
    if exhibit.row.claim is not None:
        source = _claim_source(exhibit.row.claim)
        yield package.inventory_path(*source), Inventory
        yield package.certificate_path(*source), IntakeCertificate


def _claim_source(claim: ExtractionClaim) -> ItemKey:
    """The item and version of the image a claim says the exhibit came from."""
    return claim.source_item_id, claim.source_version


def _receipt_ids(attempt: Attempt, policy: ReceiverPolicy) -> tuple[str, str]:
    """The receipt's receipt_id and receiver_id (#48): the attempt ID and the policy's recipient."""
    return attempt.attempt_id, policy.recipient


# ---------------------------------------------------------------------------
# One run
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Exhibit:
    """An exhibit row of the manifest and the item it is about."""

    row: PackageMember
    item: ItemKey


@dataclass(frozen=True)
class _Checked:
    """What a run found, ready for the report, receipt and commit.

    Attributes:
        rows: Every check row, before filtering to the required checks.
        manifest: The manifest, if its signature verified; otherwise None.
        history: The history result, if the check ran.
        state: The case's saved state, read before the history check.
        conflict: The run that holds the pair with another archive (X2).
    """

    rows: list[Row]
    manifest: Manifest | None = None
    history: HistoryResult | None = None
    state: ReceiverState | None = None
    conflict: TransferRecord | None = None


def _verify(
    zip_path: Path,
    attempt: Attempt,
    store: ReceiverStore,
    inputs: ReceiverInputs,
    checkpoint_path: Path | None,
    now: datetime,
) -> Commit | TransferRecord:
    """Run the checks and return the commit to make, or the saved run for X1."""
    policy = inputs.policy
    screened = screen_zip(zip_path, attempt.frozen_path, policy.zip_limits)
    checked = _check(screened, store, inputs, checkpoint_path, now)
    if isinstance(checked, TransferRecord):
        return checked
    rows = [row for row in checked.rows if row.result.check in policy.required_checks]
    claims = checked.manifest is not None and any(
        row.claim is not None for row in checked.manifest.members
    )
    inapplicable = (
        [ext4.CLAIM_CHECK]
        if checked.manifest is not None
        and not claims
        and ext4.CLAIM_CHECK in policy.required_checks
        else []
    )
    history = checked.history
    report = build_report(
        rows,
        catalogue=CATALOGUE,
        required=policy.required_checks,
        inapplicable=inapplicable,
        archive_sha256=screened.frozen.sha256,
        archive_length=screened.frozen.size,
        policy_version=policy.policy_version,
        roster_version=policy.roster.version,
        checkpoint_sha256=history.checkpoint_sha256 if history is not None else None,
    )
    manifest = checked.manifest
    receipt_id, receiver_id = _receipt_ids(attempt, policy)
    receipt = sign_receipt(
        report,
        receipt_id=receipt_id,
        receiver_id=receiver_id,
        case_id=manifest.case_id if manifest is not None else None,
        transfer_id=manifest.transfer_id if manifest is not None else None,
        time=format_timestamp(now),
        key=inputs.signing_key,
    )
    trusted = history.trusted if history is not None else None
    return Commit(
        attempt=attempt,
        report=report,
        receipt=receipt,
        sender=manifest.sender if manifest is not None else None,
        trusted_checkpoint=trusted,
        state_revision=checked.state.revision if trusted is not None and checked.state else None,
        conflicts_with=checked.conflict.attempt_id if checked.conflict is not None else None,
    )


def _check(
    screened: Screened,
    store: ReceiverStore,
    inputs: ReceiverInputs,
    checkpoint_path: Path | None,
    now: datetime,
) -> _Checked | TransferRecord:
    """Run every check in A4 view 05 order; return the rows, or the saved run for X1."""
    rows = [Row(screened.result)]
    if screened.result.status != CheckStatus.VERIFIED:
        return _Checked(rows + _stopped(inputs.policy, rows, SCREEN_CHECK))
    manifest = _parse(read_member(screened, package.MANIFEST_PATH), package.MANIFEST_PATH, Manifest)
    signature = codec.verify_with_ring(manifest, inputs.keys)
    rows.append(Row(signature))
    if signature.status != CheckStatus.VERIFIED:
        return _Checked(rows + _stopped(inputs.policy, rows, "the manifest signature"))

    # The manifest is authenticated from here on.
    prior = store.find_transfer(manifest.sender, manifest.transfer_id)
    if prior is not None and prior.same_archive(screened.frozen.sha256):
        return prior
    records = _Records(screened, manifest)
    rows.append(Row(package.check_members(screened.observed, manifest)))
    exhibits = [
        _Exhibit(row, (row.item_id, row.version))
        for row in manifest.members
        if row.item_id is not None and row.version is not None
    ]
    verified = _verify_records(exhibits, records, inputs.keys, rows)

    log = records.log()
    if log is None:
        rows.append(not_reached(custody.CHAIN_CHECK, package.MEMBERS_CHECK))
    else:
        rows.append(Row(custody.check_chain(log, manifest.log_excerpt, inputs.keys)))
    chain_verified = rows[-1].result.status == CheckStatus.VERIFIED

    policy = inputs.policy
    rows.append(Row(check_context(manifest, policy.expected_transfer, conflict=prior)))

    state = store.case_state(manifest.case_id)
    history = None
    if log is not None and chain_verified:
        trust = CheckpointTrust(
            frozenset(policy.checkpoint_key_ids), manifest.sender, policy.max_checkpoint_age_s
        )
        history = check_history(
            checkpoint_path,
            case_id=manifest.case_id,
            log=log,
            state=state,
            keys=inputs.keys,
            trust=trust,
            now=now,
        )
        rows.append(Row(history.result))
    else:
        rows.append(not_reached(HISTORY_CHECK, custody.CHAIN_CHECK))

    rows.extend(_grant_rows(exhibits, records, verified, log if chain_verified else None, inputs))
    rows.append(Row(approval.check_actor(manifest.export_actor, inputs.roster)))
    rows.extend(_claim_rows(exhibits, records, verified, screened.observed))
    return _Checked(rows, manifest, history, state, prior)


def _stopped(policy: ReceiverPolicy, rows: Sequence[Row], step: str) -> list[Row]:
    """not_reached rows for every required check that has no row yet."""
    done = {row.result.check for row in rows}
    return [not_reached(check, step) for check in policy.required_checks if check not in done]


# ---------------------------------------------------------------------------
# Record members
# ---------------------------------------------------------------------------


class _Records:
    """Record members of an authenticated manifest that arrived intact.

    A member counts as intact when its measured size and digest match its
    manifest row. A member that is missing or changed is reported by
    package_members, and the checks that need it get not_reached. The bytes
    read back for parsing are checked against the row again, so they are the
    ones the manifest signs even if the frozen copy changed after the screen.
    """

    def __init__(self, screened: Screened, manifest: Manifest) -> None:
        """Index the members whose bytes match their manifest rows."""
        observed = {row.path: row for row in screened.observed}
        self._screened = screened
        self._rows = {row.path: row for row in manifest.members}
        self.listed = frozenset(self._rows)
        self._intact = {
            row.path
            for row in manifest.members
            if (found := observed.get(row.path)) is not None
            and (found.size, found.sha256) == (row.size, row.sha256)
        }

    def intact(self, path: str) -> bool:
        """Return True if the member at ``path`` arrived exactly as its row says."""
        return path in self._intact

    def get[T: SignedRecord](self, path: str, model: type[T]) -> T | None:
        """Return the parsed record at ``path``, or None if it did not arrive intact."""
        if path not in self._intact:
            return None
        return _parse(self._read(path), path, model)

    def log(self) -> list[CustodyEntry] | None:
        """Return the custody log, or None if it did not arrive intact."""
        path = package.CUSTODY_LOG_PATH
        if path not in self._intact:
            return None
        data = self._read(path)
        try:
            return package.parse_custody_log(data)
        except RecordFormatError as exc:
            raise UnsafeInputError(f"The ZIP's {path} is not a valid custody log. {exc}") from exc

    def _read(self, path: str) -> bytes:
        """Read an intact member again and check it still matches its manifest row.

        Raises:
            StorageError: If the frozen copy no longer holds the bytes the
                screen measured (exit 1, nothing committed or published).
        """
        row = self._rows[path]
        data = read_member(self._screened, path)
        if data is None or (len(data), codec.digest_bytes(data)) != (row.size, row.sha256):
            raise StorageError(
                f"The frozen copy's {path} no longer matches its manifest row: the copy "
                "changed after the screen. Nothing was committed; verify the ZIP again."
            )
        return data


def _parse[T: SignedRecord](data: bytes | None, path: str, model: type[T]) -> T:
    """Parse a record member; a missing or malformed one is a malformed ZIP (exit 2)."""
    if data is None:
        raise UnsafeInputError(f"The ZIP has no {path}.")
    try:
        return codec.parse_record(data, model)
    except RecordFormatError as exc:
        raise UnsafeInputError(f"The ZIP's {path} is not a valid {model.__name__}. {exc}") from exc


def _verify_records(
    exhibits: Sequence[_Exhibit], records: _Records, keys: KeyRing, rows: list[Row]
) -> dict[str, SignedRecord]:
    """Add a signature row for each signed record an exhibit brings; return the verified ones."""
    verified: dict[str, SignedRecord] = {}
    seen: set[str] = set()
    for exhibit in exhibits:
        for path, model in _signed_records(exhibit):
            # A source image's records can serve several exhibits, and the
            # image can be an exhibit too: verify each member once.
            if path in seen:
                continue
            seen.add(path)
            record = records.get(path, model)
            if record is None:
                continue
            result = codec.verify_with_ring(record, keys)
            rows.append(Row(result, exhibit.item))
            if result.status == CheckStatus.VERIFIED:
                verified[path] = record
    return verified


# ---------------------------------------------------------------------------
# Grants and claims, one set of rows per exhibit
# ---------------------------------------------------------------------------


def _grant_rows(
    exhibits: Sequence[_Exhibit],
    records: _Records,
    verified: Mapping[str, SignedRecord],
    log: Sequence[CustodyEntry] | None,
    inputs: ReceiverInputs,
) -> list[Row]:
    """The approval_leader, approval_request and approval_item rows for every exhibit."""
    if not exhibits:
        return [
            not_reached(check, "the manifest, which lists no exhibits") for check in _GRANT_CHECKS
        ]
    rows: list[Row] = []
    for exhibit in exhibits:
        item, grant_id = exhibit.item, exhibit.row.approval_id
        path = package.approval_path(grant_id) if grant_id is not None else None
        if path is None or path not in records.listed:
            rows.append(
                Row(
                    CheckResult.failed(
                        approval.ITEM_CHECK,
                        "A2",
                        f"Exhibit {item[0]} version {item[1]} carries no grant.",
                    ),
                    item,
                )
            )
            rows += _item_not_reached(
                (approval.LEADER_CHECK, approval.REQUEST_CHECK), "approval_item", item
            )
            continue
        grant = verified.get(path)
        if not isinstance(grant, Approval):
            step = "the grant's signature" if records.intact(path) else package.MEMBERS_CHECK
            rows += _item_not_reached(_GRANT_CHECKS, step, item)
            continue
        rows.append(Row(approval.check_leader(grant, inputs.roster), item))
        rows.append(_request_row(grant, log, item))
        rows.append(Row(_item_row(grant, item), item))
    return rows


def _item_row(grant: Approval, item: ItemKey) -> CheckResult:
    """match_item for an export, with A3 reported as A3r: the receiver found it in a ZIP."""
    result = approval.match_item(grant, *item, GrantAction.EXPORT)
    if result.reason == "A3":
        return result.model_copy(update={"reason": "A3r"})
    return result


def _request_row(grant: Approval, log: Sequence[CustodyEntry] | None, item: ItemKey) -> Row:
    """Match the grant with the logged request that has its request_id.

    The log is used only when custody_chain verified it, because the request
    event must be signed and in the chain.
    """
    if log is None:
        return _item_not_reached((approval.REQUEST_CHECK,), custody.CHAIN_CHECK, item)[0]
    events = [entry for entry in log if entry.request_id == grant.request_id]
    requests = [entry for entry in events if entry.action == CustodyAction.REQUEST]
    if not events:
        return Row(
            CheckResult.failed(
                approval.REQUEST_CHECK,
                "request_mismatch",
                f"No entry in the custody log records request {grant.request_id} of approval "
                f"{grant.approval_id}.",
            ),
            item,
        )
    return Row(approval.match_request(grant, (requests or events)[0]), item)


def _claim_rows(
    exhibits: Sequence[_Exhibit],
    records: _Records,
    verified: Mapping[str, SignedRecord],
    observed: Sequence[ObservedFile],
) -> list[Row]:
    """The image_claim rows: one per exhibit with a claim, from ext4.check_claim.

    No claim at all makes the check inapplicable instead. The claim is checked
    against the verified inventory of its source image, with that image's
    verified intake certificate when the ZIP carries one. The certificate
    gives the coverage, so without it a path the inventory does not list stays
    I1b (Inconclusive).
    """
    sizes = {row.path: row for row in observed}
    rows: list[Row] = []
    for exhibit in exhibits:
        row, item = exhibit.row, exhibit.item
        if row.claim is None:
            continue
        source = _claim_source(row.claim)
        path = package.inventory_path(*source)
        inventory = verified.get(path)
        copy = sizes.get(row.path)
        if not isinstance(inventory, Inventory) or copy is None:
            step = "the inventory's signature" if records.intact(path) else package.MEMBERS_CHECK
            rows += _item_not_reached((ext4.CLAIM_CHECK,), step, item)
            continue
        certificate = verified.get(package.certificate_path(*source))
        if not isinstance(certificate, IntakeCertificate):
            certificate = None
        rows.append(Row(ext4.check_claim(row.claim, inventory, copy, certificate), item))
    return rows


def _item_not_reached(checks: Sequence[str], step: str, item: ItemKey) -> list[Row]:
    """not_reached rows about one exhibit, for checks that could not run on it."""
    return [
        Row(CheckResult.inconclusive(check, NOT_REACHED, f"The run stopped at {step}."), item)
        for check in checks
    ]
