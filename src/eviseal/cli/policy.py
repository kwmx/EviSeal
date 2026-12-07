"""Receiver policy: the rules, keys and roster a receiving team trusts.

The receiving team writes this JSON file itself (A4 view 03). It names the
transfer the team expects, the checks that must pass, the public keys it
trusts and for which roles, the case roster, the image profiles it accepts and
the ZIP limits. Nothing inside a ZIP can change any of it: the key ring and the
roster are built from this file only (A4 section A.4).

The check catalogue is built from the name constants defined where each check
is built (docs/records.md, checks in a report), so no check name is typed
twice. Modules that build checks never import this module.

Every problem with the policy file or a trusted key file raises
UnsafeInputError, so the run ends with exit 2 before the ZIP is frozen.

Owner: Saeed Alzahrani (@salza93), task SAE-2
Design: A4 view 03 and section A.4, docs/records.md (checks in a report)
"""

from collections.abc import Hashable, Iterable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Final

from pydantic import Field, Strict, StringConstraints, ValidationError

from eviseal.cli.context import CONTEXT_CHECK, ExpectedTransfer
from eviseal.cli.history import HISTORY_CHECK
from eviseal.cli.screen import SCREEN_CHECK, ZipLimits
from eviseal.core import approval, codec, ext4
from eviseal.core.constants import MAX_SAFE_INTEGER
from eviseal.core.custody import CHAIN_CHECK
from eviseal.core.errors import KeyMaterialError, RecordFormatError, TooLargeError, UnsafeInputError
from eviseal.core.files import read_limited
from eviseal.core.keys import KeyRing, KeyRole, VerificationKey, load_verification_key
from eviseal.core.package import MEMBERS_CHECK
from eviseal.core.records import Identifier, ItemVersion, PackageMember, Record
from eviseal.core.strict_json import loads_strict

# Every check the receiver runs, in report order (docs/records.md, checks in a
# report). A report lists its checks rows in this order.
CATALOGUE: Final[tuple[str, ...]] = (
    SCREEN_CHECK,
    MEMBERS_CHECK,
    codec.SIGNATURE_CHECK,
    CHAIN_CHECK,
    CONTEXT_CHECK,
    HISTORY_CHECK,
    approval.LEADER_CHECK,
    approval.REQUEST_CHECK,
    approval.ITEM_CHECK,
    approval.ACTOR_CHECK,
    ext4.CLAIM_CHECK,
)

# Checks no policy may leave out. Without them a forged or altered package
# could be accepted.
MANDATORY_CHECKS: Final = frozenset(
    {SCREEN_CHECK, MEMBERS_CHECK, codec.SIGNATURE_CHECK, CHAIN_CHECK, CONTEXT_CHECK}
)

# Checks that report on one exhibit row rather than on the whole transfer.
# image_claim joins them only for a row that carries an extraction claim.
ITEM_CHECKS: Final = frozenset({approval.LEADER_CHECK, approval.REQUEST_CHECK, approval.ITEM_CHECK})

# A policy is a few kilobytes. Anything this large is not a policy file.
MAX_POLICY_BYTES: Final = 1024 * 1024

KeyFilePath = Annotated[str, Strict(), StringConstraints(min_length=1, max_length=4096)]
"""A key file path, relative to the policy file's folder or absolute."""


class ExpectedItem(Record):
    """One exhibit the receiver expects in the transfer."""

    item_id: Identifier
    version: ItemVersion


class PolicyRoster(Record):
    """Who holds which role on the expected case, as the receiving team knows it."""

    version: Identifier
    leaders: tuple[Identifier, ...]
    investigators: tuple[Identifier, ...]
    export_actors: tuple[Identifier, ...]


class TrustedKey(Record):
    """A public key file the receiver trusts, and the roles it trusts it for.

    The roles come from here, never from the key file, so a key file cannot
    grant itself authority.
    """

    key_id: Identifier
    file: KeyFilePath
    roles: tuple[KeyRole, ...] = Field(min_length=1)


class ReceiverPolicy(Record):
    """The receiving team's policy file (A4 view 03).

    Load it with load_policy, which also applies the rules this model cannot
    express, such as the mandatory checks.
    """

    policy_version: Identifier
    required_checks: tuple[Identifier, ...] = Field(min_length=1)
    case_id: Identifier
    sender: Identifier
    recipient: Identifier
    transfer_id: Identifier
    items: tuple[ExpectedItem, ...] = Field(min_length=1)
    roster: PolicyRoster
    trusted_keys: tuple[TrustedKey, ...] = Field(min_length=1)
    checkpoint_key_ids: tuple[Identifier, ...]
    profiles: tuple[Identifier, ...]
    zip_limits: ZipLimits
    max_checkpoint_age_s: Annotated[int, Strict(), Field(ge=0, le=MAX_SAFE_INTEGER)]

    @property
    def expected_transfer(self) -> ExpectedTransfer:
        """The transfer this policy expects, for the transfer_context check."""
        return ExpectedTransfer(
            case_id=self.case_id,
            recipient=self.recipient,
            sender=self.sender,
            transfer_id=self.transfer_id,
            items=frozenset((item.item_id, item.version) for item in self.items),
        )

    @property
    def key_roles(self) -> Mapping[str, frozenset[KeyRole]]:
        """The roles each trusted key ID holds under this policy."""
        return MappingProxyType({key.key_id: frozenset(key.roles) for key in self.trusted_keys})

    def required_for(self, row: PackageMember) -> tuple[str, ...]:
        """Return the required checks that report on one manifest row, in catalogue order.

        An exhibit row gets the grant checks, and image_claim as well when it
        carries an extraction claim. A record member row has no item, so it
        gets none: its checks cover the whole transfer.
        """
        if row.item_id is None:
            return ()
        wanted = ITEM_CHECKS | ({ext4.CLAIM_CHECK} if row.claim is not None else set())
        return tuple(name for name in CATALOGUE if name in wanted and name in self.required_checks)


def load_policy(path: Path) -> ReceiverPolicy:
    """Read, validate and check the receiver policy file at ``path``.

    Raises:
        TooLargeError: If the file is larger than MAX_POLICY_BYTES.
        UnsafeInputError: If the file is missing, unreadable, not strict JSON,
            does not match ReceiverPolicy, or breaks a policy rule.
    """
    try:
        data = read_limited(path, MAX_POLICY_BYTES)
    except TooLargeError as exc:
        raise TooLargeError(
            f"The policy file {path} is larger than the {MAX_POLICY_BYTES:,}-byte limit."
        ) from exc
    except UnsafeInputError as exc:
        raise UnsafeInputError(f"Could not read the policy file {path}.") from exc
    try:
        policy = ReceiverPolicy.model_validate(loads_strict(data))
    except RecordFormatError as exc:
        raise UnsafeInputError(f"The policy file {path} is not valid JSON. {exc}") from exc
    except ValidationError as exc:
        raise UnsafeInputError(
            f"The policy file {path} is invalid. "
            f"{codec.describe_validation_error(ReceiverPolicy, exc)}"
        ) from exc
    _check_rules(policy)
    return policy


def load_key_ring(policy: ReceiverPolicy, policy_path: Path) -> KeyRing:
    """Load every trusted public key named in ``policy``, with the policy's roles.

    A relative key file path is read from the folder that holds the policy
    file. The policy file belongs to the receiving team, so its paths are
    trusted; no path ever comes from a ZIP.

    Raises:
        UnsafeInputError: If a key file is missing, unreadable, too large or
            malformed, or holds a different key ID from the one the policy names.
    """
    ring: dict[str, VerificationKey] = {}
    for trusted in policy.trusted_keys:
        path = policy_path.parent / trusted.file
        try:
            key = load_verification_key(path, frozenset(trusted.roles))
        except KeyMaterialError as exc:
            raise UnsafeInputError(str(exc)) from exc
        if key.key_id != trusted.key_id:
            raise UnsafeInputError(
                f"{path} holds key {key.key_id}, but the policy lists it as {trusted.key_id}."
            )
        ring[key.key_id] = key
    return MappingProxyType(ring)


def build_roster(policy: ReceiverPolicy) -> approval.Roster:
    """Return the roster the grant checks use, built from the policy file only."""
    return approval.Roster(
        case_id=policy.case_id,
        version=policy.roster.version,
        leaders=frozenset(policy.roster.leaders),
        investigators=frozenset(policy.roster.investigators),
        export_actors=frozenset(policy.roster.export_actors),
    )


def _check_rules(policy: ReceiverPolicy) -> None:
    """Apply the policy rules the model cannot express.

    Raises:
        UnsafeInputError: Naming the first rule the policy breaks.
    """
    _refuse_repeats("required_checks", policy.required_checks)
    unknown = [name for name in policy.required_checks if name not in CATALOGUE]
    if unknown:
        raise UnsafeInputError(
            f"The policy requires unknown checks: {', '.join(unknown)}. "
            f"Known checks are {', '.join(CATALOGUE)}."
        )
    missing = [
        name
        for name in CATALOGUE
        if name in MANDATORY_CHECKS and name not in policy.required_checks
    ]
    if missing:
        raise UnsafeInputError(
            f"The policy must require {', '.join(missing)}. No policy may leave out "
            "a mandatory check."
        )

    _refuse_repeats("items", [(item.item_id, item.version) for item in policy.items])
    _refuse_repeats("roster.leaders", policy.roster.leaders)
    _refuse_repeats("roster.investigators", policy.roster.investigators)
    _refuse_repeats("roster.export_actors", policy.roster.export_actors)
    _refuse_repeats("profiles", policy.profiles)
    unknown = [profile for profile in policy.profiles if profile not in ext4.SUPPORTED_PROFILES]
    if unknown:
        raise UnsafeInputError(f"The policy names unknown image profiles: {', '.join(unknown)}.")
    _check_key_roles(policy)


def _check_key_roles(policy: ReceiverPolicy) -> None:
    """Refuse trusted keys whose roles could let one key sign for another.

    The checkpoint key is trusted for checkpoints and nothing else, and
    checkpoint_key_ids lists exactly the keys with that role (docs/records.md).
    The receiver key signs receipts, which verify never checks, so a trusted
    key may not hold that role.

    Raises:
        UnsafeInputError: Naming the first key that breaks a rule.
    """
    _refuse_repeats("trusted_keys", [key.key_id for key in policy.trusted_keys])
    for trusted in policy.trusted_keys:
        _refuse_repeats(f"the roles of key {trusted.key_id}", trusted.roles)
        roles = set(trusted.roles)
        if KeyRole.RECEIVER in roles:
            raise UnsafeInputError(
                f"Key {trusted.key_id} is trusted for the receiver role. Trusted keys check "
                "the sender's records only, so remove that role."
            )
        if KeyRole.CHECKPOINT in roles and roles != {KeyRole.CHECKPOINT}:
            raise UnsafeInputError(
                f"Key {trusted.key_id} is trusted for checkpoints and another role. "
                "Trust the checkpoint key for checkpoints only."
            )
    if not any(KeyRole.SYSTEM in key.roles for key in policy.trusted_keys):
        raise UnsafeInputError("The policy trusts no system key, so no manifest could verify.")

    _refuse_repeats("checkpoint_key_ids", policy.checkpoint_key_ids)
    checkpoint_keys = {key.key_id for key in policy.trusted_keys if KeyRole.CHECKPOINT in key.roles}
    if set(policy.checkpoint_key_ids) != checkpoint_keys:
        raise UnsafeInputError(
            "checkpoint_key_ids must list exactly the trusted keys with the checkpoint role."
        )


def _refuse_repeats(field: str, values: Iterable[Hashable]) -> None:
    """Raise if ``values`` holds the same value twice.

    Raises:
        UnsafeInputError: If a value repeats.
    """
    seen: set[Hashable] = set()
    for value in values:
        if value in seen:
            raise UnsafeInputError(f"The policy lists the same entry twice in {field}.")
        seen.add(value)
