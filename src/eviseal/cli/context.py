"""Transfer context check: is this the transfer the receiver expects?

check_context compares the authenticated manifest with the transfer the
receiver policy expects: case, recipient, sender, transfer ID, and the items
and versions (A4 view 05, Appendix B.7). It also reports an X2 conflict, which
the verifier finds in the receiver store. The verifier calls it only after the
manifest signature verifies, so every value compared here is authenticated.

Reasons, tried in this order; the first failure is returned (docs/records.md,
checks in a report):

    P4                 the manifest names another case.
    P7                 the manifest names another recipient.
    sender_mismatch    the manifest names another sender.
    transfer_mismatch  the manifest names another transfer ID.
    X2                 another archive already holds this sender and transfer
                       ID in the receiver store (#38).
    unexpected_item    an exhibit row names an item the policy does not list.
    version_mismatch   an exhibit row names a listed item at another version.
    missing_item       a listed item and version has no exhibit row.

An expected item ID at another version is one version_mismatch for that item,
never a missing_item and an unexpected_item for the same change.

Every reason is Failed: each is an authenticated value that contradicts the
receiver's own policy or store, so the transfer is rejected.

X1, the same archive under a pair the store already holds, is not a check: the
verifier gives the saved result before this check runs (TransferRecord in
eviseal.cli.store).

The check name is defined here, where the check is built, and
eviseal.cli.policy imports it. The check lives apart from eviseal.cli.verifier
because the verifier imports the policy module, and the policy module imports
this name. This module takes policy values as an ExpectedTransfer and never
imports the policy module.

Owner: Saeed Alzahrani (@salza93), task SAE-3
Design: A4 views 03 and 05, Appendix B.7, docs/records.md (checks in a report)
"""

from collections.abc import Set
from dataclasses import dataclass
from typing import Final

from eviseal.cli.store import TransferRecord
from eviseal.core.records import Manifest
from eviseal.core.results import CheckResult

# Check name in a VerificationReport (docs/records.md, checks in a report).
CONTEXT_CHECK: Final = "transfer_context"


@dataclass(frozen=True)
class ExpectedTransfer:
    """The transfer the receiver policy expects.

    Attributes:
        case_id: The expected case.
        recipient: The receiving team, as the manifest must name it.
        sender: The sending team.
        transfer_id: The expected transfer ID.
        items: The expected exhibits as (item ID, version) pairs.
    """

    case_id: str
    recipient: str
    sender: str
    transfer_id: str
    items: Set[tuple[str, int]]


def check_context(
    manifest: Manifest,
    expected: ExpectedTransfer,
    *,
    conflict: TransferRecord | None = None,
) -> CheckResult:
    """Compare the authenticated manifest with the expected transfer.

    Args:
        manifest: The manifest, whose signature verified.
        expected: The transfer the receiver policy expects.
        conflict: The run that reserved the manifest's sender and transfer ID
            with another archive (X2), or None.
    """
    identity = (
        ("P4", "case", manifest.case_id, expected.case_id),
        ("P7", "recipient", manifest.recipient, expected.recipient),
        ("sender_mismatch", "sender", manifest.sender, expected.sender),
        ("transfer_mismatch", "transfer ID", manifest.transfer_id, expected.transfer_id),
    )
    for reason, name, found, wanted in identity:
        if found != wanted:
            return _failed(
                reason, f"The manifest names {name} {found}, but the policy expects {wanted}."
            )
    if conflict is not None:
        return _failed(
            "X2",
            f"Sender {manifest.sender} already sent transfer {manifest.transfer_id} with "
            f"another archive, committed as attempt {conflict.attempt_id} "
            f"({conflict.decision}). A transfer ID names one archive.",
        )
    return _check_items(manifest, expected.items)


def _check_items(manifest: Manifest, expected: Set[tuple[str, int]]) -> CheckResult:
    received = {(row.item_id, row.version) for row in manifest.members if row.item_id is not None}
    # A row's version can be None, so sort by text to compare mixed pairs.
    extra = sorted(received - expected, key=str)
    if extra:
        item_id, version = extra[0]
        wanted = sorted(v for i, v in expected if i == item_id)
        if not wanted:
            return _failed(
                "unexpected_item",
                f"The manifest lists item {item_id}, which the policy does not expect.",
            )
        return _failed(
            "version_mismatch",
            f"The manifest lists item {item_id} version {version}, but the policy expects "
            f"version {_versions(wanted)}.",
        )
    missing = sorted(expected - received)
    if missing:
        item_id, version = missing[0]
        return _failed(
            "missing_item",
            f"The policy expects item {item_id} version {version}, which the manifest does "
            "not list.",
        )
    return CheckResult.verified(
        CONTEXT_CHECK,
        "The manifest names the expected case, recipient, sender and transfer, and lists "
        "exactly the expected items and versions.",
    )


def _versions(versions: list[int]) -> str:
    return " or ".join(str(version) for version in versions)


def _failed(reason: str, message: str) -> CheckResult:
    return CheckResult.failed(CONTEXT_CHECK, reason, message)
