"""Tests for the transfer_context check: identity, X2 and expected items.

Each test starts from N1's manifest and the example receiver policy, which
expect the same transfer, and changes one value. The manifest is changed
after signing: check_context runs only on a verified manifest, so it never
looks at the signature.

Owner: Saeed Alzahrani (@salza93), task SAE-3
Design: A4 view 05, Appendix B.7, docs/records.md (checks in a report)
"""

import dataclasses
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from eviseal.cli.context import CONTEXT_CHECK, ExpectedTransfer, check_context
from eviseal.cli.policy import load_policy
from eviseal.cli.store import ReceiverStore, TransferRecord
from eviseal.core.records import Manifest
from eviseal.core.results import CheckResult, CheckStatus, Decision
from support import stores
from support.policies import write_receiver_files
from support.transfers import ITEM_ID, VERSION, build_n1


@pytest.fixture
def manifest(tmp_path: Path) -> Manifest:
    folder = tmp_path / "n1"
    folder.mkdir()
    return build_n1(folder).package.manifest


@pytest.fixture
def expected(tmp_path: Path) -> ExpectedTransfer:
    folder = tmp_path / "receiver"
    folder.mkdir()
    files = write_receiver_files(folder)
    return load_policy(files.policy_path).expected_transfer


@pytest.fixture
def held(tmp_path: Path) -> Iterator[TransferRecord]:
    """A run that already holds a sender and transfer ID in the store."""
    with ReceiverStore.open(tmp_path / "store") as store:
        stores.commit_run(store, b"first archive", Decision.ACCEPT)
        record = store.find_transfer(stores.SENDER, stores.TRANSFER_ID)
        assert record is not None
        yield record


def changed(manifest: Manifest, **update: Any) -> Manifest:
    return manifest.model_copy(update=update)


def assert_failed(result: CheckResult, reason: str) -> str:
    assert result.check == CONTEXT_CHECK
    assert (result.status, result.reason) == (CheckStatus.FAILED, reason), result.message
    return result.message


def test_n1_is_the_transfer_the_example_policy_expects(
    manifest: Manifest, expected: ExpectedTransfer
) -> None:
    result = check_context(manifest, expected)
    assert (result.check, result.status) == (CONTEXT_CHECK, CheckStatus.VERIFIED)


def test_the_policy_expects_its_own_values(expected: ExpectedTransfer) -> None:
    assert expected == ExpectedTransfer(
        case_id="case-001",
        recipient="receiving-team",
        sender="eviseal-central",
        transfer_id="transfer-001",
        items=frozenset({(ITEM_ID, VERSION)}),
    )


# ---------------------------------------------------------------------------
# Identity: P4, P7, sender and transfer ID
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "reason"),
    [
        pytest.param("case_id", "P4", id="P4-other-case"),
        pytest.param("recipient", "P7", id="P7-other-recipient"),
        pytest.param("sender", "sender_mismatch", id="other-sender"),
        pytest.param("transfer_id", "transfer_mismatch", id="other-transfer"),
    ],
)
def test_an_authenticated_value_the_policy_does_not_expect_is_failed(
    manifest: Manifest, expected: ExpectedTransfer, field: str, reason: str
) -> None:
    result = check_context(changed(manifest, **{field: "someone-else"}), expected)
    assert "someone-else" in assert_failed(result, reason)


def test_the_case_is_compared_first(manifest: Manifest, expected: ExpectedTransfer) -> None:
    both = changed(manifest, case_id="case-002", recipient="another-team")
    assert_failed(check_context(both, expected), "P4")


# ---------------------------------------------------------------------------
# X2
# ---------------------------------------------------------------------------


def test_x2_another_archive_under_a_held_pair_is_failed(
    manifest: Manifest, expected: ExpectedTransfer, held: TransferRecord
) -> None:
    message = assert_failed(check_context(manifest, expected, conflict=held), "X2")
    assert held.attempt_id in message


def test_an_identity_mismatch_outranks_x2(
    manifest: Manifest, expected: ExpectedTransfer, held: TransferRecord
) -> None:
    result = check_context(changed(manifest, recipient="another-team"), expected, conflict=held)
    assert_failed(result, "P7")


def test_x2_outranks_an_item_mismatch(
    manifest: Manifest, expected: ExpectedTransfer, held: TransferRecord
) -> None:
    other = dataclasses.replace(expected, items=frozenset({("item-002", 1)}))
    assert_failed(check_context(manifest, other, conflict=held), "X2")


# ---------------------------------------------------------------------------
# Expected items and versions
# ---------------------------------------------------------------------------


def expecting(expected: ExpectedTransfer, *items: tuple[str, int]) -> ExpectedTransfer:
    return dataclasses.replace(expected, items=frozenset(items))


def test_an_item_the_policy_does_not_list_is_unexpected(
    manifest: Manifest, expected: ExpectedTransfer
) -> None:
    result = check_context(manifest, expecting(expected, ("item-002", 1)))
    assert ITEM_ID in assert_failed(result, "unexpected_item")


def test_a_listed_item_at_another_version_is_a_version_mismatch(
    manifest: Manifest, expected: ExpectedTransfer
) -> None:
    # One version_mismatch for the item, never missing_item and unexpected_item.
    result = check_context(manifest, expecting(expected, (ITEM_ID, VERSION + 1)))
    message = assert_failed(result, "version_mismatch")
    assert f"version {VERSION}, but the policy expects version {VERSION + 1}" in message


def test_a_listed_item_with_no_row_is_missing(
    manifest: Manifest, expected: ExpectedTransfer
) -> None:
    result = check_context(manifest, expecting(expected, (ITEM_ID, VERSION), ("item-002", 1)))
    assert "item-002 version 1" in assert_failed(result, "missing_item")


def test_a_second_expected_version_of_the_same_item_is_missing(
    manifest: Manifest, expected: ExpectedTransfer
) -> None:
    both = expecting(expected, (ITEM_ID, VERSION), (ITEM_ID, VERSION + 1))
    message = assert_failed(check_context(manifest, both), "missing_item")
    assert f"{ITEM_ID} version {VERSION + 1}" in message


def test_record_rows_are_not_items(manifest: Manifest, expected: ExpectedTransfer) -> None:
    records = [row for row in manifest.members if row.item_id is None]
    assert records, "N1 carries record members"
    only_records = changed(manifest, members=records)
    assert "item-001 version 1" in assert_failed(
        check_context(only_records, expected), "missing_item"
    )
