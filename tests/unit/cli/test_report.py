"""Tests for the report builder in eviseal.cli.report.

Owner: Saeed Alzahrani (@salza93), task SAE-5
Design: A4 views 03 and 09, docs/records.md (Checks in a report)
"""

from collections.abc import Iterable

import pytest

from eviseal.cli.report import NOT_REACHED, Row, build_report, not_reached
from eviseal.core import codec
from eviseal.core.keys import KeyRole
from eviseal.core.receipt import report_digest, sign_receipt
from eviseal.core.records import VerificationReport
from eviseal.core.results import CheckResult, CheckStatus, Decision
from support.transfers import seeded_key

# The catalogue order from "Checks in a report" in docs/records.md.
CATALOGUE = (
    "archive_screen",
    "package_members",
    "signature",
    "custody_chain",
    "transfer_context",
    "history",
    "approval_leader",
    "approval_request",
    "approval_item",
    "export_actor",
    "image_claim",
)
REQUIRED = CATALOGUE
ARCHIVE = b"archive bytes"


def ok(check: str, item: tuple[str, int] | None = None, message: str = "Fine.") -> Row:
    return Row(CheckResult.verified(check, message), item)


def build(
    rows: Iterable[Row], inapplicable: Iterable[str] = ("image_claim",)
) -> VerificationReport:
    return build_report(
        rows,
        catalogue=CATALOGUE,
        required=REQUIRED,
        inapplicable=inapplicable,
        archive_sha256=codec.digest_bytes(ARCHIVE),
        archive_length=len(ARCHIVE),
        policy_version="policy-1",
        roster_version="roster-1",
        checkpoint_sha256=None,
    )


def all_verified() -> list[Row]:
    return [ok(check) for check in CATALOGUE if check != "image_claim"]


# Rows for one run, listed in the order the report must give.
ORDERED = [
    ok("archive_screen"),
    ok("package_members"),
    ok("signature"),
    ok("custody_chain"),
    ok("transfer_context"),
    Row(CheckResult.inconclusive("history", "F0", "No checkpoint was supplied.")),
    ok("approval_leader"),
    ok("approval_request", ("item-001", 1)),
    ok("approval_request", ("item-002", 1)),
    ok("approval_item"),
    ok("approval_item", ("item-001", 2)),
    ok("approval_item", ("item-001", 10)),
    ok("approval_item", ("item-002", 1), message="A."),
    ok("approval_item", ("item-002", 1), message="B."),
    ok("export_actor", ("item-001", 1)),
]


def test_rows_follow_the_catalogue_then_the_item_with_case_wide_rows_first() -> None:
    report = build(reversed(ORDERED))
    assert report.checks == [row.result for row in ORDERED]


def test_any_row_order_gives_the_same_report() -> None:
    first = build(ORDERED)
    rotations = [ORDERED[k:] + ORDERED[:k] for k in range(len(ORDERED))]
    for order in [*rotations, *(rotation[::-1] for rotation in rotations)]:
        assert build(order) == first
    assert build(ORDERED[1::2] + ORDERED[::2]) == first


def test_the_report_carries_the_run_and_its_own_digest() -> None:
    report = build(ORDERED)
    assert report.archive_sha256 == codec.digest_bytes(ARCHIVE)
    assert report.archive_length == len(ARCHIVE)
    assert (report.policy_version, report.roster_version) == ("policy-1", "roster-1")
    assert report.checkpoint_sha256 is None
    assert report.report_sha256 == report_digest(report)


def test_the_decision_and_reasons_come_from_the_rows() -> None:
    report = build(ORDERED)
    assert report.decision == Decision.HOLD
    assert report.reasons == ["history F0: No checkpoint was supplied."]
    assert build(all_verified()).decision == Decision.ACCEPT


def test_inapplicable_checks_are_sorted_without_repeats() -> None:
    rows = [row for row in all_verified() if row.result.check != "export_actor"]
    report = build(rows, ["image_claim", "export_actor", "image_claim"])
    assert report.inapplicable_checks == ["export_actor", "image_claim"]
    assert report.decision == Decision.ACCEPT


def test_a_not_reached_row_holds_the_transfer() -> None:
    row = not_reached("history", "the manifest signature")
    assert row.item is None
    result = row.result
    assert (result.status, result.reason) == (CheckStatus.INCONCLUSIVE, NOT_REACHED)
    assert "the manifest signature" in result.message
    rows = [r for r in all_verified() if r.result.check != "history"] + [row]
    assert build(rows).decision == Decision.HOLD


def test_a_finished_report_can_be_signed() -> None:
    report = build(ORDERED)
    receipt = sign_receipt(
        report,
        receipt_id="receipt-001",
        receiver_id="receiving-team",
        case_id="case-001",
        transfer_id="transfer-001",
        time="2026-12-07T10:00:00Z",
        key=seeded_key("receiver-test", KeyRole.RECEIVER),
    )
    assert receipt.report_sha256 == report.report_sha256
    assert receipt.decision == report.decision


@pytest.mark.parametrize(
    ("rows", "inapplicable", "message"),
    [
        pytest.param(
            all_verified()[1:], ["image_claim"], "with no row: archive_screen", id="missing"
        ),
        pytest.param(all_verified(), [], "with no row: image_claim", id="missing-last"),
        pytest.param(
            all_verified(), ["image_claim", "history"], "also inapplicable: history", id="both"
        ),
        pytest.param(
            [*all_verified(), ok("not_a_check")],
            ["image_claim"],
            "not require: not_a_check",
            id="unknown-row",
        ),
        pytest.param(
            all_verified(),
            ["image_claim", "not_a_check"],
            "not require: not_a_check",
            id="unknown-inapplicable",
        ),
    ],
)
def test_a_report_that_breaks_a_rule_is_refused(
    rows: list[Row], inapplicable: list[str], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        build(rows, inapplicable)


def test_a_row_for_a_check_the_policy_does_not_require_is_refused() -> None:
    required = [check for check in CATALOGUE if check != "export_actor"]
    with pytest.raises(ValueError, match="not require: export_actor"):
        build_report(
            all_verified(),
            catalogue=CATALOGUE,
            required=required,
            inapplicable=["image_claim"],
            archive_sha256=codec.digest_bytes(ARCHIVE),
            archive_length=len(ARCHIVE),
            policy_version="policy-1",
            roster_version="roster-1",
            checkpoint_sha256=None,
        )


def test_a_required_check_outside_the_catalogue_is_refused() -> None:
    with pytest.raises(ValueError, match="not in the catalogue: extra_check"):
        build_report(
            all_verified(),
            catalogue=CATALOGUE,
            required=[*REQUIRED, "extra_check"],
            inapplicable=["image_claim"],
            archive_sha256=codec.digest_bytes(ARCHIVE),
            archive_length=len(ARCHIVE),
            policy_version="policy-1",
            roster_version="roster-1",
            checkpoint_sha256=None,
        )
