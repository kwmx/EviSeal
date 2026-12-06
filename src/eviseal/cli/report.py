"""Verification report builder (A4 views 03 and 09).

build_report turns the rows of one run into a finished VerificationReport,
following "Checks in a report" in docs/records.md:

- every required check appears once, as rows or as inapplicable, and nothing
  else appears;
- checks is ordered by catalogue position, then by item (item ID, then
  version), with case-wide rows first, so the same run always gives the same
  report_sha256;
- inapplicable_checks is sorted with no repeats;
- the decision comes from eviseal.cli.decision, and report_sha256 is filled
  last with eviseal.core.receipt.report_digest.

The catalogue order and the required checks are parameters, so this module
does not import the policy. A broken rule is a bug in the verifier, not in the
input, so build_report raises ValueError for it.

Owner: Saeed Alzahrani (@salza93), task SAE-5
Design: A4 views 03 and 09, docs/records.md (Checks in a report)
"""

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from eviseal.cli.decision import decide
from eviseal.core.receipt import report_digest
from eviseal.core.records import VerificationReport
from eviseal.core.results import CheckResult

NOT_REACHED: Final = "not_reached"
"""Reason for a required check that could not run because an earlier step stopped the run."""

ItemKey = tuple[str, int]
"""The item a row is about: item ID, then version."""


@dataclass(frozen=True)
class Row:
    """One check result and the item it is about, or None for a case-wide row."""

    result: CheckResult
    item: ItemKey | None = None


def not_reached(check: str, step: str) -> Row:
    """The Inconclusive row for a required check that could not run.

    Args:
        check: The check that did not run.
        step: What stopped the run, such as "archive_screen" or "the manifest
            signature".
    """
    return Row(CheckResult.inconclusive(check, NOT_REACHED, f"The run stopped at {step}."))


def build_report(
    rows: Iterable[Row],
    *,
    catalogue: Sequence[str],
    required: Collection[str],
    inapplicable: Iterable[str],
    archive_sha256: str,
    archive_length: int,
    policy_version: str,
    roster_version: str,
    checkpoint_sha256: str | None,
) -> VerificationReport:
    """Build the finished report for one run, with report_sha256 filled in.

    Args:
        rows: Every check result of the run, in any order.
        catalogue: Every check name in catalogue order.
        required: The check names the receiver policy requires.
        inapplicable: Required checks that do not apply to this transfer.
        archive_sha256: SHA-256 of the frozen ZIP.
        archive_length: Length of the frozen ZIP in bytes.
        policy_version: The receiver policy applied.
        roster_version: The roster that policy names.
        checkpoint_sha256: SHA-256 of the checkpoint used, or None.

    Raises:
        ValueError: If a required check has no row and is not inapplicable, a
            check has rows and is also inapplicable, or a name is not a
            required check from the catalogue.
    """
    position = {check: index for index, check in enumerate(catalogue)}
    rows = list(rows)
    skipped = sorted(set(inapplicable))
    _check_coverage({row.result.check for row in rows}, skipped, position, required)
    checks = [row.result for row in sorted(rows, key=lambda row: _order(row, position))]
    outcome = decide(checks, required, skipped)
    report = VerificationReport(
        archive_sha256=archive_sha256,
        archive_length=archive_length,
        policy_version=policy_version,
        roster_version=roster_version,
        checkpoint_sha256=checkpoint_sha256,
        checks=checks,
        inapplicable_checks=skipped,
        decision=outcome.decision,
        reasons=list(outcome.reasons),
    )
    return report.model_copy(update={"report_sha256": report_digest(report)})


def _check_coverage(
    reported: set[str],
    skipped: Sequence[str],
    position: Mapping[str, int],
    required: Collection[str],
) -> None:
    unknown = sorted(set(required) - position.keys())
    if unknown:
        raise ValueError(f"Required checks not in the catalogue: {', '.join(unknown)}.")
    extra = sorted((reported | set(skipped)) - set(required))
    if extra:
        raise ValueError(f"Checks the policy does not require: {', '.join(extra)}.")
    both = sorted(reported.intersection(skipped))
    if both:
        raise ValueError(f"Checks with rows that are also inapplicable: {', '.join(both)}.")
    missing = sorted(set(required) - reported - set(skipped), key=position.__getitem__)
    if missing:
        raise ValueError(f"Required checks with no row: {', '.join(missing)}.")


def _order(row: Row, position: Mapping[str, int]) -> tuple[int, bool, ItemKey, str, str, str]:
    result = row.result
    # Case-wide rows (no item) sort first within their check.
    item = row.item or ("", 0)
    return (
        position[result.check],
        row.item is not None,
        item,
        result.status.value,
        result.reason,
        result.message,
    )
