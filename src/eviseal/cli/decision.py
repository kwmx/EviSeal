"""Receiver decision rule (A4 view 03).

Reject if any required check failed. Otherwise Hold if any required check is
Inconclusive or has no row. Otherwise Accept. Inapplicable checks, and checks
the policy does not require, do not count.

The reasons explain the decision. Reject lists only the failed rows, and Hold
lists the Inconclusive rows and then the missing checks. Each reason reads
"<check> <reason>: <message>". Accept has no reasons.

The decision is provisional until the receiver store commits the run. If the
commit fails, the CLI publishes nothing (exit 1).

Owner: Saeed Alzahrani (@salza93), task SAE-5
Design: A4 views 03, 05 and 09, docs/records.md (Checks in a report)
"""

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Final

from eviseal.core.results import CheckResult, CheckStatus, Decision

MISSING_REASON: Final = "missing"
"""Reason code in the explanation for a required check with no row."""


@dataclass(frozen=True)
class Outcome:
    """The decision and the reasons that explain it."""

    decision: Decision
    reasons: tuple[str, ...]


def decide(
    checks: Sequence[CheckResult],
    required: Collection[str],
    inapplicable: Collection[str] = (),
) -> Outcome:
    """Decide on a transfer from its check results.

    build_report refuses a required check with no row, so the "missing" reason
    is a guard for other callers and never reaches a finished report.

    Args:
        checks: Every row of the report, in report order. The reasons follow
            this order.
        required: The check names the receiver policy requires.
        inapplicable: Required checks that do not apply to this transfer.
    """
    counted = [row for row in checks if row.check in required and row.check not in inapplicable]
    failed = [explain(row) for row in counted if row.status == CheckStatus.FAILED]
    if failed:
        return Outcome(Decision.REJECT, tuple(failed))
    unresolved = [explain(row) for row in counted if row.status == CheckStatus.INCONCLUSIVE]
    reported = {row.check for row in checks}
    unresolved += [
        f"{check} {MISSING_REASON}: The check reported no result."
        for check in sorted(set(required) - reported - set(inapplicable))
    ]
    if unresolved:
        return Outcome(Decision.HOLD, tuple(unresolved))
    return Outcome(Decision.ACCEPT, ())


def explain(row: CheckResult) -> str:
    """One reason line for a Failed or Inconclusive row."""
    return f"{row.check} {row.reason}: {row.message}"
