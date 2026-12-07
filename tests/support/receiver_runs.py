"""Run eviseal verify on a ZIP from build_n1 and read back what it published.

verify calls run_verify with receiver inputs that trust N1's server keys and a
fixed clock five minutes after N1's checkpoint. published and only_run read
the reports and receipts from the store's published folder, and row picks one
check's row from a report, and decided checks a scenario's decision and the
row of the check that owns it. rewrite_zip copies a ZIP member by member, so a
test can change or drop one member and keep the rest byte for byte.

Owner: Saeed Alzahrani (@salza93), tasks SAE-3 and SAE-7
Design: A4 views 05 and 06, docs/testing.md (building scenario inputs)
"""

import zipfile
from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

from eviseal.cli.store import PUBLISHED_FOLDER, RECEIPT_FILE, REPORT_FILE
from eviseal.cli.verifier import run_verify
from eviseal.core import codec
from eviseal.core.clock import FixedClock, parse_timestamp
from eviseal.core.records import Receipt, VerificationReport
from eviseal.core.results import CheckResult, CheckStatus, Decision, ExitCode
from support.policies import ReceiverFiles
from support.scenarios import expected_outcome
from support.transfers import N1Transfer

# The status of the owning check's row for each expected decision.
STATUS_FOR: Final = {
    "Accept": CheckStatus.VERIFIED,
    "Hold": CheckStatus.INCONCLUSIVE,
    "Reject": CheckStatus.FAILED,
}


def run_time(n1: N1Transfer) -> datetime:
    """The time every run uses unless a test gives another: five minutes after N1's checkpoint."""
    return parse_timestamp(n1.checkpoint.issue_time) + timedelta(minutes=5)


def verify(
    n1: N1Transfer,
    files: ReceiverFiles,
    store_dir: Path,
    checkpoint: Path | None = None,
    *,
    zip_path: Path | None = None,
    now: datetime | None = None,
) -> ExitCode:
    """Run eviseal verify on N1's ZIP, or on ``zip_path``, and return its exit code."""
    return run_verify(
        zip_path or n1.zip_path,
        policy_path=files.policy_path,
        signing_key_path=files.signing_key_path,
        store_dir=store_dir,
        checkpoint_path=checkpoint,
        clock=FixedClock(now or run_time(n1)),
    )


def published(store_dir: Path) -> list[tuple[VerificationReport, Receipt]]:
    """Every published report and receipt in the store, in attempt ID order."""
    folder = store_dir / PUBLISHED_FOLDER
    runs = sorted(folder.iterdir()) if folder.exists() else []
    return [
        (
            codec.parse_record((run / REPORT_FILE).read_bytes(), VerificationReport),
            codec.parse_record((run / RECEIPT_FILE).read_bytes(), Receipt),
        )
        for run in runs
    ]


def only_run(store_dir: Path) -> tuple[VerificationReport, Receipt]:
    """The report and receipt of the one run the store has published."""
    runs = published(store_dir)
    assert len(runs) == 1
    return runs[0]


def row(report: VerificationReport, check: str) -> CheckResult:
    """The one row a report holds for ``check``."""
    rows = [result for result in report.checks if result.check == check]
    assert len(rows) == 1, rows
    return rows[0]


def rewrite_zip(source: Path, target: Path, changes: Mapping[str, bytes | None]) -> Path:
    """Copy a stored ZIP member by member, replacing or (with None) dropping some."""
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(target, "w") as new:
        for info in old.infolist():
            data = changes.get(info.filename, old.read(info))
            if data is not None:
                new.writestr(info, data)
    return target


def decided(
    scenario: str, exit_code: ExitCode, store_dir: Path, check: str, reason: str
) -> VerificationReport:
    """Assert the scenario's expected decision and the owning check's row; return the report."""
    expected = Decision(expected_outcome(scenario))
    report, _ = only_run(store_dir)
    assert (exit_code, report.decision) == (expected.exit_code, expected)
    result = row(report, check)
    assert (result.status, result.reason) == (STATUS_FOR[expected], reason), result.message
    return report
