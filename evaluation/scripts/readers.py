"""Read one ProofTrail run three ways: B0, B1 and B2.

The rules were posted on #46 before the 11 December runs and stay fixed until
after them (issuecomment-7488231712). Each reader turns a ProofTrail run into
Accept, Hold or Reject so it can be scored like eviSeal:

B0, the A3 rule: exit 0 is Accept, any other exit is Reject.

B1, first match wins: Reject if the result is "failed" or any check has
status "fail"; Hold if any check has status "warn" or "skip"; otherwise
Accept.

B2, first match wins: Reject if B1 gives Reject; Reject if any event in the
package's custody/events.jsonl, other than an anchor event with actor system,
has no signature; Reject if the package manifest's case_id is not the case
the run expects; Hold if the events or the case_id can't be read; otherwise
B1's result.

Rule 2 leaves the anchor events out because ProofTrail writes them unsigned
itself and offers no way to sign them, as A3's output shows: pt-verify counts
them among the unsigned events and still marks Event signatures VALID, and
every second export of a case carries one (A3's N2 and T5). This is rule 2
as accepted on #46 (issuecomment-7495379301).

A run with no pt-verify JSON report (a refusal before verifying, or a blocked
export) is an early stop: B1 and B2 return None, and the summary lists it with
the early stops for all three readers. b0 still returns Reject for it, which
the summary reports apart as A3's figure ("B0, A3 count").

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.2 and 5.4 and Appendix B.4, issue #46
"""

import json
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

ACCEPT: Final = "Accept"
HOLD: Final = "Hold"
REJECT: Final = "Reject"

# The custody log inside a ProofTrail package, one JSON event per line.
CUSTODY_LOG: Final = "custody/events.jsonl"


@dataclass(frozen=True)
class ProofTrailRun:
    """What the readers need from one ProofTrail run."""

    exit_code: int | None
    report: dict[str, Any] | None
    package_case: str | None
    # Events with no signature other than ProofTrail's own anchors; None if unreadable.
    unsigned_events: int | None
    expected_case: str


def _report(run: ProofTrailRun) -> dict[str, Any] | None:
    """The run's pt-verify report if pt-verify finished and wrote one, else None."""
    report = run.report
    if isinstance(report, dict) and "result" in report and isinstance(report.get("checks"), list):
        return report
    return None


def completed(run: ProofTrailRun) -> bool:
    """Say whether pt-verify finished and wrote a JSON report."""
    return _report(run) is not None


def b0(run: ProofTrailRun) -> str:
    """The A3 rule: exit 0 is Accept, anything else is Reject."""
    return ACCEPT if run.exit_code == 0 else REJECT


def b1(run: ProofTrailRun) -> str | None:
    """Failed checks Reject, warnings and skips Hold; None for an early stop."""
    report = _report(run)
    if report is None:
        return None
    statuses = [str(check.get("status")) for check in report["checks"]]
    if report["result"] == "failed" or "fail" in statuses:
        return REJECT
    if "warn" in statuses or "skip" in statuses:
        return HOLD
    return ACCEPT


def b2(run: ProofTrailRun) -> str | None:
    """B1 plus unsigned custody events and the manifest's case; None for an early stop."""
    first = b1(run)
    if first is None:
        return None
    if first == REJECT:
        return REJECT
    if run.unsigned_events is not None and run.unsigned_events > 0:
        return REJECT
    if run.package_case is not None and run.package_case != run.expected_case:
        return REJECT
    if run.unsigned_events is None or run.package_case is None:
        return HOLD
    return first


READERS: Final = {"B0": b0, "B1": b1, "B2": b2}


def package_case(package: Path) -> str | None:
    """The case_id in a ProofTrail package's manifest.json, or None if it can't be read."""
    try:
        with zipfile.ZipFile(package) as archive:
            case = json.loads(archive.read("manifest.json")).get("case_id")
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return None
    return case if isinstance(case, str) else None


def unsigned_events(package: Path) -> int | None:
    """Events in a package's custody log with no signature, other than system anchors.

    None if the log can't be read: a missing member, a line that isn't a JSON
    object, or a ZIP that won't open.
    """
    try:
        with zipfile.ZipFile(package) as archive:
            lines = archive.read(CUSTODY_LOG).decode("utf-8").splitlines()
        events = [json.loads(line) for line in lines if line.strip()]
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return None
    if not all(isinstance(event, dict) for event in events):
        return None
    return sum(1 for event in events if event.get("signature") is None and not _anchor(event))


def _anchor(event: dict[str, Any]) -> bool:
    """ProofTrail's own anchor event, which it writes unsigned with actor system."""
    return event.get("event_type") == "anchor" and event.get("actor") == "system"


def read_report(path: Path) -> dict[str, Any] | None:
    """A pt-verify JSON report, or None when the run wrote none."""
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return report if isinstance(report, dict) else None
