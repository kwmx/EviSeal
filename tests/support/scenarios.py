"""Read expected outcomes from the A4 scenario catalogue.

evaluation/expected/scenarios.csv is the single source of expected outcomes
(docs/testing.md). Scenario tests look their answer up here instead of
hard-coding it, so a test can never quietly disagree with the catalogue.

Owner: Faisal Alhisan (@kwmx), task FAI-9
Design: docs/testing.md (scenario catalogue)
"""

import csv
from functools import cache
from pathlib import Path

CATALOGUE = Path(__file__).resolve().parents[2] / "evaluation" / "expected" / "scenarios.csv"


@cache
def scenario_rows() -> tuple[dict[str, str], ...]:
    """Every catalogue row, skipping the comment lines at the top."""
    lines = [line for line in CATALOGUE.read_text(encoding="utf-8").splitlines() if line[:1] != "#"]
    return tuple(csv.DictReader(lines))


def expected_outcome(scenario_id: str) -> str:
    """Return the expected outcome of one scenario, such as "Accept" or "Invalid receipt".

    Raises:
        KeyError: If the catalogue has no such scenario.
    """
    for row in scenario_rows():
        if row["id"] == scenario_id:
            return row["expected"]
    raise KeyError(f"The scenario catalogue has no scenario {scenario_id}.")
