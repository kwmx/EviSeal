"""The SAE-8 eviSeal inputs give each scenario's expected outcome (issue #46).

evaluation/scripts/eviseal_inputs.py builds every scenario's input files from
the support builders the scenario tests use. These tests build them with the
seeded keys, run run_verify or check-receipt on the written files, and compare
the exit code with the outcome evaluation/expected/scenarios.csv expects, so
an input that drifts from its scenario test fails here. The image scenarios
need the DFR-15 partition and Sleuth Kit and are skipped without them. A3's
input runs eviseal_export.py's export attempt, which must give A3's outcome
with the access-only grant and release with an export grant (#72).

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 section 5.2, issue #46
"""

import json
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Final

import pytest

from eviseal.cli.main import main
from eviseal.cli.verifier import RECEIVER_KEY_PASSPHRASE_ENV, run_verify
from eviseal.core.clock import FixedClock
from eviseal.core.results import ExitCode
from support.policies import RECEIVER_PASSPHRASE
from support.scenarios import expected_outcome, scenario_rows
from support.transfers import seeded_key

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "evaluation" / "scripts"))

from eviseal_export import attempt_export
from eviseal_inputs import RECEIVER, build_all

REPO: Final = Path(__file__).resolve().parents[3]
DFR15_IMAGE: Final = REPO / "fixtures" / "generated" / "dfr-15-ext.dd"
EXIT_FOR: Final = {
    "Accept": ExitCode.ACCEPT,
    "Hold": ExitCode.HOLD,
    "Reject": ExitCode.REJECT,
    "Prior result": ExitCode.ACCEPT,
    "Reject conflict": ExitCode.REJECT,
    "Valid receipt": ExitCode.ACCEPT,
    "Invalid receipt": ExitCode.REJECT,
}


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, str]]:
    out = tmp_path_factory.mktemp("inputs")
    dfr15 = DFR15_IMAGE if DFR15_IMAGE.is_file() and shutil.which("icat") else None
    return out, build_all(out, seeded_key, dfr15)


def run(folder: Path) -> ExitCode:
    inputs: dict[str, Any] = json.loads((folder / "inputs.json").read_text(encoding="utf-8"))
    if inputs["command"] == "check-receipt":
        return ExitCode(
            main(
                [
                    "check-receipt",
                    str(folder / inputs["receipt"]),
                    "--zip",
                    str(folder / inputs["archive"]),
                    "--report",
                    str(folder / inputs["report"]),
                    "--receiver-key",
                    str(folder / inputs["receiver_key"]),
                ]
            )
        )
    checkpoint = inputs["checkpoint"]
    return run_verify(
        folder / inputs["archive"],
        policy_path=folder / inputs["policy"],
        signing_key_path=folder / inputs["signing_key"],
        store_dir=folder / inputs["store"],
        checkpoint_path=folder / checkpoint if checkpoint else None,
        clock=FixedClock(datetime.fromisoformat(inputs["time"])),
    )


def test_every_scenario_has_inputs_or_a_reason(built: tuple[Path, dict[str, str]]) -> None:
    out, unsupported = built
    for row in scenario_rows():
        scenario = row["id"]
        assert (out / scenario / "inputs.json").is_file() != (scenario in unsupported), scenario


@pytest.mark.parametrize("scenario", [*RECEIVER, "R0", "R1", "R2", "R3"])
def test_the_inputs_give_the_expected_outcome(
    built: tuple[Path, dict[str, str]], scenario: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    out, _ = built
    assert run(out / scenario) == EXIT_FOR[expected_outcome(scenario)]


@pytest.mark.slow
@pytest.mark.needs_sleuthkit
@pytest.mark.parametrize("scenario", ["N3", "I1a", "I1b", "I2", "I3", "I4"])
def test_the_image_inputs_give_the_expected_outcome(
    built: tuple[Path, dict[str, str]], scenario: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    out, unsupported = built
    if scenario in unsupported:
        pytest.skip("Build dfr-15-ext.dd first (fixtures/README.md); needs Sleuth Kit.")
    assert run(out / scenario) == EXIT_FOR[expected_outcome(scenario)]


def test_a3_tries_the_export_and_is_blocked(
    built: tuple[Path, dict[str, str]], tmp_path: Path
) -> None:
    out, _ = built
    inputs = json.loads((out / "A3" / "inputs.json").read_text(encoding="utf-8"))
    assert (inputs["command"], inputs["action"]) == ("export", "access")
    result = attempt_export(tmp_path / "export", inputs["action"])
    assert result["outcome"] == expected_outcome("A3")
    assert (result["denial_reason"], result["released_files"]) == ("A3", 0)


def test_the_a3_step_releases_with_an_export_grant(tmp_path: Path) -> None:
    result = attempt_export(tmp_path / "export", "export")
    assert result["outcome"] == "Released"
    assert result["released_files"] > 0


def test_a_refusal_for_another_reason_is_not_scored_as_released(tmp_path: Path) -> None:
    # An export grant to a recipient not named for the case: refused, nothing released.
    result = attempt_export(tmp_path / "export", "export", recipient="unknown-team")
    assert result["refusal"] is not None
    assert result["released_files"] == 0
    assert result["outcome"] == "refused: recipient_not_named"
