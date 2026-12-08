"""Run the eviseal CLI on one scenario's input files, under GNU time.

    python /scripts/eviseal_case.py INPUTS OUT

Runs inside the eviSeal evaluation image. INPUTS is a scenario folder from
eviseal_inputs.py or heldout_inputs.py; its inputs.json names the files and
the command, eviseal verify or eviseal check-receipt, or export for A3
(eviseal_export.py). OUT receives:

    measure.json  exit code, wall seconds, peak memory in KiB, the clock time
    stdout.txt, stderr.txt  the CLI's output
    report.json   the report a verify run published, when it published one
    archive.json  the ZIP's SHA-256 and size (not for export, which reads none)

The inputs are copied first, since a verify run writes to its store. Only the
CLI call is timed. For verify, faketime sets the clock to the run time the
scenario tests use, so the decision is the one the tests expect.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.2 and 5.4, issue #46
"""

import json
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from common import sha256_file, write_json

# Test-only passphrase of the receiver key (tests/support/policies.py).
RECEIVER_PASSPHRASE = "receiver test passphrase"  # noqa: S105
PASSPHRASE_ENV = "EVISEAL_RECEIVER_KEY_PASSPHRASE"  # noqa: S105


def timed_verify(
    archive: Path,
    *,
    policy: Path,
    signing_key: Path,
    store: Path,
    checkpoint: Path | None,
    clock: str,
    out: Path,
) -> dict[str, Any]:
    """Run eviseal verify once under GNU time and faketime; return its measure.

    Writes the CLI's output to ``out`` and copies the report it published.
    Only the CLI call is timed; faketime adds a little to it.
    """
    before = published_report(store)
    verify = [
        "eviseal",
        "verify",
        str(archive),
        "--policy",
        str(policy),
        "--signing-key",
        str(signing_key),
        "--store",
        str(store),
    ]
    if checkpoint is not None:
        verify += ["--checkpoint", str(checkpoint)]
    at = datetime.fromisoformat(clock).strftime("%Y-%m-%d %H:%M:%S")
    measure = timed_cli(["faketime", at, *verify], out) | {"step": "verify", "clock": clock}
    report = published_report(store)
    if report is not None and report != before:
        shutil.copyfile(report, out / "report.json")
    return measure


def timed_cli(command: list[str], out: Path) -> dict[str, Any]:
    """Run ``command`` once under GNU time; write its output to ``out``; return its measure."""
    peak = out / ".peak"
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "TZ": "UTC"}
    environment[PASSPHRASE_ENV] = RECEIVER_PASSPHRASE
    started = time.perf_counter_ns()
    result = subprocess.run(  # noqa: S603 - fixed command, scenario input files
        ["/usr/bin/time", "-f", "%M", "-o", str(peak), *command],
        env=environment,
        capture_output=True,
        check=False,
    )
    wall = (time.perf_counter_ns() - started) / 1e9
    peak_text = peak.read_text().strip().splitlines()[-1] if peak.exists() else ""
    peak.unlink(missing_ok=True)
    (out / "stdout.txt").write_bytes(result.stdout)
    (out / "stderr.txt").write_bytes(result.stderr)
    return {
        "exit_code": result.returncode,
        "wall_s": wall,
        "max_rss_kb": int(peak_text) if peak_text.isdigit() else None,
    }


def published_report(store: Path) -> Path | None:
    """The newest report the store has published, if any."""
    reports = sorted((store / "published").glob("*/report.json"))
    return reports[-1] if reports else None


def run_case(run: Path, inputs: dict[str, Any], out: Path) -> dict[str, Any]:
    """Run the CLI command inputs.json names on the files in ``run``."""
    if inputs["command"] == "export":
        from eviseal_export import attempt_export  # needs the server extra and tests/

        return attempt_export(run / "export", inputs["action"])
    if inputs["command"] == "check-receipt":
        command = [
            "eviseal",
            "check-receipt",
            str(run / inputs["receipt"]),
            "--zip",
            str(run / inputs["archive"]),
            "--report",
            str(run / inputs["report"]),
            "--receiver-key",
            str(run / inputs["receiver_key"]),
        ]
        # Only H5 names the case and transfer it expects (heldout_inputs.py).
        for field, option in (("case_id", "--case-id"), ("transfer_id", "--transfer-id")):
            if inputs.get(field):
                command += [option, inputs[field]]
        return timed_cli(command, out) | {"step": "check-receipt"}
    # The receiver key must be owner-only, and a ZIP round trip (the Fedora
    # bundle) does not keep file modes.
    (run / inputs["signing_key"]).chmod(0o600)
    return timed_verify(
        run / inputs["archive"],
        policy=run / inputs["policy"],
        signing_key=run / inputs["signing_key"],
        store=run / inputs["store"],
        checkpoint=run / inputs["checkpoint"] if inputs["checkpoint"] else None,
        clock=inputs["time"],
        out=out,
    )


def main() -> None:
    """Copy one scenario's input files, run the CLI on them and record the result."""
    source, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    inputs = json.loads((source / "inputs.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as temporary:
        run = Path(temporary) / "run"
        shutil.copytree(source, run)
        write_json(out / "measure.json", run_case(run, inputs, out))
        if "archive" not in inputs:
            return
        archive = run / inputs["archive"]
        write_json(
            out / "archive.json",
            {"sha256": sha256_file(archive), "bytes": archive.stat().st_size},
        )


if __name__ == "__main__":
    main()
