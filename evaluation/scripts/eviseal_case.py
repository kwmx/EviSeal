"""Run eviseal verify on one captured scenario input, under GNU time.

    python /scripts/eviseal_case.py CALL OUT

Runs inside the eviSeal evaluation image. CALL is a call-<n> folder from
capture_inputs.py; OUT receives:

    measure.json  exit code, wall seconds, peak memory in KiB, the clock time
    stdout.txt, stderr.txt  the CLI's output
    report.json   the report the run published, when it published one
    archive.json  the ZIP's SHA-256 and size

The inputs are copied first, since the run writes to its store. Only the CLI
call is timed. faketime sets the clock to the time the scenario test gave
run_verify, so the decision is the one the test expects.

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

# Test-only passphrase of the captured receiver key (tests/support/policies.py).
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
    peak = out / ".peak"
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
    command = ["/usr/bin/time", "-f", "%M", "-o", str(peak), "faketime", at, *verify]
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "TZ": "UTC"}
    environment[PASSPHRASE_ENV] = RECEIVER_PASSPHRASE
    started = time.perf_counter_ns()
    result = subprocess.run(  # noqa: S603 - fixed command, captured test inputs
        command, env=environment, capture_output=True, check=False
    )
    wall = (time.perf_counter_ns() - started) / 1e9
    peak_text = peak.read_text().strip().splitlines()[-1] if peak.exists() else ""
    peak.unlink(missing_ok=True)
    (out / "stdout.txt").write_bytes(result.stdout)
    (out / "stderr.txt").write_bytes(result.stderr)
    report = published_report(store)
    if report is not None and report != before:
        shutil.copyfile(report, out / "report.json")
    return {
        "step": "verify",
        "exit_code": result.returncode,
        "wall_s": wall,
        "max_rss_kb": int(peak_text) if peak_text.isdigit() else None,
        "clock": clock,
    }


def published_report(store: Path) -> Path | None:
    """The newest report the store has published, if any."""
    reports = sorted((store / "published").glob("*/report.json"))
    return reports[-1] if reports else None


def main() -> None:
    """Copy one captured input, run eviseal verify on it and record the result."""
    call, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    inputs = json.loads((call / "inputs.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as temporary:
        run = Path(temporary) / "run"
        shutil.copytree(call, run)
        # The tests write the private key owner-only, and the CLI requires it.
        # A ZIP round trip (the Fedora bundle) does not keep file modes.
        (run / str(inputs["signing_key"])).chmod(0o600)
        measure = timed_verify(
            run / "archive.zip",
            policy=run / str(inputs["policy"]),
            signing_key=run / str(inputs["signing_key"]),
            store=run / "store",
            checkpoint=run / str(inputs["checkpoint"]) if inputs["checkpoint"] else None,
            clock=str(inputs["time"]),
            out=out,
        )
        measure |= {
            "exit_code_in_pytest": inputs.get("exit_code_in_pytest"),
            "test": inputs["test"],
        }
        write_json(out / "measure.json", measure)
        archive = run / "archive.zip"
        write_json(
            out / "archive.json",
            {"sha256": sha256_file(archive), "bytes": archive.stat().st_size},
        )


if __name__ == "__main__":
    main()
