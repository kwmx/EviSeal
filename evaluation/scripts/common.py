"""Shared settings and helpers for the SAE-8 baseline scripts.

The scripts run on the main host and drive two Docker images on the same
Docker engine: the ProofTrail 0.2.0 baseline, built from the A3 repository at
tag a3-submission, and eviSeal at the build freeze tag. Both measure the
verifier with GNU time inside its container (A4 sections 5.2 and 5.4).

Work files (the A3 checkout, vaults, keys, ZIPs) go to a work folder outside
the repository, EVISEAL_EVAL_WORK or ~/eviseal-eval. Only small results go to
evaluation/runs/; ZIPs and images are recorded by digest.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.2 to 5.4 and Appendix B.4, issue #46
"""

import csv
import functools
import hashlib
import json
import os
import shutil
import stat
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

_SCRIPTS = Path(__file__).resolve().parent
# Inside a container the scripts sit at /scripts, outside any checkout; only
# the host-side scripts use REPO and the paths below.
REPO: Final = _SCRIPTS.parents[1] if len(_SCRIPTS.parents) > 1 else _SCRIPTS
EVALUATION: Final = REPO / "evaluation"
RUNS: Final = EVALUATION / "runs"
SCENARIOS_CSV: Final = EVALUATION / "expected" / "scenarios.csv"

# The baseline, as fixed in A4 section 5.2 and evaluation/README.md. The commit
# is what the tag pointed to when SAE-8 was planned; a moved tag stops the run.
A3_REPOSITORY: Final = "https://github.com/kwmx/eviSeal-A3.git"
A3_TAG: Final = "a3-submission"
A3_COMMIT: Final = "f426651dff790fe90909a404979d4affb97adf67"
A3_BASE_IMAGE: Final = "rust:1.100-bookworm"
BASELINE_IMAGE: Final = "eviseal-baseline:0.2.0"
EVISEAL_IMAGE: Final = "eviseal-eval:latest"


def work_folder() -> Path:
    """The folder for checkouts, vaults and ZIPs, outside the repository."""
    folder = Path(os.environ.get("EVISEAL_EVAL_WORK", Path.home() / "eviseal-eval"))
    folder = folder.resolve()
    if folder == REPO or REPO in folder.parents:
        raise SystemExit(f"The work folder {folder} must be outside the repository.")
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def run(command: Sequence[str | Path], **options: Any) -> subprocess.CompletedProcess[str]:
    """Run a command, stop the script if it fails, and return its text output."""
    return subprocess.run(  # noqa: S603 - commands built by these scripts, never from input
        [str(part) for part in command],
        check=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        **options,
    )


def attempt(command: Sequence[str | Path]) -> subprocess.CompletedProcess[str]:
    """Run a command that may fail, such as a case run; the caller reads its exit code."""
    return subprocess.run(  # noqa: S603 - commands built by these scripts, never from input
        [str(part) for part in command],
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
    )


def output(command: Sequence[str | Path]) -> str:
    """A command's standard output, stripped."""
    return run(command).stdout.strip()


@functools.cache
def scripts_commit() -> str:
    """The commit of the checkout whose evaluation/scripts make these runs."""
    return output(["git", "-C", REPO, "rev-parse", "HEAD"])


# Runs write their results here, so results never count as a change to the checkout.
RESULTS_PATHSPEC: Final = ":(exclude)evaluation/runs"


def local_changes(repo: Path | None = None) -> tuple[str, ...]:
    """Uncommitted changes in the checkout (this one by default), apart from run results.

    Each entry is a line of ``git status --porcelain``, such as
    "M  evaluation/scripts/run_pairs.py" or "?? notes.txt". The checkout is
    read once per process: every caller, with or without ``repo``, gets the
    state the run started with, so run.json records what require_clean saw.
    """
    return _status_at_start((REPO if repo is None else repo).resolve())


@functools.cache
def _status_at_start(repo: Path) -> tuple[str, ...]:
    """Read the status of one resolved checkout path once, and keep it."""
    # Untracked files are listed explicitly: a status.showUntrackedFiles=no
    # setting would otherwise hide a new script from the check.
    command = ["git", "-C", repo, "status", "--porcelain", "--untracked-files=all"]
    listing = run([*command, "--", ".", RESULTS_PATHSPEC])
    return tuple(line for line in listing.stdout.splitlines() if line.strip())


def require_clean(allow_dirty: bool, repo: Path | None = None) -> None:
    """Stop a run that could not be traced to scripts_commit, unless it is a practice run.

    Raises:
        SystemExit: If the checkout has uncommitted changes and ``allow_dirty`` is False.
    """
    changes = local_changes(repo)
    if not changes or allow_dirty:
        return
    shown = "\n  ".join(changes[:10]) + ("\n  ..." if len(changes) > 10 else "")
    raise SystemExit(
        "The checkout has uncommitted changes, so these runs could not be traced to "
        f"its commit:\n  {shown}\n"
        "Commit or stash them first. For a practice run that is not for the report, "
        "pass --allow-dirty; each run.json then records scripts_dirty as true."
    )


def sha256_file(path: Path) -> str:
    """The SHA-256 of a file, read in 1 MiB blocks."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def remove_tree(folder: Path) -> None:
    """Delete a folder, including the read-only archives a receiver store freezes."""

    def writable_then_retry(function: Any, path: str, _error: BaseException) -> None:
        Path(path).chmod(stat.S_IWRITE)
        function(path)

    if folder.exists():
        shutil.rmtree(folder, onexc=writable_then_retry)


def write_json(path: Path, data: object) -> None:
    """Write JSON with sorted keys and LF line endings, so reruns diff cleanly."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def read_json(path: Path) -> Any:
    """Read a JSON file written by these scripts."""
    return json.loads(path.read_text(encoding="utf-8"))


def rows(path: Path) -> list[dict[str, str]]:
    """The rows of a CSV file, skipping comment lines that start with #."""
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(line for line in stream if not line.startswith("#")))
