"""Run the PF performance pairs: 1 KiB, 8 MiB, 128 MiB and the DFR-15 partition.

    python evaluation/scripts/perf_pairs.py --source <freeze tag> [--reps 3]
        [--host windows] [--only 1K 8M]

Both tools get the same input bytes. The synthetic inputs are random bytes
made once and kept in the work folder (their SHA-256 goes in run.json); the
fourth is the NIST CFReDS DFR-15 ext4 partition, checked by digest
(run_pairs.py). Each repetition runs eviSeal first in odd repetitions and
ProofTrail first in even ones. Results go to evaluation/runs/pf/<input>/
rep<n>/<tool>/<host>/; the ZIPs are deleted after each run.

Needs the baseline image (baseline.py); builds the eviSeal image as
run_pairs.py does.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 section 5.4 and Appendix B.5 (PF), issue #46
"""

import argparse
import os
from pathlib import Path

from common import (
    BASELINE_IMAGE,
    EVISEAL_IMAGE,
    RUNS,
    attempt,
    read_json,
    remove_tree,
    sha256_file,
    work_folder,
)
from run_pairs import SCRIPTS, docker_path, eviseal_image, keep, shared_sources

SIZES = {"1K": 1024, "8M": 8 * 1024 * 1024, "128M": 128 * 1024 * 1024}
CFREDS = "cfreds"


def inputs(source: Path) -> dict[str, Path]:
    """The PF inputs, making each synthetic one the first time."""
    found = {}
    for label, size in SIZES.items():
        path = source / f"perf-{label}.bin"
        if not path.exists():
            path.write_bytes(os.urandom(size))
        found[label] = path
    if (source / "dfr15.dd").exists():
        found[CFREDS] = source / "dfr15.dd"
    return found


def run_tool(tool: str, source: Path, name: str, out: Path) -> dict[str, object]:
    """One timed run of one tool on one input, in its own container."""
    mounts = ["-v", f"{docker_path(source)}:/src:ro", "-v", f"{docker_path(out)}:/out"]
    mounts += ["-v", f"{docker_path(SCRIPTS)}:/scripts:ro"]
    if tool == "eviseal":
        command = [
            "docker", "run", "--rm", "--network", "none", *mounts,
            "-e", "PYTHONPATH=/scripts", "-w", "/opt/eviseal", EVISEAL_IMAGE,
            "python", "/scripts/eviseal_perf.py", f"/src/{name}", "/out",
        ]  # fmt: skip
    else:
        command = [
            "docker", "run", "--rm", "--network", "none", *mounts, BASELINE_IMAGE,
            "bash", "/scripts/prooftrail_perf.sh", f"/src/{name}",
        ]  # fmt: skip
    result = attempt(command)
    remove_tree(out / "work")
    if result.returncode != 0 or not (out / "measure.json").exists():
        (out / "stderr.txt").write_text(result.stderr[-4000:], encoding="utf-8")
        return {"status": "setup failed", "reason": (result.stderr or result.stdout)[-500:]}
    return {"status": "ran"}


def main() -> None:
    """Run every repetition of the PF pairs."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--source", required=True, help="eviSeal ref to test: the freeze tag")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--host", default="windows")
    parser.add_argument("--only", nargs="*", help="input labels to run; default all")
    options = parser.parse_args()

    work = work_folder()
    images = {"eviseal": eviseal_image(work, options.source)}
    images["prooftrail"] = read_json(work / "baseline.json")
    source = shared_sources(work)
    found = {k: v for k, v in inputs(source).items() if not options.only or k in options.only}
    digests = {label: sha256_file(path) for label, path in found.items()}

    for rep in range(1, options.reps + 1):
        order = ["eviseal", "prooftrail"] if rep % 2 else ["prooftrail", "eviseal"]
        for label, path in found.items():
            for tool in order:
                out = work / "out" / "pf" / label / f"rep{rep}" / tool
                remove_tree(out)
                out.mkdir(parents=True)
                outcome = run_tool(tool, source, path.name, out)
                record = {
                    "input": label,
                    "input_sha256": digests[label],
                    "input_bytes": path.stat().st_size,
                    "rep": rep,
                    "tool": tool,
                    "host": options.host,
                    "order": order,
                    "image": images[tool],
                    **outcome,
                }
                keep(out, RUNS / "pf" / label / f"rep{rep}" / tool / options.host, record)
                print(f"rep {rep} {label:6} {tool:10} {outcome['status']}", flush=True)


if __name__ == "__main__":
    main()
