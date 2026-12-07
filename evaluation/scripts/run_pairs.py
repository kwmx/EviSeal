"""Run the SAE-8 paired scenarios: eviSeal and ProofTrail, three repetitions.

    python evaluation/scripts/run_pairs.py --source <freeze tag> [--reps 3]
        [--host windows] [--only N1 T1 ...]

Needs the baseline image (baseline.py) and Docker. Each repetition:

1. builds nothing new for ProofTrail: each case makes its own vault and keys;
2. runs the eviSeal scenario tests once in the eviSeal image with fresh keys,
   saving every scenario's inputs (capture_inputs.py);
3. for each scenario in evaluation/expected/scenarios.csv, runs both tools,
   eviSeal first in odd repetitions and ProofTrail first in even ones
   (A4 section 5.2). A tool with no input for a scenario records why.

Work files stay in the work folder. evaluation/runs/<stage>/<scenario>/
rep<n>/<tool>/<host>/ gets the small results: measure.json, report.json,
stderr.txt, archive.json (digest and size, never the ZIP), and run.json with
the image record, the recipe or test, and the expected outcome.

H1 to H8 are not in scenarios.csv and are never read here.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.2 to 5.4 and Appendix B.4, issue #46
"""

import argparse
import json
import shutil
import sys
from pathlib import Path

from common import (
    BASELINE_IMAGE,
    EVALUATION,
    EVISEAL_IMAGE,
    REPO,
    RUNS,
    SCENARIOS_CSV,
    attempt,
    output,
    read_json,
    remove_tree,
    rows,
    run,
    sha256_file,
    work_folder,
    write_json,
)
from readers import package_case

SCRIPTS = EVALUATION / "scripts"
BASELINE_CASES = SCRIPTS / "baseline_cases.csv"
# SHA-256 of the DFR-15 ext4 partition (A3 docs/windows-harness.md).
DFR15_SHA256 = "ca7cfcffcbba74771c8a484d8bd6f920ad37e301692b060ac9ebae8bc7152e37"
IMAGE_RECIPES = {"n3", "i1a", "i1b", "i2", "i3", "i4"}
SMALL_FILES = ("measure.json", "report.json", "stderr.txt", "stdout.txt", "archive.json")


def docker_path(path: Path) -> str:
    """An absolute host path for a Docker bind mount."""
    return str(path.resolve())


# ---------------------------------------------------------------------------
# Images and shared inputs
# ---------------------------------------------------------------------------


def eviseal_image(work: Path, source: str) -> dict[str, str]:
    """Build the eviSeal image from a clean export of ``source`` (the freeze tag)."""
    commit = output(["git", "-C", REPO, "rev-parse", f"{source}^{{commit}}"])
    export = work / "eviseal-src" / commit
    if not export.exists():
        export.mkdir(parents=True)
        archive = work / "eviseal-src" / f"{commit}.tar"
        run(["git", "-C", REPO, "archive", "--format=tar", "-o", archive, commit])
        shutil.unpack_archive(archive, export)
        archive.unlink()
    run(
        [
            "docker",
            "build",
            "-t",
            EVISEAL_IMAGE,
            "-f",
            SCRIPTS / "eviseal.Dockerfile",
            export,
        ]
    )
    return {
        "source": source,
        "commit": commit,
        "image": EVISEAL_IMAGE,
        "image_id": output(["docker", "image", "inspect", "--format", "{{.Id}}", EVISEAL_IMAGE]),
    }


def shared_sources(work: Path) -> Path:
    """The source bytes both tools get: N1's exhibit and, if given, the DFR-15 partition."""
    sys.path.insert(0, str(REPO / "tests"))
    from support.transfers import EXHIBIT_BYTES

    source = work / "src"
    source.mkdir(exist_ok=True)
    (source / "exhibit.bin").write_bytes(EXHIBIT_BYTES)
    image = source / "dfr15.dd"
    if image.exists() and sha256_file(image) != DFR15_SHA256:
        raise SystemExit(f"{image} is not the DFR-15 ext4 partition.")
    return source


# ---------------------------------------------------------------------------
# One tool, one scenario
# ---------------------------------------------------------------------------


def capture(work: Path, rep: int) -> Path:
    """Run the scenario tests in the eviSeal image with fresh keys; return the captures."""
    captures = work / "captures" / f"rep{rep}"
    remove_tree(captures)
    captures.mkdir(parents=True)
    _capture_run(captures)
    return captures


def _capture_run(captures: Path) -> None:
    """Run every scenario test once; keep pytest's output next to the captures."""
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{docker_path(SCRIPTS)}:/scripts:ro",
        "-v",
        f"{docker_path(captures)}:/captures",
        "-e",
        "EVISEAL_CAPTURE=/captures",
        "-e",
        "EVISEAL_FRESH_KEYS=1",
        "-e",
        "PYTHONPATH=/scripts",
        "-w",
        "/opt/eviseal",
        EVISEAL_IMAGE,
        "python",
        "-m",
        "pytest",
        "tests/scenarios",
        "-q",
        "-p",
        "no:cacheprovider",
        "-p",
        "capture_inputs",
        "-m",
        "scenario",
    ]
    result = attempt(command)
    (captures / "pytest.txt").write_text(result.stdout + result.stderr, encoding="utf-8")


def eviseal_call(captures: Path, scenario: str) -> Path | None:
    """The last verify call of the first passing test for ``scenario``, if any."""
    for test in sorted((captures / scenario).glob("*")) if (captures / scenario).exists() else []:
        passed = (test / "test.json").exists() and read_json(test / "test.json")["passed"]
        calls = sorted(test.glob("call-*"), key=lambda call: int(call.name.split("-")[1]))
        if passed and calls:
            return calls[-1]
    return None


def run_eviseal(call: Path | None, out: Path) -> dict[str, object]:
    """Run eviseal verify on one captured input in the eviSeal image."""
    if call is None:
        return {"status": "no input", "reason": "no passing scenario test reached eviseal verify"}
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{docker_path(SCRIPTS)}:/scripts:ro",
        "-v",
        f"{docker_path(call)}:/call:ro",
        "-v",
        f"{docker_path(out)}:/out",
        "-e",
        "PYTHONPATH=/scripts",
        EVISEAL_IMAGE,
        "python",
        "/scripts/eviseal_case.py",
        "/call",
        "/out",
    ]
    run(command)
    return {"status": "ran", "test": read_json(call / "inputs.json")["test"]}


def run_prooftrail(work: Path, recipe: str, source: Path, out: Path) -> dict[str, object]:
    """Build and verify one ProofTrail case in the baseline image."""
    if recipe == "none":
        return {"status": "unsupported", "reason": "no ProofTrail counterpart"}
    if recipe in IMAGE_RECIPES and not (source / "dfr15.dd").exists():
        return {"status": "not run", "reason": "the DFR-15 partition is not in the work folder"}
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{docker_path(work / 'eviSeal-A3')}:/a3:ro",
        "-v",
        f"{docker_path(SCRIPTS)}:/scripts:ro",
        "-v",
        f"{docker_path(source)}:/src:ro",
        "-v",
        f"{docker_path(out)}:/out",
        BASELINE_IMAGE,
        "bash",
        "/scripts/prooftrail_case.sh",
        recipe,
    ]
    result = attempt(command)
    if result.returncode != 0:
        return {"status": "setup failed", "reason": (result.stderr or result.stdout)[-500:]}
    package = out / "package.zip"
    if package.exists():
        write_json(
            out / "archive.json",
            {"sha256": sha256_file(package), "bytes": package.stat().st_size},
        )
    expected_case = "case-img" if recipe in IMAGE_RECIPES else "case-n1"
    return {
        "status": "ran",
        "recipe": recipe,
        "expected_case": expected_case,
        # B2 reads it; the package itself stays in the work folder.
        "package_case": package_case(package) if package.exists() else None,
    }


# ---------------------------------------------------------------------------
# The paired runs
# ---------------------------------------------------------------------------


def keep(out: Path, target: Path, record: dict[str, object]) -> None:
    """Copy the small result files to evaluation/runs/ and write run.json."""
    target.mkdir(parents=True, exist_ok=True)
    for name in SMALL_FILES:
        if (out / name).exists():
            shutil.copyfile(out / name, target / name)
    write_json(target / "run.json", record)


def main() -> None:
    """Run every repetition of the paired scenarios."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--source", required=True, help="eviSeal ref to test: the freeze tag")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--first-rep", type=int, default=1)
    parser.add_argument("--host", default="windows", help="label of this host in runs/")
    parser.add_argument("--only", nargs="*", help="scenario IDs to run; default all")
    options = parser.parse_args()

    work = work_folder()
    baseline = read_json(work / "baseline.json")
    eviseal = eviseal_image(work, options.source)
    source = shared_sources(work)
    expected = {row["id"]: row for row in rows(SCENARIOS_CSV)}
    recipes = {row["id"]: row["recipe"] for row in rows(BASELINE_CASES)}
    scenarios = [s for s in expected if not options.only or s in options.only]
    images = {"eviseal": eviseal, "prooftrail": baseline}

    for rep in range(options.first_rep, options.first_rep + options.reps):
        captures = capture(work, rep)
        order = ["eviseal", "prooftrail"] if rep % 2 else ["prooftrail", "eviseal"]
        for scenario in scenarios:
            row = expected[scenario]
            for tool in order:
                out = work / "out" / row["stage"] / scenario / f"rep{rep}" / tool
                remove_tree(out)
                out.mkdir(parents=True)
                if tool == "eviseal":
                    outcome = run_eviseal(eviseal_call(captures, scenario), out)
                else:
                    outcome = run_prooftrail(work, recipes.get(scenario, "none"), source, out)
                record = {
                    "scenario": scenario,
                    "stage": row["stage"],
                    "expected": row["expected"],
                    "rep": rep,
                    "tool": tool,
                    "host": options.host,
                    "order": order,
                    "image": images[tool],
                    **outcome,
                }
                target = RUNS / row["stage"] / scenario / f"rep{rep}" / tool / options.host
                keep(out, target, record)
                print(f"rep {rep} {scenario:4} {tool:10} {outcome['status']}", flush=True)
    print(json.dumps({"runs": str(RUNS)}))


if __name__ == "__main__":
    main()
