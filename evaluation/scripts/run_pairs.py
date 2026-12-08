"""Run the SAE-8 paired scenarios: eviSeal and ProofTrail, three repetitions.

    python evaluation/scripts/run_pairs.py --source <freeze tag> [--reps 3]
        [--host windows] [--only N1 T1 ...]

Needs the baseline image (baseline.py) and Docker. Each repetition:

1. makes one ProofTrail vault with its keys, shared by all the repetition's
   ProofTrail cases, as A3's harness did (prooftrail_case.sh init);
2. builds every scenario's eviSeal input files with fresh keys in the eviSeal
   image (eviseal_inputs.py);
3. for each scenario in evaluation/expected/scenarios.csv, runs both tools,
   eviSeal first in odd repetitions and ProofTrail first in even ones
   (A4 section 5.2). eviSeal runs the real CLI on the input files
   (eviseal_case.py). A tool with no input for a scenario records why.

Work files stay in the work folder. evaluation/runs/<stage>/<scenario>/
rep<n>/<tool>/<host>/ gets the small results: measure.json, report.json,
stderr.txt, archive.json (digest and size, never the ZIP), and run.json with
the image record, the recipe or command, the expected outcome and the commit
of these scripts.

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
    local_changes,
    output,
    read_json,
    remove_tree,
    require_clean,
    rows,
    run,
    scripts_commit,
    sha256_file,
    work_folder,
    write_json,
)
from readers import package_case, unsigned_events

SCRIPTS = EVALUATION / "scripts"
BASELINE_CASES = SCRIPTS / "baseline_cases.csv"
# SHA-256 of the DFR-15 ext4 partition (A3 docs/windows-harness.md).
DFR15_SHA256 = "ca7cfcffcbba74771c8a484d8bd6f920ad37e301692b060ac9ebae8bc7152e37"
IMAGE_RECIPES = {"n3", "i1a", "i1b", "i2", "i3", "i4"}
SMALL_FILES = (
    "measure.json",
    "report.json",
    "stderr.txt",
    "stdout.txt",
    "archive.json",
    "readable.txt",
    "expected_case.txt",
)
SMALL_FOLDERS = ("groundtruth",)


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


def eviseal_inputs(work: Path, source: Path, rep: int) -> tuple[Path, dict[str, str]]:
    """Build one repetition's eviSeal inputs with fresh keys (eviseal_inputs.py).

    Returns the inputs folder and the scenarios with no input, with why.
    """
    inputs = work / "eviseal-inputs" / f"rep{rep}"
    remove_tree(inputs)
    inputs.mkdir(parents=True)
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{docker_path(SCRIPTS)}:/scripts:ro",
        "-v",
        f"{docker_path(source)}:/src:ro",
        "-v",
        f"{docker_path(inputs)}:/inputs",
        "-e",
        "PYTHONPATH=/scripts",
        "-w",
        "/opt/eviseal",
        EVISEAL_IMAGE,
        "python",
        "/scripts/eviseal_inputs.py",
        "/inputs",
        "--dfr15",
        "/src/dfr15.dd",
    ]
    result = attempt(command)
    if result.returncode != 0:
        raise SystemExit("Building the eviSeal inputs failed:\n" + result.stderr[-2000:])
    return inputs, read_json(inputs / "unsupported.json")


def run_eviseal(
    inputs: Path, unsupported: dict[str, str], scenario: str, out: Path
) -> dict[str, object]:
    """Run the eviseal CLI on one scenario's input files in the eviSeal image."""
    if scenario in unsupported:
        return {"status": "no input", "reason": unsupported[scenario]}
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{docker_path(SCRIPTS)}:/scripts:ro",
        "-v",
        f"{docker_path(inputs / scenario)}:/inputs:ro",
        "-v",
        f"{docker_path(out)}:/out",
        "-e",
        "PYTHONPATH=/scripts",
        EVISEAL_IMAGE,
        "python",
        "/scripts/eviseal_case.py",
        "/inputs",
        "/out",
    ]
    run(command)
    return {"status": "ran", "command": read_json(inputs / scenario / "inputs.json")["command"]}


def prooftrail_command(
    work: Path, source: Path, vault: Path, out: Path, recipe: str, rep: int
) -> list[str | Path]:
    """The docker command that runs one prooftrail_case.sh recipe in a repetition's vault."""
    return [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-e",
        f"REP={rep}",
        "-v",
        f"{docker_path(work / 'eviSeal-A3')}:/a3:ro",
        "-v",
        f"{docker_path(SCRIPTS)}:/scripts:ro",
        "-v",
        f"{docker_path(source)}:/src:ro",
        "-v",
        f"{docker_path(vault)}:/vault",
        "-v",
        f"{docker_path(out)}:/out",
        BASELINE_IMAGE,
        "bash",
        "/scripts/prooftrail_case.sh",
        recipe,
    ]


def prooftrail_vault(work: Path, source: Path, rep: int) -> Path:
    """A new vault and keys for one repetition, shared by all its scenarios (A3 run_rep)."""
    vault = work / "pt-vault" / f"rep{rep}"
    remove_tree(vault)
    vault.mkdir(parents=True)
    out = work / "pt-vault" / f"rep{rep}-init"
    remove_tree(out)
    out.mkdir()
    result = attempt(prooftrail_command(work, source, vault, out, "init", rep))
    if result.returncode != 0:
        log = (out / "setup.log").read_text(encoding="utf-8")
        raise SystemExit("ProofTrail vault setup failed:\n" + log)
    return vault


def run_prooftrail(
    work: Path, recipe: str, source: Path, vault: Path, out: Path, rep: int
) -> dict[str, object]:
    """Build and verify one ProofTrail scenario in the repetition's vault."""
    if recipe == "none":
        return {"status": "unsupported", "reason": "no ProofTrail counterpart"}
    if recipe in IMAGE_RECIPES and not (source / "dfr15.dd").exists():
        return {"status": "not run", "reason": "the DFR-15 partition is not in the work folder"}
    result = attempt(prooftrail_command(work, source, vault, out, recipe, rep))
    if result.returncode != 0:
        return {"status": "setup failed", "reason": (result.stderr or result.stdout)[-500:]}
    package = out / "package.zip"
    if package.exists():
        write_json(
            out / "archive.json",
            {"sha256": sha256_file(package), "bytes": package.stat().st_size},
        )
    expected = out / "expected_case.txt"
    expected_case = expected.read_text(encoding="utf-8").strip() if expected.exists() else None
    return {
        "status": "ran",
        "recipe": recipe,
        "expected_case": expected_case,
        # B2 reads these; the package itself stays in the work folder.
        "package_case": package_case(package) if package.exists() else None,
        "unsigned_events": unsigned_events(package) if package.exists() else None,
    }


# ---------------------------------------------------------------------------
# The paired runs
# ---------------------------------------------------------------------------


def keep(out: Path, target: Path, record: dict[str, object]) -> None:
    """Copy the small result files to evaluation/runs/ and write run.json.

    run.json also gets the commit of the evaluation scripts that made the run,
    beside the eviSeal source tag and commit in its image record, and whether
    the checkout had uncommitted changes (scripts_dirty, and which ones).
    """
    target.mkdir(parents=True, exist_ok=True)
    for name in SMALL_FILES:
        if (out / name).exists():
            shutil.copyfile(out / name, target / name)
    for name in SMALL_FOLDERS:
        if (out / name).is_dir():
            shutil.copytree(out / name, target / name, dirs_exist_ok=True)
    changes = local_changes()
    provenance = {
        "scripts_commit": scripts_commit(),
        "scripts_dirty": bool(changes),
        "scripts_changes": list(changes),
    }
    write_json(target / "run.json", record | provenance)


def main() -> None:
    """Run every repetition of the paired scenarios."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--source", required=True, help="eviSeal ref to test: the freeze tag")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--first-rep", type=int, default=1)
    parser.add_argument("--host", default="windows", help="label of this host in runs/")
    parser.add_argument("--only", nargs="*", help="scenario IDs to run; default all")
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="run despite uncommitted changes: practice only, recorded as scripts_dirty",
    )
    options = parser.parse_args()
    require_clean(options.allow_dirty)

    work = work_folder()
    baseline = read_json(work / "baseline.json")
    eviseal = eviseal_image(work, options.source)
    source = shared_sources(work)
    expected = {row["id"]: row for row in rows(SCENARIOS_CSV)}
    cases = {row["id"]: row for row in rows(BASELINE_CASES)}
    scenarios = [s for s in expected if not options.only or s in options.only]
    images = {"eviseal": eviseal, "prooftrail": baseline}

    for rep in range(options.first_rep, options.first_rep + options.reps):
        inputs, unsupported = eviseal_inputs(work, source, rep)
        vault = prooftrail_vault(work, source, rep)
        order = ["eviseal", "prooftrail"] if rep % 2 else ["prooftrail", "eviseal"]
        for scenario in scenarios:
            row = expected[scenario]
            for tool in order:
                out = work / "out" / row["stage"] / scenario / f"rep{rep}" / tool
                remove_tree(out)
                out.mkdir(parents=True)
                if tool == "eviseal":
                    outcome = run_eviseal(inputs, unsupported, scenario, out)
                else:
                    case = cases.get(scenario, {"recipe": "none", "note": ""})
                    outcome = run_prooftrail(work, case["recipe"], source, vault, out, rep)
                    if outcome["status"] == "unsupported" and case["note"]:
                        outcome["reason"] = case["note"]  # why, from baseline_cases.csv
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
