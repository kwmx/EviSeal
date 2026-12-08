"""Run the H1 to H8 held-out variants on eviSeal: one blinded batch, three repetitions.

    python evaluation/scripts/heldout_runs.py --source <freeze tag> --specs <folder>
        [--reps 3] [--host windows] [--only H1 H2 ...] [--build-only]

--specs is the folder the sealed ZIP was extracted to, outside the
repository. Before any spec is read, SEAL.json's SHA-256 must equal the digest
published on #23, and then every spec file must match its row in SEAL.json;
otherwise the run stops. The sealed folder and the ZIP itself are never read.

Run it from a clean checkout of main at the commit that has this script, with
--source the freeze tag. The eviSeal image is built from a git archive of the
tag, as for the 51 scenarios (run_pairs.py), so src/, tests/support and
fixtures/ all come from the tag. Only these scripts come from the checkout,
and every run.json records their commit (scripts_commit).

Each repetition builds every variant's inputs with fresh keys in the eviSeal
image (heldout_inputs.py) and runs the real CLI on them (eviseal_case.py).
Each expected outcome is taken from its spec as written. A variant whose
build fails is Not run, with the reason. Results go to
evaluation/runs/heldout/<host>/<H>/rep<n>/ and the summary to
evaluation/runs/summary-heldout-<host>.md. They are reported apart from the 51
scenarios, which summarize.py reads from paths these never match, and nothing
is changed because of a result (A4 section 5.3).

--build-only builds one repetition's inputs and checks that each variant's
change is in them, without running eviSeal or writing to evaluation/runs. It
tests the runner before the blinded batch.

Owner: Saeed Alzahrani (@salza93), task SAE-7
Design: A4 section 5.3 and Appendix B.6, issue #23
"""

import argparse
import json
import re
from pathlib import Path
from typing import Any, Final

from common import (
    EVISEAL_IMAGE,
    RUNS,
    attempt,
    local_changes,
    read_json,
    remove_tree,
    require_clean,
    scripts_commit,
    sha256_file,
    work_folder,
    write_json,
)
from run_pairs import docker_path, eviseal_image, keep, run_eviseal

SCRIPTS = Path(__file__).resolve().parent
# SHA-256 of SEAL.json, published on #23 when the set was sealed (6 December).
PUBLISHED_DIGEST: Final = "a044117a684a5130a0c358b95b79ebd8d7512dcb5609f981380196baacdf9168"
SEAL_FILE: Final = "SEAL.json"
VARIANTS: Final = tuple(f"H{number}" for number in range(1, 9))
SPEC_FIELDS: Final = ("id", "stage", "seed", "expected", "reason", "sibling")
DECISION_BY_EXIT: Final = {0: "Accept", 3: "Hold", 4: "Reject"}
RECEIPT_BY_EXIT: Final = {0: "Valid receipt", 4: "Invalid receipt"}
RECEIPT_REASON: Final = re.compile(r"^Invalid receipt \(([^)]+)\)", re.MULTILINE)
SEED_NOTE: Final = (
    "Seed use is our choice, fixed before the run: the specs give each variant a seed "
    "but not how to turn it into bytes or choices. H1 and H2 take their exhibit bytes "
    "from fixtures/synthetic.py with the seed as the file name. H3 picks its file and "
    "directory, and H8 the entry it removes, by the seed read as a hexadecimal number. "
    "H4 to H7 do not use their seed."
)


# ---------------------------------------------------------------------------
# The sealed specs
# ---------------------------------------------------------------------------


def read_specs(folder: Path) -> dict[str, dict[str, str]]:
    """Check the seal, then each spec against it, and only then read the specs.

    Raises:
        SystemExit: If SEAL.json is not the published one, or a spec is
            missing, extra or differs from its row in SEAL.json.
    """
    seal = folder / SEAL_FILE
    if not seal.is_file():
        raise SystemExit(f"{seal} is missing.")
    digest = sha256_file(seal)
    if digest != PUBLISHED_DIGEST:
        raise SystemExit(f"{seal} has SHA-256 {digest}, not the published {PUBLISHED_DIGEST}.")
    rows = {row["path"]: row for row in read_json(seal)["files"]}
    names = {f"{variant}.json" for variant in VARIANTS}
    if set(rows) != names:
        raise SystemExit(f"{seal} lists {sorted(rows)}, not {sorted(names)}.")
    for name, row in rows.items():
        path = folder / name
        if not path.is_file():
            raise SystemExit(f"{path} is missing.")
        if (path.stat().st_size, sha256_file(path)) != (row["size"], row["sha256"]):
            raise SystemExit(f"{path} differs from its row in {SEAL_FILE}.")
    specs = {}
    for variant in VARIANTS:
        spec = read_json(folder / f"{variant}.json")
        missing = [name for name in SPEC_FIELDS if not isinstance(spec.get(name), str)]
        if missing or spec["id"] != variant:
            raise SystemExit(f"{variant}.json lacks {missing} or names another ID.")
        specs[variant] = spec
    return specs


# ---------------------------------------------------------------------------
# One repetition
# ---------------------------------------------------------------------------


def heldout_inputs(work: Path, specs: Path, rep: int) -> tuple[Path, dict[str, str]]:
    """Build one repetition's held-out inputs with fresh keys (heldout_inputs.py).

    Returns the inputs folder and the variants with no input, with why.
    """
    inputs = work / "heldout-inputs" / f"rep{rep}"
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
        f"{docker_path(specs)}:/specs:ro",
        "-v",
        f"{docker_path(inputs)}:/inputs",
        "-e",
        "PYTHONPATH=/scripts",
        "-w",
        "/opt/eviseal",
        EVISEAL_IMAGE,
        "python",
        "/scripts/heldout_inputs.py",
        "/inputs",
        "--specs",
        "/specs",
    ]
    result = attempt(command)
    if result.returncode != 0:
        raise SystemExit("Building the held-out inputs failed:\n" + result.stderr[-2000:])
    return inputs, read_json(inputs / "unsupported.json")


def observed(stage: str, out: Path) -> tuple[str | None, list[str]]:
    """EviSeal's decision on one run and the reasons it gave, from its output files."""
    measure = read_json(out / "measure.json") if (out / "measure.json").exists() else {}
    code = measure.get("exit_code")
    table = RECEIPT_BY_EXIT if stage == "receipt" else DECISION_BY_EXIT
    decision = table.get(code) if isinstance(code, int) else None
    if stage == "receipt":
        stdout = out / "stdout.txt"
        text = stdout.read_text(encoding="utf-8", errors="replace") if stdout.exists() else ""
        return decision, RECEIPT_REASON.findall(text)
    report = out / "report.json"
    if not report.exists():
        return decision, []
    checks = read_json(report).get("checks", [])
    return decision, [
        str(check["reason"])
        for check in checks
        if check.get("status") in ("Failed", "Inconclusive") and check.get("reason")
    ]


def run_rep(
    work: Path,
    inputs: Path,
    unsupported: dict[str, str],
    variants: list[str],
    context: dict[str, Any],
) -> None:
    """Run every chosen variant of one repetition and keep its results."""
    specs, rep, host = context["specs"], context["rep"], context["host"]
    for variant in variants:
        spec = specs[variant]
        out = work / "out" / "heldout" / variant / f"rep{rep}"
        remove_tree(out)
        out.mkdir(parents=True)
        outcome = run_eviseal(inputs, unsupported, variant, out)
        build = inputs / variant / "build.json"
        decision, reasons = (
            observed(spec["stage"], out) if outcome["status"] == "ran" else (None, [])
        )
        record = {
            "scenario": variant,
            "stage": "heldout",
            "spec_stage": spec["stage"],
            "expected": spec["expected"],
            "spec_reason": spec["reason"],
            "sibling": spec["sibling"],
            "rep": rep,
            "tool": "eviseal",
            "host": host,
            "image": context["image"],
            "seal_sha256": PUBLISHED_DIGEST,
            "build": read_json(build) if build.exists() else None,
            "decision": decision,
            "reasons": reasons,
            **outcome,
        }
        keep(out, RUNS / "heldout" / host / variant / f"rep{rep}", record)
        print(f"rep {rep} {variant} {decision or outcome['status']}", flush=True)


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def cell(run: dict[str, Any]) -> str:
    """One run as a summary cell: its decision, else its exit code, else why it did not run."""
    if run["decision"]:
        return str(run["decision"])
    if run["status"] == "ran":
        code = run.get("exit_code")
        return f"exit {code}" if code is not None else "no exit code"
    return str(run["status"])


def summarize(host: str) -> str:
    """Write summary-heldout-<host>.md and .json from the kept runs; return the text."""
    paths = sorted((RUNS / "heldout" / host).glob("H*/rep*/run.json"))
    runs = []
    for path in paths:
        run = read_json(path)
        measure = path.parent / "measure.json"
        # A run that ran but gave no decision is a verifier error; keep its exit code.
        run["exit_code"] = read_json(measure).get("exit_code") if measure.exists() else None
        runs.append(run)
    if not runs:
        raise SystemExit(f"No held-out runs for {host} in {RUNS / 'heldout'}.")
    reps = sorted({run["rep"] for run in runs})
    by_variant: dict[str, dict[int, dict[str, Any]]] = {}
    for run in runs:
        by_variant.setdefault(run["scenario"], {})[run["rep"]] = run
    image = runs[0]["image"]
    commits = sorted({run["scripts_commit"] for run in runs})
    dirty = any(run["scripts_dirty"] for run in runs)
    lines = [
        f"# Held-out variants H1 to H8, {host}",
        "",
        "One blinded batch, reported apart from the 51 scenarios (A4 section 5.3). Each "
        "expected outcome is taken from its sealed spec as written, and nothing was changed "
        "because of a result.",
        "",
        f"- eviSeal: {image['source']} at {image['commit']}, image {image['image_id']}",
        f"- Scripts: {', '.join(commits)}{' (with uncommitted changes)' if dirty else ''}",
        f"- Sealed set: SEAL.json SHA-256 {PUBLISHED_DIGEST}, checked before any spec was read",
        f"- Repetitions: {', '.join(str(rep) for rep in reps)}, each with fresh keys",
        "",
        "| ID | Expected | " + " | ".join(f"rep {rep}" for rep in reps) + " | Matches "
        "| Spec reason | eviSeal reason |",
        "|---|---|" + "---|" * len(reps) + "---|---|---|",
    ]
    summary: dict[str, Any] = {}
    not_run: list[str] = []
    errors: list[str] = []
    notes: list[str] = []
    for variant in VARIANTS:
        if variant not in by_variant:
            continue
        per_rep = by_variant[variant]
        first = next(iter(per_rep.values()))
        # Each variant is compared only with its own repetitions, so diagnostic
        # repetitions of one variant (--first-rep 4 --only H1) leave the others as they are.
        own = [per_rep[rep] for rep in sorted(per_rep)]
        cells = [cell(per_rep[rep]) if rep in per_rep else "-" for rep in reps]
        if all(run["status"] != "ran" for run in own):
            matches = "Not run"
        elif all(run["decision"] == first["expected"] for run in own):
            matches = "yes"
        else:
            matches = "no"
        reasons = sorted({reason for run in per_rep.values() for reason in run["reasons"]})
        lines.append(
            f"| {variant} | {first['expected']} | {' | '.join(cells)} | {matches} "
            f"| {first['spec_reason']} | {', '.join(reasons) or '-'} |"
        )
        summary[variant] = {
            "expected": first["expected"],
            "spec_reason": first["spec_reason"],
            "runs": {str(run["rep"]): cell(run) for run in own},
            "matches": matches,
            "reasons": reasons,
        }
        for run in own:
            if run["status"] != "ran":
                not_run.append(f"- {variant}, rep {run['rep']}: {run.get('reason', run['status'])}")
            elif run["decision"] is None:
                errors.append(
                    f"- {variant}, rep {run['rep']}: eviSeal gave no decision, {cell(run)}"
                )
        build = first.get("build") or {}
        if build.get("note"):
            notes.append(f"- {variant}: {build['note']}")
        if build.get("seed_on_added_entry"):
            notes.append(
                f"- {variant}: the seed landed on entry {build['added_entry']}, an entry the "
                "runner added to the base, and it was kept as the seed gave it."
            )
    lines += [
        "",
        "A variant matches when eviSeal gave the expected outcome in every repetition it has. "
        "A run that gave no decision shows its exit code and is listed under Verifier errors. "
        "Reasons are listed as the spec and eviSeal give them, and are not scored.",
        "",
        SEED_NOTE,
    ]
    if notes:
        lines += ["", "## How each variant was built", "", *notes]
    if errors:
        lines += ["", "## Verifier errors", "", *errors]
    if not_run:
        lines += ["", "## Not run", "", *not_run]
    text = "\n".join(lines) + "\n"
    (RUNS / f"summary-heldout-{host}.md").write_text(text, encoding="utf-8", newline="\n")
    write_json(RUNS / f"summary-heldout-{host}.json", summary)
    return text


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    """Check the seal, then run every repetition of the held-out variants."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--source", required=True, help="eviSeal ref to test: the freeze tag")
    parser.add_argument("--specs", required=True, type=Path, help="the extracted sealed specs")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--first-rep", type=int, default=1)
    parser.add_argument("--host", default="windows", help="label of this host in runs/")
    parser.add_argument("--only", nargs="*", help="variant IDs to run; default all")
    parser.add_argument(
        "--build-only",
        action="store_true",
        help="build and check one repetition's inputs; run nothing, write nothing to runs/",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="run despite uncommitted changes: practice only, recorded as scripts_dirty",
    )
    options = parser.parse_args()
    require_clean(options.allow_dirty)
    specs_folder = options.specs.resolve()
    specs = read_specs(specs_folder)
    variants = [v for v in VARIANTS if not options.only or v in options.only]

    work = work_folder()
    image = eviseal_image(work, options.source)
    if options.build_only:
        _, unsupported = heldout_inputs(work, specs_folder, options.first_rep)
        print(
            json.dumps(
                {"built": [v for v in VARIANTS if v not in unsupported], "not_built": unsupported},
                indent=2,
            )
        )
        return
    for rep in range(options.first_rep, options.first_rep + options.reps):
        inputs, unsupported = heldout_inputs(work, specs_folder, rep)
        context = {"specs": specs, "rep": rep, "host": options.host, "image": image}
        run_rep(work, inputs, unsupported, variants, context)
    print(summarize(options.host))
    print(
        json.dumps(
            {
                "runs": str(RUNS / "heldout" / options.host),
                "scripts_commit": scripts_commit(),
                "scripts_dirty": bool(local_changes()),
            }
        )
    )


if __name__ == "__main__":
    main()
