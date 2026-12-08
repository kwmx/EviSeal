"""Pack the frozen Windows inputs for Faisal's Fedora repeat, and replay them.

    python evaluation/scripts/fedora_bundle.py make [--rep 1] [--host windows]
    python evaluation/scripts/fedora_bundle.py replay BUNDLE.zip [--host fedora]

A4 sections 5.2 and 5.3 repeat N1, T1, T2, P2a and N2 on Fedora with the same
frozen ZIP and trust settings as on Windows. `make` (on Windows, after
run_pairs.py) takes one repetition's inputs for those five from the work
folder: eviSeal's input files (ZIP, policy, keys, checkpoint, store, clock)
and ProofTrail's package with the public key, the options pt-verify used and
the case ID the receiver expects. It writes fedora-bundle.zip to the work
folder with SHA256SUMS and bundle.json, which names the eviSeal commit and the
baseline image record.

`replay` (on Fedora, after baseline.py there) checks the sums, builds the
eviSeal image from the bundle's commit, verifies every frozen input with
both tools, and writes the results under evaluation/runs/ with --host. It then
compares each scenario with the Windows run on the shared subset: the
decision, and the ZIP's SHA-256 as well (A4 section 5.4, Repeatability).

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.2 to 5.4, issue #46 (Fedora repeat)
"""

import argparse
import shutil
import zipfile
from pathlib import Path

from common import (
    BASELINE_IMAGE,
    EVISEAL_IMAGE,
    RUNS,
    SCENARIOS_CSV,
    attempt,
    read_json,
    remove_tree,
    require_clean,
    rows,
    sha256_file,
    work_folder,
    write_json,
)
from readers import package_case, unsigned_events
from run_pairs import SCRIPTS, docker_path, eviseal_image, keep

FEDORA_SCENARIOS = ("N1", "T1", "T2", "P2a", "N2")
PROOFTRAIL_FILES = ("package.zip", "pubkey.pem", "verify-args.txt", "expected_case.txt")


def make(rep: int, host: str) -> Path:
    """Pack one repetition's inputs from ``host`` for the five Fedora scenarios."""
    work = work_folder()
    bundle = work / "fedora-bundle"
    remove_tree(bundle)
    expected = {row["id"]: row for row in rows(SCENARIOS_CSV)}
    commit = None
    for scenario in FEDORA_SCENARIOS:
        stage = expected[scenario]["stage"]
        inputs = work / "eviseal-inputs" / f"rep{rep}" / scenario
        if not (inputs / "inputs.json").exists():
            raise SystemExit(f"No eviSeal input for {scenario} in repetition {rep}.")
        shutil.copytree(inputs, bundle / scenario / "eviseal")
        pt_out = work / "out" / stage / scenario / f"rep{rep}" / "prooftrail"
        (bundle / scenario / "prooftrail").mkdir(parents=True)
        for name in PROOFTRAIL_FILES:
            if not (pt_out / name).exists():
                raise SystemExit(f"{scenario}: ProofTrail's {name} is missing in {pt_out}.")
            shutil.copyfile(pt_out / name, bundle / scenario / "prooftrail" / name)
        run = read_json(RUNS / stage / scenario / f"rep{rep}" / "eviseal" / host / "run.json")
        commit = run["image"]["commit"]
    write_json(
        bundle / "bundle.json",
        {
            "scenarios": list(FEDORA_SCENARIOS),
            "from_host": host,
            "from_rep": rep,
            "eviseal_commit": commit,
            "baseline": read_json(work / "baseline.json"),
        },
    )
    sums = [
        f"{sha256_file(path)}  {path.relative_to(bundle).as_posix()}"
        for path in sorted(bundle.rglob("*"))
        if path.is_file()
    ]
    (bundle / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")
    target = work / "fedora-bundle.zip"
    target.unlink(missing_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(bundle.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(bundle).as_posix())
    print(f"{target}  SHA-256 {sha256_file(target)}")
    return target


def unpack(source: Path, work: Path) -> Path:
    """Unpack a bundle and check every file against its SHA256SUMS."""
    bundle = work / "fedora-replay"
    remove_tree(bundle)
    with zipfile.ZipFile(source) as archive:
        for name in archive.namelist():
            if name.startswith("/") or ".." in Path(name).parts:
                raise SystemExit(f"Unsafe path in the bundle: {name}")
        archive.extractall(bundle)
    for line in (bundle / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        if sha256_file(bundle / name) != digest:
            raise SystemExit(f"{name} does not match SHA256SUMS.")
    return bundle


def replay(source: Path, host: str) -> None:
    """Verify every frozen input on this host and compare with Windows."""
    work = work_folder()
    bundle = unpack(source, work)
    info = read_json(bundle / "bundle.json")
    images = {
        "eviseal": eviseal_image(work, info["eviseal_commit"]),
        "prooftrail": read_json(work / "baseline.json"),
    }
    expected = {row["id"]: row for row in rows(SCENARIOS_CSV)}
    rep = int(info["from_rep"])
    for scenario in info["scenarios"]:
        stage = expected[scenario]["stage"]
        for tool in ("eviseal", "prooftrail"):
            out = work / "out" / stage / scenario / f"rep{rep}" / f"{tool}-{host}"
            remove_tree(out)
            out.mkdir(parents=True)
            frozen = bundle / scenario / tool
            mounts = ["-v", f"{docker_path(SCRIPTS)}:/scripts:ro"]
            mounts += ["-v", f"{docker_path(out)}:/out"]
            if tool == "eviseal":
                command = [
                    "docker", "run", "--rm", "--network", "none", *mounts,
                    "-v", f"{docker_path(frozen)}:/inputs:ro", "-e", "PYTHONPATH=/scripts",
                    EVISEAL_IMAGE, "python", "/scripts/eviseal_case.py", "/inputs", "/out",
                ]  # fmt: skip
            else:
                command = [
                    "docker", "run", "--rm", "--network", "none", *mounts,
                    "-v", f"{docker_path(frozen)}:/replay:ro",
                    BASELINE_IMAGE, "bash", "/scripts/prooftrail_case.sh", "replay",
                ]  # fmt: skip
            result = attempt(command)
            status = "ran" if result.returncode == 0 else "setup failed"
            extra: dict[str, object] = {}
            if tool == "prooftrail" and (out / "package.zip").exists():
                package = out / "package.zip"
                write_json(
                    out / "archive.json",
                    {"sha256": sha256_file(package), "bytes": package.stat().st_size},
                )
                expected_case = (frozen / "expected_case.txt").read_text(encoding="utf-8")
                extra = {
                    "expected_case": expected_case.strip(),
                    "package_case": package_case(package),
                    "unsigned_events": unsigned_events(package),
                }
            record = {
                "scenario": scenario,
                "stage": stage,
                "expected": expected[scenario]["expected"],
                "rep": rep,
                "tool": tool,
                "host": host,
                "image": images[tool],
                "status": status,
                "frozen_from": info["from_host"],
                **extra,
            }
            target = RUNS / stage / scenario / f"rep{rep}" / tool / host
            keep(out, target, record)
            compare(target, RUNS / stage / scenario / f"rep{rep}" / tool / info["from_host"])


def compare(here: Path, there: Path) -> None:
    """Print whether this host matches the other on exit code and ZIP hash."""

    def facts(folder: Path) -> tuple[object, object]:
        measure = read_json(folder / "measure.json") if (folder / "measure.json").exists() else {}
        archive = read_json(folder / "archive.json") if (folder / "archive.json").exists() else {}
        return measure.get("exit_code"), archive.get("sha256")

    if not there.exists():
        print(f"{here}: no run from the other host to compare")
        return
    (code, digest), (other_code, other_digest) = facts(here), facts(there)
    same = "same" if (code, digest) == (other_code, other_digest) else "DIFFERENT"
    print(f"{here.parts[-4]} {here.parts[-2]}: exit {code} vs {other_code}, ZIP hash {same}")


def main() -> None:
    """Make or replay the Fedora bundle."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    making = commands.add_parser("make")
    making.add_argument("--rep", type=int, default=1)
    making.add_argument("--host", default="windows", help="host label of the runs to pack")
    replaying = commands.add_parser("replay")
    replaying.add_argument("bundle", type=Path)
    replaying.add_argument("--host", default="fedora")
    replaying.add_argument(
        "--allow-dirty",
        action="store_true",
        help="replay despite uncommitted changes: practice only, recorded as scripts_dirty",
    )
    options = parser.parse_args()
    if options.command == "make":
        make(options.rep, options.host)
    else:
        require_clean(options.allow_dirty)
        replay(options.bundle, options.host)


if __name__ == "__main__":
    main()
