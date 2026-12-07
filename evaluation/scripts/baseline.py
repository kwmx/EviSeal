"""Fetch the A3 baseline at tag a3-submission and build its Docker image.

    python evaluation/scripts/baseline.py

Clones kwmx/eviSeal-A3 at the tag into the work folder, checks that the tag
still points to the commit SAE-8 was planned against, and builds
harness/Dockerfile: rust:1.100-bookworm with prooftrail and pt-verify 0.2.0
from cargo install --locked. It then writes baseline.json to the work folder
with the commit, the image ID, the base image's resolved digest and the tool
versions. Every paired run copies that record (A4 section 5.2).

Nothing from the A3 repository is copied into this one: the ProofTrail side
mounts the checkout read-only and uses its harness/tamper.py as it is.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 section 5.2, evaluation/README.md (Baseline), issue #46
"""

import argparse
from pathlib import Path

from common import (
    A3_BASE_IMAGE,
    A3_COMMIT,
    A3_REPOSITORY,
    A3_TAG,
    BASELINE_IMAGE,
    output,
    run,
    work_folder,
    write_json,
)


def fetch(work: Path) -> Path:
    """Clone the tag once, then check the checkout is the planned commit, unchanged."""
    checkout = work / "eviSeal-A3"
    if not checkout.exists():
        # autocrlf off keeps the harness's shell scripts in LF on Windows.
        run(
            [
                "git",
                "-c",
                "core.autocrlf=false",
                "clone",
                "--quiet",
                "--depth",
                "1",
                "--branch",
                A3_TAG,
                A3_REPOSITORY,
                checkout,
            ]
        )
    commit = output(["git", "-C", checkout, "rev-parse", "HEAD"])
    if commit != A3_COMMIT:
        raise SystemExit(f"{A3_TAG} is at {commit}, not the planned {A3_COMMIT}.")
    if output(["git", "-C", checkout, "status", "--porcelain"]):
        raise SystemExit(f"The A3 checkout in {checkout} has local changes.")
    return checkout


def build(checkout: Path) -> dict[str, object]:
    """Build the baseline image and describe what was built."""
    # Pulled first so the local store holds the base and its resolved digest;
    # the build then starts from that same image.
    run(["docker", "pull", "--quiet", A3_BASE_IMAGE])
    run(
        [
            "docker",
            "build",
            "-t",
            BASELINE_IMAGE,
            "-f",
            checkout / "harness" / "Dockerfile",
            checkout,
        ]
    )

    def in_image(*command: str) -> str:
        return output(["docker", "run", "--rm", "--network", "none", BASELINE_IMAGE, *command])

    return {
        "a3_repository": A3_REPOSITORY,
        "a3_tag": A3_TAG,
        "a3_commit": A3_COMMIT,
        "image": BASELINE_IMAGE,
        "image_id": output(["docker", "image", "inspect", "--format", "{{.Id}}", BASELINE_IMAGE]),
        "base_image": A3_BASE_IMAGE,
        "base_image_digests": output(
            ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", A3_BASE_IMAGE]
        ),
        "prooftrail_version": in_image("prooftrail", "--version"),
        "pt_verify_version": in_image("pt-verify", "--version"),
        "docker_version": output(["docker", "version", "--format", "{{.Server.Version}}"]),
    }


def main() -> None:
    """Fetch, build and record the baseline image."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.parse_args()
    work = work_folder()
    record = build(fetch(work))
    write_json(work / "baseline.json", record)
    print(f"Built {BASELINE_IMAGE} ({record['image_id']}); record in {work / 'baseline.json'}")


if __name__ == "__main__":
    main()
