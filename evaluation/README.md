# Evaluation

This folder holds the pilot evaluation from A4 section 5: expected outcomes, paired runs against the ProofTrail baseline, timings and raw results. Owner: Saeed Alzahrani (@salza93).

## Contents

| Path | What it holds |
| --- | --- |
| `expected/scenarios.csv` | Expected outcome, stage, group and requirements for each of the 51 A4 scenarios. Fixed before testing. Lines starting with `#` are comments; skip them when reading the file. |
| `runs/` | Raw results, one folder per stage, scenario, repetition, tool and host (added with SAE-7 and SAE-8) |
| `scripts/` | Run and summary scripts (added with SAE-8) |

## Baseline

The ProofTrail 0.2.0 and pt-verify 0.2.0 baseline, its Dockerfile and the A3 harness stay in the A3 repository, `kwmx/eviSeal-A3` at tag `a3-submission`. Reuse that image (`rust:1.100-bookworm`, crates installed with `cargo install --locked --version 0.2.0`) and record its resolved digest for every run (A4 section 5.2).

## Rules from A4

- Run each supported scenario three times, with fresh keys and stores each time.
- Alternate the tool order between repetitions.
- Repeat N1, T1, T2, P2a and N2 on Fedora, using the same frozen ZIP and trust settings as on Windows.
- Keep digests, outputs, skips and resource samples. Leave setup time out of the phase timings.
- If development results vary, keep all three and add two diagnostic runs.
- Keep H1 to H8 out of this repository until after the 10 December build freeze, and never tune on them.
- Targets: at most 2× the paired baseline median per phase, indexing at most 10 s, peak verifier memory at most 256 MiB, and ZIP overhead at most 64 KiB.
- Report any unbuilt case as Not run.
