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

## Running the evaluation

Run these from the repository root, with the virtual environment active (README.md, Quick start) and Docker running. The scripts drive two images on the same Docker engine: the ProofTrail baseline and eviSeal at `--source`.

Work files (the A3 checkout, vaults, keys and ZIPs) go to the folder named by `EVISEAL_EVAL_WORK`, or to `~/eviseal-eval` when it is not set. It must be outside the repository. Small results go to `runs/<stage>/<scenario>/rep<n>/<tool>/<host>/`, and PF results to `runs/pf/<input>/rep<n>/<tool>/<host>/`.

The image scenarios (N3, I1a, I1b, I2 to I4) and the DFR-15 PF input need the DFR-15 partition at `<work folder>/src/dfr15.dd`. Make it with `fixtures/dfr15.py` (fixtures/README.md) and copy `fixtures/generated/dfr-15-ext.dd` there. The scripts refuse a file with any other SHA-256. Without it, `unsupported.json` lists those scenarios and PF runs only the synthetic inputs.

1. Build the baseline image and its record, once per host:

   ```bash
   python evaluation/scripts/baseline.py
   ```

   It clones `kwmx/eviSeal-A3` at `a3-submission` into the work folder, stops if the tag has moved, builds `eviseal-baseline:0.2.0` and writes `baseline.json`. Every run copies that record.

2. Run the paired scenarios:

   ```bash
   python evaluation/scripts/run_pairs.py --source <tag> --reps 3 --host windows
   ```

   It builds `eviseal-eval:latest` from a clean `git archive` of `<tag>`, then runs every scenario in `expected/scenarios.csv` with both tools. `--only N1 T1` runs only those scenarios, and `--first-rep 4 --reps 2` adds repetitions 4 and 5 without touching 1 to 3.

3. Run the PF pairs with nothing else running on the machine: no tests, builds or other containers.

   ```bash
   python evaluation/scripts/perf_pairs.py --source <tag> --reps 3 --host windows
   ```

   `--only 1K 8M` runs only those inputs. PF always starts at repetition 1, so a second call writes over the first.

4. Write the summary, `runs/summary-windows.md` and `runs/summary-windows.json`:

   ```bash
   python evaluation/scripts/summarize.py --host windows
   ```

5. Pack the Fedora repeat (N1, T1, T2, P2a and N2) from one Windows repetition:

   ```bash
   python evaluation/scripts/fedora_bundle.py make --rep 1 --host windows
   ```

   It writes `fedora-bundle.zip` to the work folder with `SHA256SUMS` and the eviSeal commit. On Fedora, in a checkout that has that commit, run `baseline.py` and then:

   ```bash
   python evaluation/scripts/fedora_bundle.py replay fedora-bundle.zip --host fedora
   python evaluation/scripts/summarize.py --host fedora
   ```

   `replay` compares each result with the Windows run: the decision, and the ZIP's SHA-256.

6. Run the H1 to H8 blinded batch, once, on the run day:

   ```bash
   python evaluation/scripts/heldout_runs.py --source <tag> --specs <folder> --reps 3 --host windows
   ```

   `<folder>` holds the specs extracted from the sealed ZIP, outside the repository. Before it reads any spec, the script checks that `SEAL.json` has the SHA-256 published on #23 and that each spec matches `SEAL.json`, and stops otherwise. Each repetition builds every variant with fresh keys and runs the real CLI. Each expected outcome comes from its spec as written. Results go to `runs/heldout/<host>/<H>/rep<n>/` and the summary to `runs/summary-heldout-<host>.md`, apart from the 51 scenarios. `--build-only` builds one repetition and checks that each variant's change is there, without running eviSeal or writing to `runs/`.

   After the blinded batch, `SEAL.json` and `H1.json` to `H8.json` go into the results pull request, so anyone can check `SEAL.json` against the digest on #23 and each spec against `SEAL.json`. Nothing from the sealed set goes into the repository before the batch.

Every `run.json` records `scripts_commit`, the commit of the checkout that made the run, and `scripts_dirty`, whether that checkout had uncommitted changes outside `runs/`. `scripts_changes` lists them. `run_pairs.py`, `perf_pairs.py` and `fedora_bundle.py replay` stop before running if there are any, and name them. `--allow-dirty` lets a practice run go on, recorded with `scripts_dirty: true`. Never use it for results in the report.

## Freeze day and run day

A4 section 8 and docs/plan.md planned the build freeze for 10 December and the runs for 11 December. The freeze may come earlier, so these steps follow the tag rather than a date: the freeze day is the day Faisal tags `main`, and the run day comes after it. Faisal records the image digests and tool versions when he tags. The dates come from the tag, and every eviSeal `run.json` records the tag and commit it tested. After the tag, only fixes for failing mandatory scenarios go in.

On the freeze day, after the tag:

1. Check out the tag in a clean checkout: `git fetch --tags`, then `git switch --detach <tag>`. `git status` must show no changes. The run scripts check this too, and stop if anything outside `runs/` has changed.
2. Reinstall: `pip install -c requirements/constraints.txt -e ".[server,frontend,dev]"`.
3. Run `baseline.py` and check that `baseline.json` lists prooftrail 0.2.0, pt-verify 0.2.0 and the `rust:1.100-bookworm` digest. A rebuilt image can get a new ID even when nothing in it changed, so compare image IDs only with records from the same build.
4. Check that `<work folder>/src/dfr15.dd` is in place.

On the run day:

1. Check out `main` at the commit that merged the H1 to H8 runner, in a clean checkout: `git switch --detach <commit>`. The scripts come from this checkout and every `run.json` records its commit, while `--source <tag>` builds eviSeal, its tests and fixtures from the tag.
2. Before the blinded batch, check the H1 to H8 digest against the one published in #23. `heldout_runs.py` checks it again before it reads any spec. Their results are reported separately, and nothing is changed because of them.
3. Run steps 2 to 4 and 6 above with `--source <tag>` and three repetitions. Run PF last, on a quiet machine.
4. If a scenario's outcome varies between repetitions, keep all three and add two diagnostic runs: `run_pairs.py --source <tag> --first-rep 4 --reps 2 --only <scenario>`.
5. Make the Fedora bundle and give Faisal `fedora-bundle.zip` and its SHA-256 for the replay on Fedora.
6. Commit `runs/` with the summaries in a pull request. ZIPs, keys and the DFR-15 partition stay in the work folder and are never committed.
7. In that pull request, record the tag, its commit and the dates of the runs. The summaries do not record them.
8. Stop when every run is saved or at the 12 December cutoff, whichever comes first (A4 section 5.4). Report budget misses as they are.

## Rules from A4

- Run each supported scenario three times, with fresh keys and stores each time.
- Alternate the tool order between repetitions.
- Repeat N1, T1, T2, P2a and N2 on Fedora, using the same frozen ZIP and trust settings as on Windows.
- Keep digests, outputs, skips and resource samples. Leave setup time out of the phase timings.
- If development results vary, keep all three and add two diagnostic runs.
- Keep H1 to H8 out of this repository until after the 10 December build freeze, and never tune on them.
- Targets: at most 2× the paired baseline median per phase, indexing at most 10 s, peak verifier memory at most 256 MiB, and ZIP overhead at most 64 KiB.
- Report any unbuilt case as Not run.
