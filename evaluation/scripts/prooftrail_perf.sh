#!/usr/bin/env bash
# Time ProofTrail's acquire, export and verify for one input (A4 PF, SAE-8).
#
#   bash /scripts/prooftrail_perf.sh INPUT
#
# Runs inside the baseline image with /src (inputs, read-only) and /out
# mounted, like A3's harness/perf.sh: a fresh vault and key per run, each step
# under GNU time, setup not timed. Writes /out/measure.json with each phase's
# exit code, wall seconds and peak memory, the package size and its overhead
# over the input.
#
# Owner: Saeed Alzahrani (@salza93), task SAE-8
# Design: A4 section 5.4 and Appendix B.5 (PF); A3 harness/perf.sh at a3-submission
set -u

INPUT=$1
OUT=/out
export PROOFTRAIL_PASSPHRASE='eviseal-test-vault'   # test-only, as in A3
export PROOFTRAIL_KEY_PASSPHRASE='eviseal-test-key'
unset PROOFTRAIL_OFFLINE PROOFTRAIL_VAULT

WORK=$(mktemp -d)
cd "$WORK" || exit 1
LOG="$OUT/setup.log"
: > "$LOG"
prooftrail init </dev/null >>"$LOG" 2>&1 || exit 3
prooftrail keys generate --id examiner-01 --alg ed25519 </dev/null >>"$LOG" 2>&1 || exit 3
prooftrail case create case-perf --actor examiner-01 </dev/null >>"$LOG" 2>&1 || exit 3

PHASES="$OUT/phases.txt"
: > "$PHASES"
timed() {  # timed PHASE command...
  local phase=$1; shift
  local tf t0 t1 ec
  tf=$(mktemp); t0=$(date +%s%N)
  /usr/bin/time -f "%M" -o "$tf" "$@" </dev/null >>"$OUT/steps.log" 2>&1; ec=$?
  t1=$(date +%s%N)
  echo "$phase $ec $t0 $t1 $(tail -n1 "$tf")" >> "$PHASES"
  rm -f "$tf"
}

timed acquire prooftrail acquire case-perf "$INPUT" --actor examiner-01 --sign
timed export prooftrail export case-perf --out pkg.zip --sign examiner-01 --actor examiner-01
timed verify pt-verify pkg.zip --pubkey vault/keys/examiner-01.pub.pem

python3 - "$PHASES" "$OUT/measure.json" "$(stat -c %s "$INPUT")" "$(stat -c %s pkg.zip 2>/dev/null || echo 0)" <<'EOF'
import json, sys
phases_file, out, input_bytes, zip_bytes = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
phases = {}
for line in open(phases_file):
    name, ec, t0, t1, rss = (line.split() + [""])[:5]
    phases[name] = {"exit_code": int(ec), "wall_s": (int(t1) - int(t0)) / 1e9,
                    "max_rss_kb": int(rss) if rss.isdigit() else None}
json.dump({"input_bytes": input_bytes, "zip_bytes": zip_bytes,
           "zip_overhead_bytes": zip_bytes - input_bytes if zip_bytes else None,
           "items": 1, "phases": phases}, open(out, "w"), indent=2)
EOF
cd / && rm -rf "$WORK" "$PHASES"
