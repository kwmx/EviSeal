#!/usr/bin/env bash
# Build and verify one ProofTrail case in a fresh vault (SAE-8, issue #46).
#
#   bash /scripts/prooftrail_case.sh RECIPE
#
# Runs inside the baseline image (eviseal-baseline:0.2.0), started by
# run_pairs.py with these mounts:
#   /a3       the A3 checkout at tag a3-submission, read-only (harness/tamper.py)
#   /scripts  evaluation/scripts, read-only (prooftrail_tamper.py)
#   /src      the shared source bytes, read-only: exhibit.bin, dfr15.dd
#   /out      this run's folder
#   /replay   for RECIPE replay only: a frozen package and its verify options
#
# The steps follow the A3 harness (harness/run_baseline.sh at the tag), with
# the source bytes eviSeal gets for the same scenario. Setup is not timed.
# Only the measured step runs under GNU time; it writes to /out:
#   report.json, stderr.txt  pt-verify --json output (export output for a3)
#   measure.json             exit code, wall seconds, peak memory in KiB
#   package.zip              the verified package; setup.log, the setup output
#   pubkey.pem, verify-args.txt  the key and options verify used, for a replay
#
# Owner: Saeed Alzahrani (@salza93), task SAE-8
# Design: A4 sections 5.2 and 5.4, Appendix B.3 and B.4; scripts/baseline_cases.csv
set -u

RECIPE=$1
OUT=/out
TAMPER="python3 /a3/harness/tamper.py"
EXTRA="python3 /scripts/prooftrail_tamper.py"
EXHIBIT=/src/exhibit.bin
DFR15=/src/dfr15.dd

# Test-only passphrases, read by ProofTrail when no terminal is available, as
# in A3. Never use this method with real evidence.
export PROOFTRAIL_PASSPHRASE='eviseal-test-vault'
export PROOFTRAIL_KEY_PASSPHRASE='eviseal-test-key'
unset PROOFTRAIL_OFFLINE PROOFTRAIL_VAULT

WORK=$(mktemp -d)
cd "$WORK" || exit 1
LOG="$OUT/setup.log"
: > "$LOG"
K=vault/keys

pt() { prooftrail "$@" </dev/null >>"$LOG" 2>&1 || { echo "setup failed: prooftrail $*" >>"$LOG"; exit 3; }; }
pt_id() { prooftrail "$@" </dev/null 2>>"$LOG" | tee -a "$LOG" | grep -oE 'ev-[0-9a-f]{16}(-[0-9]+)?' | head -1; }
checkpoint() { prooftrail ledger checkpoint </dev/null 2>>"$LOG"; }

# measure STEP PACKAGE command...: the one timed step.
measure() {
  local step=$1 pkg=$2; shift 2
  local tf t0 t1 ec
  tf=$(mktemp)
  t0=$(date +%s%N)
  /usr/bin/time -f "%M" -o "$tf" "$@" </dev/null >"$OUT/report.json" 2>"$OUT/stderr.txt"
  ec=$?
  t1=$(date +%s%N)
  python3 - "$OUT/measure.json" "$step" "$ec" "$t0" "$t1" "$(tail -n1 "$tf")" <<'EOF'
import json, sys
path, step, ec, t0, t1, rss = sys.argv[1:]
json.dump({"step": step, "exit_code": int(ec), "wall_s": (int(t1) - int(t0)) / 1e9,
           "max_rss_kb": int(rss) if rss.isdigit() else None}, open(path, "w"), indent=2)
EOF
  rm -f "$tf"
  [ -n "$pkg" ] && [ -f "$pkg" ] && cp "$pkg" "$OUT/package.zip"
}

# save_args ARGS...: the verify options, with the public key copied to /out,
# so the same frozen package can be verified again on another host (replay).
save_args() {
  : > "$OUT/verify-args.txt"
  local key_next=0 arg
  for arg in "$@"; do
    if [ "$key_next" = 1 ]; then
      cp "$arg" "$OUT/pubkey.pem"; echo pubkey.pem >> "$OUT/verify-args.txt"; key_next=0; continue
    fi
    [ "$arg" = --pubkey ] && key_next=1
    echo "$arg" >> "$OUT/verify-args.txt"
  done
}

verify() { local pkg=$1; shift; save_args "$@"; measure verify "$pkg" pt-verify "$pkg" "$@" --json; }

start() {  # start ACTOR...: new vault and keys, one case per run
  pt init
  for k in examiner-01 examiner-02 leader-01 investigator-02 intruder-03; do
    pt keys generate --id "$k" --alg ed25519
  done
}

exported() {  # exported CASE ZIP [export options]: case with the exhibit, signed intake
  local case=$1 zip=$2; shift 2
  pt case create "$case" --actor examiner-01
  pt acquire "$case" "$EXHIBIT" --actor examiner-01 --sign
  pt export "$case" --out "$zip" --sign examiner-01 --actor examiner-01 "$@"
}

newer() {  # newer CASE ZIP: a signed event after the first export, then a second export
  pt custody append "$1" --event analysis --actor examiner-01 --detail note=newer --sign
  pt export "$1" --out "$2" --sign examiner-01 --actor examiner-01
}

image_claim() {  # image_claim IMAGE PATH FILE: acquire the image, record FILE as extracted from PATH
  pt case create case-img --actor examiner-01
  local img
  img=$(pt_id acquire case-img "$1" --actor examiner-01 --sign)
  [ -n "$img" ] || { echo "setup failed: no evidence ID for the image" >>"$LOG"; exit 3; }
  pt derive case-img "$img" --as "extracted:/$2" --file "$3" --actor examiner-01 --sign
  pt export case-img --out claim.zip --sign examiner-01 --actor examiner-01
  verify claim.zip --pubkey $K/examiner-01.pub.pem
}

inode_bytes() { icat "$DFR15" "$1" > "$2"; }  # inode_bytes INODE FILE

grant() {  # grant CASE ACTOR ACTIONS [options]: a signed warrant for investigator-02
  local case=$1 actor=$2 actions=$3; shift 3
  pt warrant add "$case" --reference "W-$case" --holder investigator-02 --actions "$actions" \
     --not-after 2027-12-31T23:59:59Z --actor "$actor" --sign "$@"
}

leader_case() {  # leader_case CASE: case with the exhibit, signed intake by leader-01
  pt case create "$1" --actor leader-01
  pt acquire "$1" "$EXHIBIT" --actor leader-01 --sign
}

PUB1="--pubkey $K/examiner-01.pub.pem"
PUBI="--pubkey $K/investigator-02.pub.pem"

[ "$RECIPE" = replay ] || start
case "$RECIPE" in
  replay)
    # A frozen package from another host: /replay holds package.zip,
    # pubkey.pem and verify-args.txt (fedora_bundle.py).
    mapfile -t args < /replay/verify-args.txt
    for i in "${!args[@]}"; do [ "${args[$i]}" = pubkey.pem ] && args[i]=/replay/pubkey.pem; done
    cp /replay/package.zip replay.zip
    measure verify replay.zip pt-verify replay.zip "${args[@]}" --json ;;
  n1|f0)
    exported case-n1 n1.zip
    verify n1.zip $PUB1 ;;
  n2)
    exported case-n1 v1.zip; newer case-n1 v2.zip
    verify v2.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  p2)
    exported case-n1 v1.zip; newer case-n1 v2.zip
    verify v1.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  p1)
    exported case-n1 n1.zip
    printf 'Unrelated later activity\n' > other.txt
    pt case create case-other --actor examiner-01
    pt acquire case-other other.txt --actor examiner-01 --sign
    pt export case-other --out other.zip --sign examiner-01 --actor examiner-01
    verify n1.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  f3)
    exported case-n1 n1.zip
    verify n1.zip $PUB1 --ledger-checkpoint "$($EXTRA ledger-tip n1.zip)" ;;
  p3)
    pt --offline case create case-n1 --actor examiner-01
    pt --offline acquire case-n1 "$EXHIBIT" --actor examiner-01 --sign
    pt --offline export case-n1 --out p3.zip --sign examiner-01 --actor examiner-01
    verify p3.zip $PUB1 ;;
  p4)
    # The receiver expects case-n1; B2 reads the package's case_id.
    exported case-p4 p4.zip
    verify p4.zip $PUB1 ;;
  p5)
    pt case create case-n1 --actor examiner-01
    pt acquire case-n1 "$EXHIBIT" --actor examiner-01
    pt export case-n1 --out p5.zip --sign examiner-01 --actor examiner-01
    verify p5.zip $PUB1 ;;
  p6)
    exported case-n1 p6.zip --exhibits external
    verify p6.zip $PUB1 ;;
  t1)
    exported case-n1 n1.zip; $TAMPER modify-exhibit n1.zip t1.zip
    verify t1.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  p8)
    exported case-n1 n1.zip; $TAMPER modify-exhibit n1.zip p8.zip
    verify p8.zip $PUB1 ;;
  t2)
    exported case-n1 n1.zip; $TAMPER remove-file n1.zip t2.zip cover.md
    verify t2.zip $PUB1 ;;
  t3)
    exported case-n1 n1.zip
    verify n1.zip --pubkey $K/examiner-02.pub.pem ;;
  t4)
    exported case-n1 n1.zip
    verify n1.zip ;;
  t5)
    pt case create case-n1 --actor examiner-01
    pt acquire case-n1 "$EXHIBIT" --actor examiner-01 --sign
    pt export case-n1 --out t5.zip --sign examiner-02 --actor examiner-02
    verify t5.zip $PUB1 ;;
  t6)
    exported case-n1 n1.zip; $TAMPER set-case n1.zip t6.zip case-zz
    verify t6.zip $PUB1 ;;
  t7)
    exported case-n1 n1.zip; $TAMPER drop-last-event n1.zip t7.zip
    verify t7.zip $PUB1 ;;
  c1|c2|c3|s1|s2|s3)
    exported case-n1 n1.zip; $EXTRA "$RECIPE" n1.zip "$RECIPE.zip"
    verify "$RECIPE.zip" $PUB1 ;;
  v1)
    leader_case case-n1; grant case-n1 leader-01 access,export
    pt export case-n1 --out v1.zip --sign investigator-02
    verify v1.zip $PUBI ;;
  a1)
    leader_case case-n1; grant case-n1 leader-01 access,export --key intruder-03
    pt export case-n1 --out a1.zip --sign investigator-02
    verify a1.zip $PUBI ;;
  a2)
    pt case create case-n1 --actor leader-01
    first=$(pt_id acquire case-n1 "$EXHIBIT" --actor leader-01 --sign)
    head -c 200000 /dev/urandom > second.bin
    pt acquire case-n1 second.bin --actor leader-01 --sign
    grant case-n1 leader-01 access,export --evidence "$first"
    pt export case-n1 --out a2.zip --sign investigator-02
    verify a2.zip $PUBI ;;
  a3)
    leader_case case-n1; grant case-n1 leader-01 access
    measure export "" prooftrail export case-n1 --out a3.zip --sign investigator-02 ;;
  a4)
    leader_case case-n1; grant case-n1 investigator-02 access,export
    pt export case-n1 --out a4.zip --sign investigator-02
    verify a4.zip $PUBI ;;
  n3)   inode_bytes 32642 vega.txt; image_claim "$DFR15" Lyra-dir-X4/Vega-FileInDir-X4 vega.txt ;;
  i1a)  printf 'This text was never inside the image\n' > fake.txt
        image_claim "$DFR15" fake-X4.txt fake.txt ;;
  i2)   printf 'Other bytes under a listed path\n' > other.txt
        image_claim "$DFR15" Mintaka-X4.txt other.txt ;;
  i3)   inode_bytes 32642 vega.txt; image_claim "$DFR15" Lyra-dir-X4/absent-X4.txt vega.txt ;;
  i4)   inode_bytes 12 canopus.txt; image_claim "$DFR15" Canopus-hard-link-X4.txt canopus.txt ;;
  i1b)
    cp "$EXHIBIT" in-fat.bin
    truncate -s 8M fat.img && mkfs.vfat -n EVISEAL fat.img >>"$LOG" 2>&1
    mcopy -i fat.img in-fat.bin ::/IN-FAT.BIN
    image_claim fat.img IN-FAT.BIN in-fat.bin ;;
  *)
    echo "unknown recipe: $RECIPE" >&2; exit 2 ;;
esac
cd / && rm -rf "$WORK"
