#!/usr/bin/env bash
# Build and verify one ProofTrail scenario, the way A3 did (SAE-8, issue #46).
#
#   bash /scripts/prooftrail_case.sh init      once per repetition: vault and keys
#   bash /scripts/prooftrail_case.sh RECIPE    one scenario in that repetition's vault
#   bash /scripts/prooftrail_case.sh replay    a frozen package from another host
#
# Runs inside the baseline image (eviseal-baseline:0.2.0), started by
# run_pairs.py with these mounts:
#   /a3       the A3 checkout at tag a3-submission, read-only (harness/tamper.py)
#   /scripts  evaluation/scripts, read-only (prooftrail_tamper.py)
#   /src      the shared source bytes, read-only: exhibit.bin, dfr15.dd
#   /vault    this repetition's working folder, holding its vault: one vault per
#             repetition for every scenario, as A3's run_rep (not for replay)
#   /out      this run's folder
#   /replay   for replay only: a frozen package and its verify options
#
# The steps follow the A3 harness (harness/run_baseline.sh at the tag): A3's
# case IDs (case-n1, case-p2, case-a1, ...), T1 to T7 made from the one N1.zip,
# P2 and N2 from one pair of exports with one checkpoint, T5 as a second export
# of case-n1. The source bytes are the ones eviSeal gets for the same scenario,
# and the trusted checkpoint matches its input (A4 section 5.2, #46, #74):
# n1.checkpoint for a package built from N1.zip, the ledger checkpoint right
# after the export for any other. F0, P3 and P8 get none, as A4 defines them;
# T4 gives no key; P6 has no eviSeal input to match. Setup is not timed. Only the
# measured step runs under GNU time; it writes to /out:
#   report.json, stderr.txt  pt-verify --json output (export output for a3)
#   measure.json             exit code, wall seconds, peak memory in KiB
#   package.zip              the verified package; setup.log, the setup output
#   pubkey.pem, verify-args.txt  the key and options verify used, for a replay
#   expected_case.txt        the case the receiver expects (B2)
#   readable.txt             repetition 1 only: the untimed readable rerun, as
#                            A3's logs/<case>.txt
#   groundtruth/             image scenarios: debugfs version, listings and
#                            hashes of the claimed bytes; for the FAT image
#                            (I1b), its listing, tool versions and hashes
#                            (A4 section 5.1)
#
# Owner: Saeed Alzahrani (@salza93), task SAE-8
# Design: A4 sections 5.1 to 5.4, Appendix B.3 and B.4; scripts/baseline_cases.csv

set -u

RECIPE=$1
REP=${REP:-1}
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

if [ "$RECIPE" = replay ]; then WORK=$(mktemp -d); else WORK=/vault; fi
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

verify() {
  local pkg=$1; shift
  save_args "$@"
  measure verify "$pkg" pt-verify "$pkg" "$@" --json
  if [ "$REP" = 1 ]; then  # readable copy for the appendix (not timed), as A3
    { echo "\$ pt-verify $pkg $*"; pt-verify "$pkg" "$@" 2>&1; echo "exit code: $?"; } > "$OUT/readable.txt"
  fi
}

start() {  # the repetition's vault and keys, as A3's run_rep
  pt init
  for k in examiner-01 examiner-02 leader-01 investigator-02 intruder-03; do
    pt keys generate --id "$k" --alg ed25519
  done
}

expect() { echo "$1" > "$OUT/expected_case.txt"; }  # expect CASE: the case the receiver expects

# n1_package: case-n1 and N1.zip, made once per repetition (A3's N1); every
# T, C, S, F3 and P8 package starts from it. n1.checkpoint is the ledger
# checkpoint taken right after the export.
n1_package() {
  [ -f N1.zip ] && return
  pt case create case-n1 --actor examiner-01
  pt acquire case-n1 "$EXHIBIT" --actor examiner-01 --sign
  pt export case-n1 --out N1.zip --sign examiner-01 --actor examiner-01
  checkpoint > n1.checkpoint
}

# p2_pair: A3's P2 and N2, made once per repetition: two exports of case-p2
# with a signed analysis event between, and one checkpoint after both.
p2_pair() {
  [ -f P2-v2.zip ] && return
  pt case create case-p2 --actor examiner-01
  pt acquire case-p2 "$EXHIBIT" --actor examiner-01 --sign
  pt export case-p2 --out P2-v1.zip --sign examiner-01 --actor examiner-01
  pt custody append case-p2 --event analysis --actor examiner-01 --detail note=newer --sign
  pt export case-p2 --out P2-v2.zip --sign examiner-01 --actor examiner-01
  checkpoint > p2.checkpoint
}

# signed_case CASE ACTOR: a case with the exhibit and a signed intake by ACTOR
signed_case() {
  pt case create "$1" --actor "$2"
  pt acquire "$1" "$EXHIBIT" --actor "$2" --sign
}

# grant CASE REFERENCE ACTOR ACTIONS [options]: a signed warrant for investigator-02, as A3
grant() {
  local case=$1 reference=$2 actor=$3 actions=$4; shift 4
  pt warrant add "$case" --reference "$reference" --holder investigator-02 --actions "$actions" \
     --not-after 2027-12-31T23:59:59Z --actor "$actor" --sign "$@"
}

# groundtruth IMAGE PATH CLAIMED: what the image holds at PATH, recorded with
# tools outside ProofTrail before the claim is verified (A3 groundtruth/, A4
# section 5.1): debugfs's version, the root and parent listings, the inode
# behind PATH, the bytes at PATH and their hash, the claimed file's hash, and
# The Sleuth Kit's recursive listing as a second parser.
groundtruth() {
  local image=$1 path=$2 claimed=$3 gt="$OUT/groundtruth" parent
  mkdir -p "$gt"
  parent=$(dirname "/$path")
  debugfs -V > "$gt/debugfs-version.txt" 2>&1
  debugfs -R "ls -l /" "$image" > "$gt/root-listing.txt" 2>&1
  [ "$parent" = / ] || debugfs -R "ls -l $parent" "$image" > "$gt/parent-listing.txt" 2>&1
  debugfs -R "stat /$path" "$image" > "$gt/claimed-path-stat.txt" 2>&1
  debugfs -R "dump /$path $gt/bytes-at-path.bin" "$image" >/dev/null 2>&1
  fls -r -p "$image" > "$gt/fls-listing.txt" 2>&1
  {
    sha256sum "$image" "$claimed"
    if [ -s "$gt/bytes-at-path.bin" ]; then sha256sum "$gt/bytes-at-path.bin"; else echo "no file at /$path"; fi
  } > "$gt/hashes.txt"
  rm -f "$gt/bytes-at-path.bin"
}

# path_bytes IMAGE PATH FILE: the file at PATH in the image, dumped with debugfs as A3 did
path_bytes() { debugfs -R "dump /$2 $3" "$1" >>"$LOG" 2>&1; [ -s "$3" ] || { echo "setup failed: no /$2 in $1" >>"$LOG"; exit 3; }; }

# image_claim CASE IMAGE PATH FILE: acquire the image, record FILE as extracted from PATH
image_claim() {
  local case=$1 image=$2 path=$3 file=$4 img
  groundtruth "$image" "$path" "$file"
  pt case create "$case" --actor examiner-01
  img=$(pt_id acquire "$case" "$image" --actor examiner-01 --sign)
  [ -n "$img" ] || { echo "setup failed: no evidence ID for the image" >>"$LOG"; exit 3; }
  pt derive "$case" "$img" --as "extracted:/$path" --file "$file" --actor examiner-01 --sign
  pt export "$case" --out "$case.zip" --sign examiner-01 --actor examiner-01
  expect "$case"
  verify "$case.zip" --pubkey $K/examiner-01.pub.pem --ledger-checkpoint "$(checkpoint)"
}

PUB1="--pubkey $K/examiner-01.pub.pem"
PUBI="--pubkey $K/investigator-02.pub.pem"

case "$RECIPE" in
  init)
    start ;;
  replay)
    # A frozen package from another host: /replay holds package.zip,
    # pubkey.pem and verify-args.txt (fedora_bundle.py).
    mapfile -t args < /replay/verify-args.txt
    for i in "${!args[@]}"; do [ "${args[$i]}" = pubkey.pem ] && args[i]=/replay/pubkey.pem; done
    cp /replay/package.zip replay.zip
    measure verify replay.zip pt-verify replay.zip "${args[@]}" --json
    cd / && rm -rf "$WORK" ;;
  n1)
    # As eviSeal's N1 gets N1's checkpoint (A4 section 5.2, #46).
    n1_package; expect case-n1
    verify N1.zip $PUB1 --ledger-checkpoint "$(cat n1.checkpoint)" ;;
  f0)
    # A3's N1 run: no checkpoint.
    n1_package; expect case-n1
    verify N1.zip $PUB1 ;;
  t1)
    n1_package; expect case-n1; $TAMPER modify-exhibit N1.zip T1.zip
    verify T1.zip $PUB1 --ledger-checkpoint "$(cat n1.checkpoint)" ;;
  p8)
    n1_package; expect case-n1; $TAMPER modify-exhibit N1.zip P8.zip
    verify P8.zip $PUB1 ;;
  t2)
    n1_package; expect case-n1; $TAMPER remove-file N1.zip T2.zip cover.md
    verify T2.zip $PUB1 --ledger-checkpoint "$(cat n1.checkpoint)" ;;
  t3)
    n1_package; expect case-n1
    verify N1.zip --pubkey $K/examiner-02.pub.pem --ledger-checkpoint "$(cat n1.checkpoint)" ;;
  t4)
    n1_package; expect case-n1
    verify N1.zip ;;
  t5)
    # A3: a second export of case-n1, signed by examiner-02, verified with examiner-01's key.
    # Not built from N1.zip, so its checkpoint is taken right after its own export.
    n1_package; expect case-n1
    pt export case-n1 --out T5.zip --sign examiner-02 --actor examiner-02
    verify T5.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  t6)
    n1_package; expect case-n1; $TAMPER set-case N1.zip T6.zip case-zz
    verify T6.zip $PUB1 --ledger-checkpoint "$(cat n1.checkpoint)" ;;
  t7)
    n1_package; expect case-n1; $TAMPER drop-last-event N1.zip T7.zip
    verify T7.zip $PUB1 --ledger-checkpoint "$(cat n1.checkpoint)" ;;
  c1|c2|c3|s1|s2|s3)
    n1_package; expect case-n1; $EXTRA "$RECIPE" N1.zip "$RECIPE.zip"
    verify "$RECIPE.zip" $PUB1 --ledger-checkpoint "$(cat n1.checkpoint)" ;;
  f3)
    n1_package; expect case-n1
    verify N1.zip $PUB1 --ledger-checkpoint "$($EXTRA ledger-tip N1.zip)" ;;
  p1)
    # A3: later ledger activity in another case, then the ledger checkpoint.
    signed_case case-p1 examiner-01
    pt export case-p1 --out P1.zip --sign examiner-01 --actor examiner-01
    printf 'Unrelated later activity\n' > other.txt
    pt case create case-other --actor examiner-01
    pt acquire case-other other.txt --actor examiner-01 --sign
    pt export case-other --out other.zip --sign examiner-01 --actor examiner-01
    expect case-p1
    verify P1.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  p2)
    p2_pair; expect case-p2
    verify P2-v1.zip $PUB1 --ledger-checkpoint "$(cat p2.checkpoint)" ;;
  n2)
    p2_pair; expect case-p2
    verify P2-v2.zip $PUB1 --ledger-checkpoint "$(cat p2.checkpoint)" ;;
  p3)
    pt --offline case create case-p3 --actor examiner-01
    pt --offline acquire case-p3 "$EXHIBIT" --actor examiner-01 --sign
    pt --offline export case-p3 --out P3.zip --sign examiner-01 --actor examiner-01
    expect case-p3
    verify P3.zip $PUB1 ;;
  p4)
    # A3: a valid package from case-p4; the receiver expected case-n1.
    signed_case case-p4 examiner-01
    pt export case-p4 --out P4.zip --sign examiner-01 --actor examiner-01
    expect case-n1
    verify P4.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  p5)
    pt case create case-p5 --actor examiner-01
    pt acquire case-p5 "$EXHIBIT" --actor examiner-01
    pt export case-p5 --out P5.zip --sign examiner-01 --actor examiner-01
    expect case-p5
    verify P5.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  p6)
    signed_case case-p6 examiner-01
    pt export case-p6 --out P6.zip --sign examiner-01 --actor examiner-01 --exhibits external
    expect case-p6
    verify P6.zip $PUB1 ;;
  v1)
    signed_case case-v1 leader-01; grant case-v1 W-V1 leader-01 access,export
    pt export case-v1 --out V1.zip --sign investigator-02
    expect case-v1
    verify V1.zip $PUBI --ledger-checkpoint "$(checkpoint)" ;;
  a1)
    signed_case case-a1 leader-01; grant case-a1 W-A1 leader-01 access,export --key intruder-03
    pt export case-a1 --out A1.zip --sign investigator-02
    expect case-a1
    verify A1.zip $PUBI --ledger-checkpoint "$(checkpoint)" ;;
  a2)
    pt case create case-a2 --actor leader-01
    first=$(pt_id acquire case-a2 "$EXHIBIT" --actor leader-01 --sign)
    head -c 200000 /dev/urandom > a2-disk.bin
    pt acquire case-a2 a2-disk.bin --actor leader-01 --sign
    grant case-a2 W-A2 leader-01 access,export --evidence "$first"
    pt export case-a2 --out A2.zip --sign investigator-02
    expect case-a2
    verify A2.zip $PUBI --ledger-checkpoint "$(checkpoint)" ;;
  a3)
    signed_case case-a3 leader-01; grant case-a3 W-A3 leader-01 access
    expect case-a3
    measure export "" prooftrail export case-a3 --out A3.zip --sign investigator-02
    if [ "$REP" = 1 ]; then  # A3 copied the export output as the readable log
      { echo "\$ prooftrail export case-a3 --out A3.zip --sign investigator-02"
        cat "$OUT/report.json" "$OUT/stderr.txt"
        echo "exit code: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["exit_code"])' "$OUT/measure.json")"
      } > "$OUT/readable.txt"
    fi ;;
  a4)
    signed_case case-a4 leader-01; grant case-a4 W-A4 investigator-02 access,export
    pt export case-a4 --out A4.zip --sign investigator-02
    expect case-a4
    verify A4.zip $PUBI --ledger-checkpoint "$(checkpoint)" ;;
  n3)   path_bytes "$DFR15" Lyra-dir-X4/Vega-FileInDir-X4 vega.txt
        image_claim case-n3 "$DFR15" Lyra-dir-X4/Vega-FileInDir-X4 vega.txt ;;
  i1a)  printf 'This text was never inside the image\n' > fake.txt
        image_claim case-i1a "$DFR15" fake-X4.txt fake.txt ;;
  i2)   printf 'Other bytes under a listed path\n' > i2-other.txt
        image_claim case-i2 "$DFR15" Mintaka-X4.txt i2-other.txt ;;
  i3)   path_bytes "$DFR15" Lyra-dir-X4/Vega-FileInDir-X4 i3-vega.txt
        image_claim case-i3 "$DFR15" Lyra-dir-X4/absent-X4.txt i3-vega.txt ;;
  i4)   path_bytes "$DFR15" Canopus-hard-link-X4.txt canopus.txt
        image_claim case-i4 "$DFR15" Canopus-hard-link-X4.txt canopus.txt ;;
  i1b)
    cp "$EXHIBIT" in-fat.bin
    rm -f fat.img; truncate -s 8M fat.img && mkfs.vfat -n EVISEAL fat.img >>"$LOG" 2>&1
    mcopy -i fat.img in-fat.bin ::/IN-FAT.BIN
    mkdir -p "$OUT/groundtruth"
    { mdir -i fat.img ::/; } > "$OUT/groundtruth/fat-listing.txt" 2>&1
    dpkg-query -W dosfstools mtools > "$OUT/groundtruth/tool-versions.txt" 2>&1
    sha256sum fat.img in-fat.bin > "$OUT/groundtruth/hashes.txt"
    pt case create case-i1b --actor examiner-01
    img=$(pt_id acquire case-i1b fat.img --actor examiner-01 --sign)
    [ -n "$img" ] || { echo "setup failed: no evidence ID for the image" >>"$LOG"; exit 3; }
    pt derive case-i1b "$img" --as extracted:/IN-FAT.BIN --file in-fat.bin --actor examiner-01 --sign
    pt export case-i1b --out case-i1b.zip --sign examiner-01 --actor examiner-01
    expect case-i1b
    verify case-i1b.zip $PUB1 --ledger-checkpoint "$(checkpoint)" ;;
  *)
    echo "unknown recipe: $RECIPE" >&2; exit 2 ;;
esac
