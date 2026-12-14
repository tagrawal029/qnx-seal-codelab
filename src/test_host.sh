#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Host-only tests (Linux, gcc). They exercise the portable logic: record
# format, two-phase commit, recovery and the verifier's classification.
# Killing a *process* is not a power cut (the host page cache survives),
# so the real power-loss proof is powercut.sh against a QNX target.
set -u
B=build/host
T=$(mktemp -d)
S=$T/rec
pass=0; fail=0
ok()   { pass=$((pass + 1)); echo "PASS  $1"; }
bad()  { fail=$((fail + 1)); echo "FAIL  $1"; }
expect() {   # $1 = label, $2 = expected exit status, $3... = command
    label=$1; want=$2; shift 2
    out=$("$@" 2>&1); got=$?
    if [ "$got" -eq "$want" ]; then ok "$label"; else bad "$label (exit $got, want $want)"; echo "$out"; fi
}

# 1. clean run
$B/sealrec -q -n 50 "$S" >/dev/null
expect "50 records sealed and verified" 0 $B/sealverify -a 50 "$S"
$B/sealverify "$S" | grep -q 'full=50 pre-only=0 absent=0 corrupt=0' && ok "counts full=50" || bad "counts full=50"
expect "python cross-check of format (sha256 + crc32)" 0 python3 forge.py check "$S/00000050.full"

# 2. crash rounds: SIGKILL the recorder at a random point, verify, resume
acked=50; rounds=0; rpass=0; tf=0; tp=0; ta=0
while [ $rounds -lt 30 ]; do
    $B/sealrec "$S" > "$T/log" 2>&1 &
    pid=$!
    sleep 0.0$(( $(od -An -N1 -tu1 /dev/urandom) % 9 + 1 ))
    kill -9 $pid; wait $pid 2>/dev/null
    last=$(grep '^sealed ' "$T/log" | tail -1 | cut -d' ' -f2)
    [ -n "$last" ] && acked=$last
    out=$($B/sealverify -v -a "$acked" "$S")
    echo "$out" | grep -q '^RESULT: PASS' && rpass=$((rpass + 1))
    case $(echo "$out" | grep '^  seq ' | tail -1 | awk '{print $3}') in
        full) tf=$((tf + 1));; pre-only) tp=$((tp + 1));; absent) ta=$((ta + 1));; esac
    rounds=$((rounds + 1))
done
echo "      crash rounds: $rounds  PASS: $rpass  last record: full=$tf pre-only=$tp absent=$ta"
[ $rpass -eq $rounds ] && ok "every crash round verifies" || bad "every crash round verifies"

# 3. recovery completes a pre-only record and removes stale temp files
$B/sealrec -q -n $((acked + 5)) "$S" >/dev/null
n=$(ls "$S" | grep -c '\.full$')
rm "$S/$(printf %08u $n).full"
printf 'torn' > "$S/.tmp-$(printf %08u $((n + 1))).1"
$B/sealverify "$S" | grep -q 'pre-only=1' && ok "deleted tail .full -> pre-only" || bad "deleted tail .full -> pre-only"
expect "pre-only tail + torn temp still PASS" 0 $B/sealverify "$S"
$B/sealrec -n $((n + 2)) "$S" | grep -q 'completed-pre=1 temps-removed=1' && ok "recovery completes pre + removes temp" || bad "recovery completes pre + removes temp"
$B/sealverify -v "$S" | grep -q "seq $n: full (recovered)" && ok "recovered record flagged" || bad "recovered record flagged"
expect "store PASS after recovery" 0 $B/sealverify "$S"

# 4. tamper detection
cp -r "$S" "$T/a"; printf 'X' | dd of="$T/a/00000010.full" bs=1 seek=60 conv=notrunc 2>/dev/null
expect "flipped byte -> FAIL (corrupt)" 1 $B/sealverify "$T/a"
cp -r "$S" "$T/b"; python3 forge.py forge "$T/b/00000010.full" >/dev/null
$B/sealverify "$T/b" | grep -q 'chain-breaks=1' && ok "valid-CRC forgery -> chain break" || bad "valid-CRC forgery -> chain break"
expect "forgery -> FAIL" 1 $B/sealverify "$T/b"
cp -r "$S" "$T/c"; rm "$T/c/00000010.full" "$T/c/00000010.pre"
$B/sealverify "$T/c" | grep -q 'holes=1' && ok "deleted middle record -> hole" || bad "deleted middle record -> hole"
expect "hole -> FAIL" 1 $B/sealverify "$T/c"
cp -r "$S" "$T/d"; rm "$T/d/00000010.full"
expect "pre-only in the middle -> FAIL" 1 $B/sealverify "$T/d"
expect "ack beyond last full -> FAIL" 1 $B/sealverify -a 99999 "$S"
expect "recorder refuses to append to a broken store" 3 $B/sealrec -n 1000 "$T/b"

# 5. intruder smoke test (same user, no policy: everything is allowed)
$B/sealrec "$S" >/dev/null 2>&1 &
rp=$!; sleep 0.2
$B/intruder $rp "$S" > "$T/intr"; n_allowed=$?
kill -9 $rp; wait $rp 2>/dev/null
grep -q 'ALLOWED' "$T/intr" && ok "intruder runs ($n_allowed of 4 allowed without a policy)" || bad "intruder runs"
expect "intruder -n attempts nothing" 0 $B/intruder -n $$ "$S"

rm -rf "$T"
echo "host tests: $pass passed, $fail failed"
[ $fail -eq 0 ]
