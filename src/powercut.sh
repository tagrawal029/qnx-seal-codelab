#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Host side: a power-cut campaign. Each round boots the VM, verifies the
# store left by the previous cut, starts the recorder, then kills QEMU with
# SIGKILL at a random moment - the guest gets no warning, exactly like
# pulling the plug. Prints counts and PASS/FAIL only.
#   VM=~/seal-vm ROUNDS=10 ./powercut.sh
VM=${VM:-$HOME/seal-vm}
ROUNDS=${ROUNDS:-10}
SSH="ssh -p 10022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1"
HERE=$(cd "$(dirname "$0")" && pwd)

acked=0; pass=0; fail=0; t_full=0; t_pre=0; t_absent=0

sh "$HERE/stop-qemu.sh" >/dev/null   # start from a stopped VM

boot() {
    rm -f "$VM/qemu.pid"
    sh "$HERE/run-qemu.sh" || exit 1
    i=0
    until $SSH true 2>/dev/null; do
        i=$((i + 1)); [ $i -gt 300 ] && { echo "powercut: VM did not come up"; exit 1; }
        sleep 1
    done
    $SSH 'sh seal/seal-mount.sh' >/dev/null || { echo "powercut: mount failed"; exit 1; }
}

verify() {   # $1 = label
    out=$($SSH "seal/sealverify -a $acked -v /seal/rec")
    res=$(echo "$out" | grep '^RESULT:')
    tail_class=$(echo "$out" | grep '^  seq ' | tail -1 | awk '{print $3}')
    echo "$1: acked=$acked -> $res (last record: ${tail_class:-none})"
    case "$res" in "RESULT: PASS"*) pass=$((pass + 1));; *) fail=$((fail + 1));; esac
    case "$tail_class" in full) t_full=$((t_full + 1));; pre-only) t_pre=$((t_pre + 1));; absent) t_absent=$((t_absent + 1));; esac
}

r=1
while [ $r -le $ROUNDS ]; do
    boot
    [ $r -gt 1 ] && verify "cut $((r - 1))/$ROUNDS"
    $SSH 'seal/sealrec -c 1 -p 40 /seal/rec' > "$VM/round.log" 2>&1 &
    sleep $(( $(od -An -N1 -tu1 /dev/urandom) % 5 + 3 ))   # random moment
    kill -9 "$(cat "$VM/qemu.pid")"                          # pull the plug
    wait 2>/dev/null
    last=$(grep '^sealed ' "$VM/round.log" | tail -1 | cut -d' ' -f2)
    [ -n "$last" ] && [ "$last" -gt "$acked" ] && acked=$last
    r=$((r + 1))
done
boot
verify "cut $ROUNDS/$ROUNDS"
sh "$HERE/stop-qemu.sh" >/dev/null

echo "power cuts: $ROUNDS  PASS: $pass  FAIL: $fail"
echo "state of the in-flight record at each cut: full=$t_full pre-only=$t_pre absent=$t_absent"
[ $fail -eq 0 ]
