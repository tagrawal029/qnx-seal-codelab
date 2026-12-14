#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Host side: cleanly stop the QEMU VM started by run-qemu.sh.
# QNX `shutdown` on its own REBOOTS, so we ask for `shutdown -b` (halt, no
# reboot), give the guest a moment, then end the QEMU process.
#   VM=~/seal-vm ./stop-qemu.sh
VM=${VM:-$HOME/seal-vm}
SSH="ssh -p 10022 -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1"

PID=$(cat "$VM/qemu.pid" 2>/dev/null)
if [ -z "$PID" ] || ! ps -p "$PID" -o comm= 2>/dev/null | grep -q qemu; then
    echo "stop-qemu: no VM running"
    rm -f "$VM/qemu.pid"
    exit 0
fi
$SSH 'shutdown -b' >/dev/null 2>&1 && sleep 5
kill "$PID" 2>/dev/null
i=0
while kill -0 "$PID" 2>/dev/null; do
    i=$((i + 1)); [ $i -gt 10 ] && kill -9 "$PID" 2>/dev/null
    sleep 1
done
rm -f "$VM/qemu.pid"
echo "stop-qemu: VM stopped"
