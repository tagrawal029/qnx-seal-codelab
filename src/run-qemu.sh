#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Host side: boot the mkqnximage x86_64 QEMU image with a second raw disk
# (the evidence disk) and ssh forwarded to localhost:10022. QEMU runs in
# the background; its PID is in $VM/qemu.pid so we can "pull the plug".
#   VM=~/seal-vm ./run-qemu.sh
VM=${VM:-$HOME/seal-vm}
KVM=""
[ -w /dev/kvm ] && KVM="-enable-kvm -cpu host"

exec qemu-system-x86_64 $KVM -smp 2 -m 1G \
    -kernel "$VM/output/ifs.bin" \
    -drive file="$VM/output/disk-qemu.vmdk",if=ide,id=drv0 \
    -drive file="$VM/seal.img",if=ide,index=1,format=raw \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:10022-:22 \
    -device virtio-net-pci,netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 \
    -device virtio-rng-pci,rng=rng0 \
    -display none -serial file:"$VM/console.log" \
    -pidfile "$VM/qemu.pid" -daemonize
