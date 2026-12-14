#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Run on the QNX target as root: mount the evidence disk with sync=mandatory.
#   sh seal-mount.sh [DEVICE] [MOUNTPOINT]      (defaults: /dev/hd1 /seal)
# The disk must already hold a Power-Safe (qnx6) filesystem: mkqnx6fs DEVICE
DEV=${1:-/dev/hd1}
MNT=${2:-/seal}

if [ ! -e "$DEV" ]; then
    echo "seal-mount: $DEV not found (is the second disk attached?)"
    exit 1
fi
if mount | grep -q " on $MNT "; then
    echo "seal-mount: $MNT already mounted"
    exit 0
fi
mkdir -p "$MNT"
# sync=mandatory (the default, stated explicitly): refuse a read/write mount
# unless the drive honours flush commands, so fsync() really means "on disk".
mount -t qnx6 -o sync=mandatory "$DEV" "$MNT" || exit 1
echo "seal-mount: $DEV on $MNT (qnx6, sync=mandatory)"
