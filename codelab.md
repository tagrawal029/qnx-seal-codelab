id: crash-safe-records-qnx
title: Seal it before the power dies: crash-safe, tamper-evident records on QNX 8.0
summary: Build a small event recorder that survives power cuts and resists tampering, using the Power-Safe filesystem, a two-phase commit, CPU pinning and a QNX security policy, then prove it by pulling the plug.
categories: Storage & Hardware, Security
tags: intermediate
platforms: QEMU, Raspberry Pi 5
published: 2026-12-15
featured: false
status: draft
authors: Amber team (QNX Global Hackathon 2026)
feedback_link: https://github.com/qnx/codelabs/issues

# Seal it before the power dies: crash-safe, tamper-evident records on QNX 8.0

## Overview
Duration: 3:00

Cars, robots and medical devices all have the same awkward moment: something important happens, and a moment later the power may be gone. Whatever the system wrote down about that event has to survive the cut. It also has to be trustworthy afterwards: nobody, including a buggy or hostile process on the same box, should be able to quietly edit it or stop the recorder.

In this codelab you build **sealrec**, a small event recorder for QNX 8.0, and then try to break it.

### What you'll build

* **sealrec**: a recorder that seals every event in two phases (a small *pre* record, then the *full* record). It uses the classic durable-write pattern: write a temp file, `fsync()`, `rename()`, `fsync()` the directory. Each full record carries a CRC-32 and the SHA-256 hash of the previous record, so the records form a chain.
* **sealverify**: a verifier that classifies every record after a crash as **full**, **pre-only**, **absent** or **corrupt**, and checks the chain.
* **powercut.sh**: a host script that kills the QEMU virtual machine at random moments while sealrec is writing, the closest thing to pulling the plug, and verifies the store after every cut.
* **intruder**: a hostile process that tries to kill the recorder, forge a record and out-prioritise it. A QNX security policy stops it.

### What you'll learn

* How the QNX **Power-Safe filesystem** (`fs-qnx6.so`) commits data, and what `sync=mandatory` promises
* A two-phase commit that can be checked after any power cut
* How to pin a thread to a CPU with `ThreadCtl(_NTO_TCTL_RUNMASK, ...)` and give it a real-time priority
* How to give processes **security types**, train a policy with `secpolgenerate`, and enforce it

### What you'll need

* A free QNX Everywhere non-commercial licence and **QNX SDP 8.0** on a Linux host (Ubuntu 22.04 or 24.04). Ubuntu under **WSL2** on Windows works too: run every host command in the WSL terminal.
* QEMU for x86_64 (`qemu-system-x86_64`), or a Raspberry Pi 5 running QNX 8.0 for the first five steps
* Basic C and shell. All the code is in this codelab and is 0BSD licensed: copy it freely.

> aside negative
> **About results.** The QNX non-commercial licence does not allow publishing performance or benchmark results without approval. Everything in this codelab reports **counts and PASS/FAIL only**, never timings. Please keep it that way if you share your own runs.

## Set up the QNX target
Duration: 10:00

You'll run QNX 8.0 in QEMU on your Linux host. The image is built with `mkqnximage`, which ships with the SDP.

### Install the SDP and QEMU

1. Get a licence and install QNX SDP 8.0 with the QNX Software Center: see [Get a non-commercial QNX licence](https://qnx.github.io/codelabs/get-non-commercial-qnx-license/) and the [SDP quick start](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxsdp.quickstart/topic/about.html).
2. Install QEMU and the tools this codelab uses:

    ```bash
    sudo apt install qemu-system-x86 qemu-utils openssh-client make
    ```

3. Load the SDP environment in every terminal you build from (`~/qnx800` is the Software Center's default install folder; use yours if you changed it), then check that the QNX tools are on your `PATH`:

    ```bash
    source ~/qnx800/qnxsdp-env.sh
    which qcc mkqnximage
    ```

    Both commands should print a path under `~/qnx800/host/linux/x86_64/usr/bin/`. If `which` prints nothing, the `source` line didn't run in this terminal.

4. Optional but recommended: let QEMU use hardware virtualisation (KVM). `run-qemu.sh` uses it automatically when `/dev/kvm` is writable:

    ```bash
    ls -l /dev/kvm && sudo usermod -aG kvm $USER
    ```

    Log out and back in (on WSL: run `wsl --shutdown` in Windows, then reopen Ubuntu) for the group change to apply. If `/dev/kvm` doesn't exist (for example WSL2 without nested virtualisation), everything still works, just more slowly.

### Build a QEMU image

`mkqnximage` builds a bootable image in the current directory. We turn on **security policy generation** (`--secpol=open`) now, so the last step doesn't need a fresh image. In this mode every process is still unconstrained; the system only records what each process does.

```bash
mkdir -p ~/seal-vm && cd ~/seal-vm
[ -f ~/.ssh/id_ed25519.pub ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
mkqnximage --type=qemu --arch=x86_64 --secpol=open \
           --ssh-ident=$HOME/.ssh/id_ed25519.pub --build
ls output/
```

You should see the IFS and the system disk, among other files:

```
disk-qemu.vmdk  ifs.bin  ...
```

The image has a `root` user that may log in over ssh. `--ssh-ident` installs your key so you aren't asked for a password; if you are asked anyway, the password is `root` (mkqnximage images use deliberately obvious passwords; never ship one).

### Get the code

Create a working directory on the host. Each following step adds files to it; the complete set is also listed in the last step.

```bash
mkdir -p ~/sealrec && cd ~/sealrec
```

> aside positive
> **Saving a file from this page:** run `nano run-qemu.sh` (or your editor of choice), paste the code block, then press Ctrl+O, Enter, Ctrl+X. Every file in this codelab goes into `~/sealrec`, and every host command assumes you are in that folder.

Save this script as `run-qemu.sh`. It boots the image with **two** disks: the system disk from mkqnximage, and an empty **evidence disk** (`seal.img`) that we'll format in the next step. QEMU runs in the background, ssh is forwarded to `localhost:10022`, and QEMU's PID goes to `~/seal-vm/qemu.pid` so we can pull the plug later.

```sh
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
```

Save this second script as `stop-qemu.sh`. Note that QNX's `shutdown` command **reboots** by default; the script asks the guest for `shutdown -b` (halt without reboot) and then ends QEMU. Use it whenever this codelab says *stop the VM*.

```sh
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
```

Create the evidence disk and boot:

```bash
chmod +x run-qemu.sh stop-qemu.sh
qemu-img create -f raw ~/seal-vm/seal.img 256M
./run-qemu.sh
ssh -p 10022 root@127.0.0.1 uname -a
```

The first time, ssh asks `Are you sure you want to continue connecting (yes/no/[fingerprint])?`: type `yes`. If you get `Connection refused` or `Connection reset`, the guest is still booting: wait and retry. The boot messages go to `~/seal-vm/console.log` if you want to watch (`tail -f ~/seal-vm/console.log`).

Expected output:

```
QNX localhost 8.0.0 ... x86pc x86_64
```

> aside positive
> **Raspberry Pi 5:** use the Quick Start Target Image, a USB stick as the evidence disk, `make ARCH=aarch64le`, and `ssh qnxuser@<pi-address>` (use `sudo` where this codelab runs commands as root). Your power cut is the real thing: pull the USB-C cable. The security-policy step needs an image you can rebuild with a policy, so it's written for the QEMU image.

## Create a Power-Safe evidence disk
Duration: 7:00

### Why a separate disk?

The QNX **Power-Safe filesystem** (`fs-qnx6.so`) is copy-on-write: it never overwrites live data. A **snapshot** is a committed superblock, a consistent view of the whole filesystem. After an unclean power failure, the filesystem simply mounts the last stable snapshot; there is no journal to replay. Snapshots are taken:

* when `fsync()` is called on any file in the filesystem,
* on a global `sync()`,
* on `mount -ur`, and
* periodically (every 10 seconds by default, `snapshot=` option).

So on qnx6 a successful `fsync()` means "a snapshot containing this data is on the disk". That only holds if the disk really writes its cache when asked. That's what the **`sync=` mount option** controls:

| Option | Meaning |
| --- | --- |
| `sync=mandatory` (default) | The drive must support synchronization, or the filesystem won't mount read/write. |
| `sync=optional` | Try to synchronize, but ignore drives that can't. |
| `sync=none` | Never flush. The docs say this is suitable only with a UPS. |

Keeping the evidence on its own small disk, mounted with `sync=mandatory`, makes the guarantee explicit and keeps the recorder away from the system disk. See [fs-qnx6.so](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/f/fs-qnx6.so.html) and [Power-Safe snapshots](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.user_guide/topic/fsystems_QNX6_snapshots.html).

### Format the disk (once)

The second QEMU disk shows up as `/dev/hd1`. Create a Power-Safe filesystem on it:

```bash
ssh -p 10022 root@127.0.0.1
# on the target:
ls /dev/hd*
mkqnx6fs /dev/hd1
```

Expected: `ls` lists `/dev/hd0` (the system disk, plus its partitions) and `/dev/hd1`. `mkqnx6fs` asks you to confirm before it erases the disk; answer `y`:

```
All files on /dev/hd1 will be lost!
Confirm filesystem re-format (y) or (n): y
Format fs-qnx6: ... blocks, ... inodes, ... groups
```

Type `exit` to leave the target shell. If the target says `mkqnx6fs: not found`, copy it from the SDP (from the host, in `~/sealrec`, with the SDP environment loaded): `scp -P 10022 $QNX_TARGET/x86_64/sbin/mkqnx6fs root@127.0.0.1:/tmp/` and run `/tmp/mkqnx6fs /dev/hd1` on the target.

### Mount it with sync=mandatory

This small script mounts the disk; it runs on the target after every boot. Save it on the host as `seal-mount.sh`:

```sh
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
```

Copy it over and run it (from the host):

```bash
ssh -p 10022 root@127.0.0.1 'mkdir -p seal'
scp -P 10022 seal-mount.sh root@127.0.0.1:seal/
ssh -p 10022 root@127.0.0.1 'sh seal/seal-mount.sh && mount | grep seal'
```

Expected output:

```
seal-mount: /dev/hd1 on /seal (qnx6, sync=mandatory)
/dev/hd1 on /seal type qnx6
```

> aside negative
> If the mount fails with `sync=mandatory`, the virtual drive is not advertising cache flushes. Do **not** switch to `sync=none` to make it work: that removes the guarantee this whole codelab is about. Check that `run-qemu.sh` doesn't set a `cache=` mode on the evidence disk.

## Seal records with a two-phase commit
Duration: 15:00

### The idea

Every event becomes up to two small files in `/seal/rec`:

```
00000042.pre    phase 1: "event 42 happened"       (small, durable first)
00000042.full   phase 2: the complete event record (durable second)
```

Each file is written with the same four steps:

1. write the record to a temp name (`.tmp-00000042.2`) and `fsync()` it: the **data** is durable;
2. `rename()` it to its final name: POSIX guarantees the name switches atomically, so the final name never points at a half-written file;
3. `fsync()` the **directory**: the **name** is durable;
4. only then tell the world (`sealed 42`).

Because the recorder only says `sealed N` after step 3 of the full record, that line is a promise the verifier can check after any crash: **every acknowledged record must be full**. A cut can only ever affect the one record that was in flight, and each of its possible states is easy to recognise:

| State after a cut | Meaning |
| --- | --- |
| **absent** | cut before phase 1 was durable: no file at all |
| **pre-only** | cut between the phases: we know *that* the event happened |
| **full** | cut after phase 2: the record survived |
| **corrupt** | a published record fails its checks: this must **never** happen |

On restart the recorder completes a pre-only record (flagged *recovered*) and deletes leftover temp files.

### Tamper evidence

Each record is a fixed 212 bytes with a CRC-32 (catches torn or garbled bytes) and a SHA-256 over its own contents. Each full record also stores the hash of the previous full record. Editing, deleting or reordering a record breaks the chain at that point, even if the forger recomputes the CRC.

> aside negative
> A hash chain detects changes *below* the head. Someone who can rewrite the whole tail can rebuild a valid chain. Real systems anchor the head hash somewhere else (a signature with a key the attacker doesn't have, a second device, a log server). The security-policy step makes sure other processes can't touch the store at all.

### The shared code: seal.h and seal.c

`seal.h` defines the record format and the API:

```c
/* SPDX-License-Identifier: 0BSD
 * seal.h - shared record format for the "Seal it before the power dies" codelab.
 *
 * Every event is stored as up to two small files in one directory:
 *   00000042.pre   phase 1: "an event happened" (written first, small)
 *   00000042.full  phase 2: the complete record   (written second)
 * Each file is written to a temp name, fsync'd, renamed into place, and the
 * directory is fsync'd. A file that has its final name is therefore complete.
 *
 * Records are a fixed SEAL_REC_SIZE bytes, little-endian, protected by a
 * CRC-32 (catches torn/garbled bytes) and a SHA-256 hash chain (each full
 * record carries the hash of the previous full record, so edits, deletions
 * and reordering are detected).
 */
#ifndef SEAL_H
#define SEAL_H

#include <stddef.h>
#include <stdint.h>

#define SEAL_MAGIC        "SEAL"
#define SEAL_VERSION      1
#define SEAL_PHASE_PRE    1
#define SEAL_PHASE_FULL   2
#define SEAL_FLAG_RECOVERED 0x01u   /* full record completed from a pre record after a cut */
#define SEAL_PAYLOAD_MAX  128
#define SEAL_HASH_LEN     32

/* magic(4) version(1) phase(1) flags(1) pad(1) seq(4) len(4)
 * prev_hash(32) payload(128) self_hash(32) crc32(4) */
#define SEAL_REC_SIZE (4 + 4 + 4 + 4 + SEAL_HASH_LEN + SEAL_PAYLOAD_MAX + SEAL_HASH_LEN + 4)

struct seal_rec {
    uint8_t  phase;
    uint8_t  flags;
    uint32_t seq;
    uint32_t payload_len;
    uint8_t  prev_hash[SEAL_HASH_LEN];
    uint8_t  payload[SEAL_PAYLOAD_MAX];
    uint8_t  self_hash[SEAL_HASH_LEN];   /* filled by seal_encode() */
};

/* Classification of one sequence number, as reported by the verifier. */
enum seal_class { SEAL_ABSENT = 0, SEAL_PRE_ONLY, SEAL_FULL, SEAL_CORRUPT };

/* ---- primitives (seal.c) ---- */
uint32_t seal_crc32(const uint8_t *p, size_t n);
void     seal_sha256(const uint8_t *p, size_t n, uint8_t out[SEAL_HASH_LEN]);
void     seal_hex(const uint8_t *h, size_t n, char *out /* 2n+1 */);

/* Serialise r into buf (SEAL_REC_SIZE bytes); computes r->self_hash. */
void seal_encode(struct seal_rec *r, uint8_t buf[SEAL_REC_SIZE]);
/* Parse and check magic/version/CRC/self-hash. 0 = ok, -1 = corrupt. */
int  seal_decode(const uint8_t buf[SEAL_REC_SIZE], struct seal_rec *r);

/* ---- durable file operations (seal.c) ---- */
/* Two-phase write: temp file, fsync, rename, fsync(dir). 0 = ok, -1 = errno set. */
int  seal_write_durable(const char *dir, uint32_t seq, int phase,
                        const uint8_t buf[SEAL_REC_SIZE]);
/* Read one record file. 1 = valid, 0 = no such file, -1 = present but corrupt. */
int  seal_read(const char *dir, uint32_t seq, int phase, struct seal_rec *r);
void seal_path(char *out, size_t n, const char *dir, uint32_t seq, int phase);

/* ---- store scan (seal.c), used by both the recorder and the verifier ---- */
struct seal_scan {
    uint32_t max_seq_seen;     /* highest seq with any file */
    uint32_t last_full;        /* highest seq F such that 1..F are all valid full records */
    uint32_t n_full, n_pre_only, n_absent, n_corrupt, n_chain_breaks;
    uint32_t n_temps, n_foreign;
    uint32_t n_holes;          /* absent/pre-only records *below* a full record */
    uint8_t  head_hash[SEAL_HASH_LEN];   /* self_hash of record last_full (zeros if none) */
};
/* Scan the store. 'upto' = classify at least seq 1..upto. If cls != NULL it
 * receives the class of each seq (cls must hold cls_cap entries). */
int  seal_scan_dir(const char *dir, uint32_t upto, struct seal_scan *s,
                   enum seal_class *cls, uint32_t cls_cap, int verbose);

/* Diagnostics counter: how often fsync(dir) was unsupported and the
 * filesystem-wide fallback was used instead. */
extern unsigned seal_dir_fsync_fallbacks;

#endif
```

`seal.c` has the CRC-32, a compact SHA-256, the record encoder and decoder, the durable two-phase write and the store scanner. It's plain POSIX C. Look at `seal_write_durable()`: that's the four steps above. On some filesystems `fsync()` on a directory isn't supported. On the Power-Safe filesystem any `fsync()` commits a snapshot of the whole filesystem, including the rename, so `fsync()`ing the renamed file again is an equivalent fallback; the recorder counts how often it needed it.

```c
/* SPDX-License-Identifier: 0BSD
 * seal.c - record encoding, CRC-32, SHA-256, durable two-phase writes and
 * the store scanner shared by sealrec (writer) and sealverify (verifier).
 * Plain POSIX C; nothing in this file is QNX-specific.
 */
#define _POSIX_C_SOURCE 200809L
#include "seal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_DSYNC
#define O_DSYNC 0
#endif

unsigned seal_dir_fsync_fallbacks;

/* ------------------------------------------------------------------ CRC-32 */
uint32_t seal_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

/* ----------------------------------------------------------------- SHA-256 */
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t h[8], const uint8_t *b)
{
    uint32_t w[64], a, bb, c, d, e, f, g, hh;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)b[4*i] << 24 | (uint32_t)b[4*i+1] << 16 | (uint32_t)b[4*i+2] << 8 | b[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = h[0]; bb = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void seal_sha256(const uint8_t *p, size_t n, uint8_t out[SEAL_HASH_LEN])
{
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint8_t tail[128];
    size_t full = n / 64, rem = n % 64, tl;
    uint64_t bits = (uint64_t)n * 8;

    for (size_t i = 0; i < full; i++)
        sha256_block(h, p + 64 * i);
    memset(tail, 0, sizeof tail);
    memcpy(tail, p + 64 * full, rem);
    tail[rem] = 0x80;
    tl = (rem < 56) ? 64 : 128;
    for (int i = 0; i < 8; i++)
        tail[tl - 1 - i] = (uint8_t)(bits >> (8 * i));
    sha256_block(h, tail);
    if (tl == 128)
        sha256_block(h, tail + 64);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (uint8_t)(h[i] >> 24); out[4*i+1] = (uint8_t)(h[i] >> 16);
        out[4*i+2] = (uint8_t)(h[i] >> 8); out[4*i+3] = (uint8_t)h[i];
    }
}

void seal_hex(const uint8_t *h, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2*i] = hx[h[i] >> 4];
        out[2*i+1] = hx[h[i] & 15];
    }
    out[2*n] = '\0';
}

/* ------------------------------------------------------------ encode/decode */
static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

#define OFF_SEQ     8
#define OFF_LEN     12
#define OFF_PREV    16
#define OFF_PAYLOAD (OFF_PREV + SEAL_HASH_LEN)
#define OFF_SELF    (OFF_PAYLOAD + SEAL_PAYLOAD_MAX)
#define OFF_CRC     (OFF_SELF + SEAL_HASH_LEN)

void seal_encode(struct seal_rec *r, uint8_t buf[SEAL_REC_SIZE])
{
    memset(buf, 0, SEAL_REC_SIZE);
    memcpy(buf, SEAL_MAGIC, 4);
    buf[4] = SEAL_VERSION;
    buf[5] = r->phase;
    buf[6] = r->flags;
    put32(buf + OFF_SEQ, r->seq);
    put32(buf + OFF_LEN, r->payload_len);
    memcpy(buf + OFF_PREV, r->prev_hash, SEAL_HASH_LEN);
    memcpy(buf + OFF_PAYLOAD, r->payload, SEAL_PAYLOAD_MAX);
    seal_sha256(buf, OFF_SELF, r->self_hash);
    memcpy(buf + OFF_SELF, r->self_hash, SEAL_HASH_LEN);
    put32(buf + OFF_CRC, seal_crc32(buf, OFF_CRC));
}

int seal_decode(const uint8_t buf[SEAL_REC_SIZE], struct seal_rec *r)
{
    uint8_t h[SEAL_HASH_LEN];

    if (memcmp(buf, SEAL_MAGIC, 4) != 0 || buf[4] != SEAL_VERSION)
        return -1;
    if (get32(buf + OFF_CRC) != seal_crc32(buf, OFF_CRC))
        return -1;
    seal_sha256(buf, OFF_SELF, h);
    if (memcmp(h, buf + OFF_SELF, SEAL_HASH_LEN) != 0)
        return -1;
    r->phase = buf[5];
    r->flags = buf[6];
    r->seq = get32(buf + OFF_SEQ);
    r->payload_len = get32(buf + OFF_LEN);
    if (r->payload_len > SEAL_PAYLOAD_MAX)
        return -1;
    memcpy(r->prev_hash, buf + OFF_PREV, SEAL_HASH_LEN);
    memcpy(r->payload, buf + OFF_PAYLOAD, SEAL_PAYLOAD_MAX);
    memcpy(r->self_hash, h, SEAL_HASH_LEN);
    return 0;
}

/* ----------------------------------------------------------- durable write */
void seal_path(char *out, size_t n, const char *dir, uint32_t seq, int phase)
{
    snprintf(out, n, "%s/%08u.%s", dir, (unsigned)seq, phase == SEAL_PHASE_PRE ? "pre" : "full");
}

static int write_all(int fd, const uint8_t *p, size_t n)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* fsync the directory so the rename itself is durable. Some filesystems
 * reject fsync() on a directory descriptor; on the QNX Power-Safe filesystem
 * any fsync() commits a snapshot of the whole filesystem, so fsync()ing the
 * just-renamed file again is an equivalent fallback there. */
static int fsync_dir_or_fallback(const char *dir, int file_fd)
{
    int dfd = open(dir, O_RDONLY);
    if (dfd >= 0) {
        int rc = fsync(dfd);
        int e = errno;
        close(dfd);
        if (rc == 0)
            return 0;
        if (e != EINVAL && e != EBADF && e != ENOTSUP && e != EISDIR && e != EACCES) {
            errno = e;
            return -1;
        }
    }
    seal_dir_fsync_fallbacks++;
    return fsync(file_fd);
}

int seal_write_durable(const char *dir, uint32_t seq, int phase,
                       const uint8_t buf[SEAL_REC_SIZE])
{
    char tmp[512], dst[512];
    int fd, e;

    snprintf(tmp, sizeof tmp, "%s/.tmp-%08u.%d", dir, (unsigned)seq, phase);
    seal_path(dst, sizeof dst, dir, seq, phase);

    unlink(tmp);   /* a leftover from an earlier cut; it was never renamed, so never valid */
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_DSYNC, 0600);
    if (fd < 0 && errno == EINVAL)   /* filesystem without synchronized I/O: rely on fsync() */
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    if (write_all(fd, buf, SEAL_REC_SIZE) != 0 || fsync(fd) != 0)  /* 1: data durable */
        goto fail;
    if (rename(tmp, dst) != 0)                                      /* 2: atomic publish */
        goto fail;
    if (fsync_dir_or_fallback(dir, fd) != 0)                        /* 3: name durable */
        goto fail;
    return close(fd);
fail:
    e = errno;
    close(fd);
    unlink(tmp);
    errno = e;
    return -1;
}

/* 1 = valid, 0 = absent, -1 = present but corrupt (wrong size, CRC, hash, seq, phase) */
int seal_read(const char *dir, uint32_t seq, int phase, struct seal_rec *r)
{
    char path[512];
    uint8_t buf[SEAL_REC_SIZE + 1];
    ssize_t n, got = 0;
    int fd;

    seal_path(path, sizeof path, dir, seq, phase);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    while ((n = read(fd, buf + got, sizeof buf - (size_t)got)) > 0)
        got += n;
    close(fd);
    if (got != SEAL_REC_SIZE || seal_decode(buf, r) != 0)
        return -1;
    if (r->seq != seq || r->phase != phase)
        return -1;
    return 1;
}

/* --------------------------------------------------------------- scanning */
static int parse_name(const char *name, uint32_t *seq, int *phase)
{
    char *end;
    unsigned long v;

    if (strlen(name) < 12)
        return 0;
    for (int i = 0; i < 8; i++)
        if (name[i] < '0' || name[i] > '9')
            return 0;
    v = strtoul(name, &end, 10);
    if (end != name + 8 || v == 0)
        return 0;
    if (strcmp(end, ".pre") == 0)
        *phase = SEAL_PHASE_PRE;
    else if (strcmp(end, ".full") == 0)
        *phase = SEAL_PHASE_FULL;
    else
        return 0;
    *seq = (uint32_t)v;
    return 1;
}

static const char *class_name(enum seal_class c)
{
    switch (c) {
    case SEAL_ABSENT:   return "absent";
    case SEAL_PRE_ONLY: return "pre-only";
    case SEAL_FULL:     return "full";
    default:            return "corrupt";
    }
}

int seal_scan_dir(const char *dir, uint32_t upto, struct seal_scan *s,
                  enum seal_class *cls, uint32_t cls_cap, int verbose)
{
    DIR *d;
    struct dirent *de;
    uint8_t prev[SEAL_HASH_LEN];
    uint32_t limit, pending_nonfull = 0;
    int contiguous = 1;

    memset(s, 0, sizeof *s);
    d = opendir(dir);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        uint32_t seq;
        int phase;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (strncmp(de->d_name, ".tmp-", 5) == 0)
            s->n_temps++;
        else if (parse_name(de->d_name, &seq, &phase)) {
            if (seq > s->max_seq_seen)
                s->max_seq_seen = seq;
        } else
            s->n_foreign++;
    }
    closedir(d);

    limit = s->max_seq_seen > upto ? s->max_seq_seen : upto;
    memset(prev, 0, sizeof prev);   /* seq 1 links to the all-zero hash */

    for (uint32_t i = 1; i <= limit; i++) {
        struct seal_rec full, pre;
        int fr = seal_read(dir, i, SEAL_PHASE_FULL, &full);
        int pr = seal_read(dir, i, SEAL_PHASE_PRE, &pre);
        enum seal_class c;

        if (fr < 0 || (fr == 0 && pr < 0)) {
            c = SEAL_CORRUPT;
        } else if (fr > 0) {
            c = SEAL_FULL;
            if (memcmp(full.prev_hash, prev, SEAL_HASH_LEN) != 0) {
                s->n_chain_breaks++;
                if (verbose)
                    printf("  seq %u: chain break (prev-hash does not match record %u)\n",
                           (unsigned)i, (unsigned)(i - 1));
            }
            if (pr > 0 && memcmp(pre.prev_hash, full.prev_hash, SEAL_HASH_LEN) != 0)
                s->n_chain_breaks++;
            memcpy(prev, full.self_hash, SEAL_HASH_LEN);
            s->n_holes += pending_nonfull;   /* non-full records below a full one */
            pending_nonfull = 0;
        } else if (pr > 0) {
            c = SEAL_PRE_ONLY;
            if (memcmp(pre.prev_hash, prev, SEAL_HASH_LEN) != 0)
                s->n_chain_breaks++;
        } else {
            c = SEAL_ABSENT;
        }

        switch (c) {
        case SEAL_FULL:     s->n_full++; break;
        case SEAL_PRE_ONLY: s->n_pre_only++; break;
        case SEAL_ABSENT:   s->n_absent++; break;
        default:            s->n_corrupt++; break;
        }
        if (c == SEAL_FULL && contiguous && s->n_chain_breaks == 0) {
            s->last_full = i;
            memcpy(s->head_hash, full.self_hash, SEAL_HASH_LEN);
        } else if (c != SEAL_FULL) {
            contiguous = 0;
        }
        if (c != SEAL_FULL)
            pending_nonfull++;
        if (cls && i <= cls_cap)
            cls[i - 1] = c;
        if (verbose)
            printf("  seq %u: %s%s\n", (unsigned)i, class_name(c),
                   (c == SEAL_FULL && (full.flags & SEAL_FLAG_RECOVERED)) ? " (recovered)" : "");
    }
    return 0;
}
```

### The recorder: sealrec.c

The recorder runs its work in a dedicated thread, so the next step can pin it to a CPU and raise its priority. It logs each sealed record to the system logger with `slog2f()` as well as to stdout.

```c
/* SPDX-License-Identifier: 0BSD
 * sealrec - a tiny crash-safe, tamper-evident event recorder.
 *
 *   sealrec [-n TOTAL] [-c CPU] [-p PRIO] [-q] DIR
 *
 *   -n TOTAL  stop once the store holds TOTAL records (default 0 = run forever)
 *   -c CPU    pin the recorder thread to this CPU (default: no pinning)
 *   -p PRIO   run the recorder thread SCHED_FIFO at this priority (default: inherit)
 *   -q        quiet: print only every 100th "sealed" line
 *
 * Each event is sealed in two phases (see seal.h). A line "sealed N" is
 * printed only after record N is durable, so it is a promise the verifier
 * can check after a power cut.
 */
#define _GNU_SOURCE
#include "seal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/neutrino.h>   /* ThreadCtl(), _NTO_TCTL_RUNMASK */
#include <sys/slog2.h>      /* slog2_register(), slog2f()     */
static slog2_buffer_t slog_buf;
#define LOG(...) slog2f(slog_buf, 0, SLOG2_INFO, __VA_ARGS__)
#else
#define LOG(...) ((void)0)  /* host build: no system logger */
#endif

struct opts {
    const char *dir;
    unsigned long total;
    int cpu, prio, quiet;
};

/* ---------------------------------------------------------------- logging */
static void log_init(void)
{
#ifdef __QNX__
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.buffer_set_name = "sealrec";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "events";
    cfg.buffer_config[0].num_pages = 4;
    if (slog2_register(&cfg, &slog_buf, 0) == -1)
        fprintf(stderr, "sealrec: slog2_register failed; continuing without system log\n");
#endif
}

/* -------------------------------------------------- real-time thread setup */
static int pin_to_cpu(int cpu)
{
#ifdef __QNX__
    /* The runmask applies to the calling thread only: bit N = CPU N. */
    uint64_t mask = (uint64_t)1 << cpu;
    return ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)mask) == -1 ? -1 : 0;
#elif defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof set, &set);   /* 0 = calling thread on Linux */
#else
    (void)cpu;
    errno = ENOTSUP;
    return -1;
#endif
}

static void setup_thread(const struct opts *o)
{
    if (o->cpu >= 0) {
        if (pin_to_cpu(o->cpu) == 0)
            printf("recorder: pinned to cpu %d\n", o->cpu);
        else
            printf("recorder: pin to cpu %d FAILED (%s)\n", o->cpu, strerror(errno));
    }
    if (o->prio > 0) {
        struct sched_param sp = { .sched_priority = o->prio };
        int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
        if (rc != 0)
            printf("recorder: SCHED_FIFO priority %d FAILED (%s)\n", o->prio, strerror(rc));
    }
    {
        struct sched_param sp;
        int pol;
        if (pthread_getschedparam(pthread_self(), &pol, &sp) == 0)
            printf("recorder: policy=%s priority=%d\n",
                   pol == SCHED_FIFO ? "FIFO" : pol == SCHED_RR ? "RR" : "OTHER",
                   sp.sched_priority);
    }
}

/* ------------------------------------------------------------- the records */
/* Synthetic event payload. A real recorder would put sensor samples here. */
static void make_payload(struct seal_rec *r, int phase)
{
    uint32_t x = r->seq * 2654435761u;
    int n;

    memset(r->payload, 0, sizeof r->payload);
    n = snprintf((char *)r->payload, sizeof r->payload, "event %u: trigger=hard-brake",
                 (unsigned)r->seq);
    if (phase == SEAL_PHASE_FULL) {
        n += snprintf((char *)r->payload + n, sizeof r->payload - (size_t)n, " samples=");
        while (n < 120) {   /* deterministic pseudo "sensor" bytes */
            x = x * 1103515245u + 12345u;
            r->payload[n++] = (uint8_t)('a' + (x >> 16) % 26);
        }
    }
    r->payload_len = (uint32_t)n;
}

static int seal_one(const char *dir, uint32_t seq, uint8_t head[SEAL_HASH_LEN])
{
    struct seal_rec r;
    uint8_t buf[SEAL_REC_SIZE];

    memset(&r, 0, sizeof r);
    r.seq = seq;
    memcpy(r.prev_hash, head, SEAL_HASH_LEN);

    r.phase = SEAL_PHASE_PRE;           /* phase 1: small, written first */
    make_payload(&r, SEAL_PHASE_PRE);
    seal_encode(&r, buf);
    if (seal_write_durable(dir, seq, SEAL_PHASE_PRE, buf) != 0)
        return -1;

    r.phase = SEAL_PHASE_FULL;          /* phase 2: the complete record */
    make_payload(&r, SEAL_PHASE_FULL);
    seal_encode(&r, buf);
    if (seal_write_durable(dir, seq, SEAL_PHASE_FULL, buf) != 0)
        return -1;

    memcpy(head, r.self_hash, SEAL_HASH_LEN);
    return 0;
}

/* After a cut: finish a pre-only record and delete temp files that were never published. */
static int recover(const char *dir, uint32_t *next, uint8_t head[SEAL_HASH_LEN])
{
    struct seal_scan s;
    unsigned removed = 0, completed = 0;
    DIR *d;
    struct dirent *de;

    if (seal_scan_dir(dir, 0, &s, NULL, 0, 0) != 0)
        return -1;
    if (s.n_corrupt || s.n_chain_breaks || s.n_holes || s.n_pre_only > 1) {
        fprintf(stderr, "sealrec: store fails verification; refusing to append (run sealverify -v)\n");
        return -2;
    }
    memcpy(head, s.head_hash, SEAL_HASH_LEN);
    *next = s.last_full + 1;

    if (s.n_pre_only == 1) {   /* it can only be record last_full + 1 */
        struct seal_rec r;
        uint8_t buf[SEAL_REC_SIZE];
        if (seal_read(dir, *next, SEAL_PHASE_PRE, &r) == 1) {
            r.phase = SEAL_PHASE_FULL;
            r.flags |= SEAL_FLAG_RECOVERED;
            seal_encode(&r, buf);
            if (seal_write_durable(dir, *next, SEAL_PHASE_FULL, buf) != 0)
                return -1;
            memcpy(head, r.self_hash, SEAL_HASH_LEN);
            (*next)++;
            completed = 1;
        }
    }
    if ((d = opendir(dir)) != NULL) {
        char path[512];
        while ((de = readdir(d)) != NULL)
            if (strncmp(de->d_name, ".tmp-", 5) == 0) {
                snprintf(path, sizeof path, "%s/%s", dir, de->d_name);
                if (unlink(path) == 0)
                    removed++;
            }
        closedir(d);
    }
    printf("recovery: last-full=%u completed-pre=%u temps-removed=%u\n",
           (unsigned)s.last_full, completed, removed);
    return 0;
}

static void *recorder(void *arg)
{
    const struct opts *o = arg;
    uint8_t head[SEAL_HASH_LEN];
    uint32_t seq;
    unsigned long sealed = 0;
    int rc;

    setup_thread(o);
    rc = recover(o->dir, &seq, head);
    if (rc != 0) {
        if (rc == -1)
            perror("sealrec: recovery");
        return (void *)(intptr_t)3;
    }
    for (; o->total == 0 || seq <= o->total; seq++) {
        if (seal_one(o->dir, seq, head) != 0) {
            perror("sealrec: seal");
            return (void *)(intptr_t)1;
        }
        sealed++;
        LOG("sealed %u", (unsigned)seq);
        if (!o->quiet || seq % 100 == 0)
            printf("sealed %u\n", (unsigned)seq);
    }
    printf("done: sealed-this-run=%lu last=%u dir-fsync-fallbacks=%u\n",
           sealed, (unsigned)(seq - 1), seal_dir_fsync_fallbacks);
    return NULL;
}

int main(int argc, char **argv)
{
    struct opts o = { .dir = NULL, .total = 0, .cpu = -1, .prio = 0, .quiet = 0 };
    pthread_t t;
    void *ret;
    int opt;

    while ((opt = getopt(argc, argv, "n:c:p:q")) != -1) {
        switch (opt) {
        case 'n': o.total = strtoul(optarg, NULL, 10); break;
        case 'c': o.cpu = atoi(optarg); break;
        case 'p': o.prio = atoi(optarg); break;
        case 'q': o.quiet = 1; break;
        default:
            fprintf(stderr, "usage: %s [-n TOTAL] [-c CPU] [-p PRIO] [-q] DIR\n", argv[0]);
            return 2;
        }
    }
    if (optind != argc - 1) {
        fprintf(stderr, "usage: %s [-n TOTAL] [-c CPU] [-p PRIO] [-q] DIR\n", argv[0]);
        return 2;
    }
    o.dir = argv[optind];
    setvbuf(stdout, NULL, _IOLBF, 0);   /* each "sealed N" leaves the process at once */
    if (mkdir(o.dir, 0700) != 0 && errno != EEXIST) {
        perror("sealrec: mkdir");
        return 2;
    }
    printf("sealrec: pid %d store %s\n", (int)getpid(), o.dir);
    log_init();

    if (pthread_create(&t, NULL, recorder, &o) != 0) {
        perror("sealrec: pthread_create");
        return 2;
    }
    pthread_join(t, &ret);
    return (int)(intptr_t)ret;
}
```

### The verifier: sealverify.c

```c
/* SPDX-License-Identifier: 0BSD
 * sealverify - classify every record in a sealrec store and check the chain.
 *
 *   sealverify [-a ACKED] [-v] DIR
 *
 *   -a ACKED  the highest sequence number the recorder reported as "sealed"
 *             before the power was cut. Every record up to ACKED must be full;
 *             record ACKED+1 (the one in flight at the cut) is classified too.
 *   -v        print the class of every sequence number.
 *
 * Each sequence number is classified as
 *   full      the .full record is present, intact and chained to its predecessor
 *   pre-only  only the phase-1 .pre record made it (cut between the phases)
 *   absent    neither file exists (cut before phase 1 was durable)
 *   corrupt   a record file exists but fails its size/CRC/hash checks
 *
 * PASS means: no corrupt records, no chain breaks, no holes (a missing or
 * pre-only record below a full one), and every acknowledged record is full.
 * Exit status: 0 = PASS, 1 = FAIL, 2 = usage or I/O error.
 */
#define _POSIX_C_SOURCE 200809L
#include "seal.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct seal_scan s;
    unsigned long acked = 0;
    int opt, verbose = 0, ok;
    char hex[2 * SEAL_HASH_LEN + 1];

    while ((opt = getopt(argc, argv, "a:v")) != -1) {
        switch (opt) {
        case 'a': acked = strtoul(optarg, NULL, 10); break;
        case 'v': verbose = 1; break;
        default:
            fprintf(stderr, "usage: %s [-a ACKED] [-v] DIR\n", argv[0]);
            return 2;
        }
    }
    if (optind != argc - 1) {
        fprintf(stderr, "usage: %s [-a ACKED] [-v] DIR\n", argv[0]);
        return 2;
    }

    printf("sealverify: store %s\n", argv[optind]);
    if (seal_scan_dir(argv[optind], (uint32_t)(acked ? acked + 1 : 0), &s, NULL, 0, verbose) != 0) {
        perror("sealverify: opendir");
        return 2;
    }

    ok = s.n_corrupt == 0 && s.n_chain_breaks == 0 && s.n_holes == 0 &&
         s.n_pre_only <= 1 && acked <= s.last_full;

    printf("records: full=%u pre-only=%u absent=%u corrupt=%u\n",
           (unsigned)s.n_full, (unsigned)s.n_pre_only, (unsigned)s.n_absent, (unsigned)s.n_corrupt);
    printf("checks: chain-breaks=%u holes=%u temp-files=%u foreign-files=%u\n",
           (unsigned)s.n_chain_breaks, (unsigned)s.n_holes, (unsigned)s.n_temps, (unsigned)s.n_foreign);
    if (acked)
        printf("acknowledged: %lu -> all full: %s\n", acked, acked <= s.last_full ? "yes" : "NO");
    seal_hex(s.head_hash, 8, hex);
    printf("head: seq %u sha256 %s...\n", (unsigned)s.last_full, hex);
    printf("RESULT: %s full=%u pre-only=%u absent=%u corrupt=%u\n", ok ? "PASS" : "FAIL",
           (unsigned)s.n_full, (unsigned)s.n_pre_only, (unsigned)s.n_absent, (unsigned)s.n_corrupt);
    return ok ? 0 : 1;
}
```

### The intruder and the Makefile

Add `intruder.c` now too; you'll use it in the last step.

```c
/* SPDX-License-Identifier: 0BSD
 * intruder - try to interfere with a running sealrec and report what the
 * system allowed. Run it before and after loading the security policy.
 *
 *   intruder [-k | -n] PID DIR
 *
 *   PID  process ID of sealrec
 *   DIR  the sealrec store directory
 *   -k   really send SIGKILL (default: kill(PID, 0), a permission check that
 *        does not disturb the recorder)
 *   -n   benign run: print identity and attempt nothing (used while
 *        training the security policy, so the policy learns no attacks)
 *
 * Exit status = number of attacks that were ALLOWED (0 = fully locked out).
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int allowed;

static void report(const char *what, int ok, int err)
{
    if (ok) {
        allowed++;
        printf("%-34s ALLOWED\n", what);
    } else {
        printf("%-34s DENIED (%s)\n", what, strerror(err));
    }
}

int main(int argc, char **argv)
{
    int really = 0, benign = 0, opt, fd;
    pid_t pid;
    const char *dir;
    char path[512];
    struct sched_param sp = { .sched_priority = 100 };

    while ((opt = getopt(argc, argv, "kn")) != -1) {
        if (opt == 'k')
            really = 1;
        else if (opt == 'n')
            benign = 1;
        else
            return 2;
    }
    if (optind != argc - 2) {
        fprintf(stderr, "usage: %s [-k | -n] PID DIR\n", argv[0]);
        return 2;
    }
    pid = (pid_t)atoi(argv[optind]);
    dir = argv[optind + 1];
    printf("intruder: uid=%d target pid=%d store=%s\n", (int)getuid(), (int)pid, dir);
    if (benign) {
        printf("intruder: benign run, no attacks attempted\n");
        return 0;
    }

    /* 1. Stop the recorder. Signalling a process with a different user ID
     *    needs the "signal" ability. */
    errno = 0;
    report(really ? "kill(recorder, SIGKILL)" : "kill(recorder, 0) [permission check]",
           kill(pid, really ? SIGKILL : 0) == 0, errno);

    /* 2. Plant a forged record in the store. */
    snprintf(path, sizeof path, "%s/00000001.full", dir);
    errno = 0;
    fd = open(path, O_WRONLY);   /* opened, never written: we only test access */
    report("open(record, O_WRONLY)", fd >= 0, errno);
    if (fd >= 0)
        close(fd);

    snprintf(path, sizeof path, "%s/intruder-was-here", dir);
    errno = 0;
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    report("create file in store", fd >= 0, errno);
    if (fd >= 0) {
        close(fd);
        unlink(path);
    }

    /* 3. Out-prioritise the recorder. Priorities above the unprivileged
     *    maximum (63 by default on QNX) need the "priority" ability. */
    {
        int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
        report("raise own priority to FIFO 100", rc == 0, rc);
    }

    printf("intruder: %d of 4 attacks allowed\n", allowed);
    return allowed;
}
```

Save this as `Makefile` (recipe lines start with a **tab**):

```makefile
# SPDX-License-Identifier: 0BSD
# Build the codelab programs for a QNX 8.0 target (needs the SDP environment:
# `source ~/qnx800/qnxsdp-env.sh`) or for the Linux host (portable parts only).
#
#   make                 QNX x86_64 binaries in build/x86_64/
#   make ARCH=aarch64le  QNX binaries for Raspberry Pi 5 in build/aarch64le/
#   make deploy          copy QNX binaries + scripts to the target over ssh
#   make host test       build with gcc on Linux and run the host tests

ARCH   ?= x86_64
QCC    ?= qcc
QFLAGS ?= -Vgcc_nto$(ARCH) -O2 -Wall
CC     ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11 -pthread

TARGET ?= root@127.0.0.1
PORT   ?= 10022

PROGS  = sealrec sealverify intruder
QDIR   = build/$(ARCH)
HDIR   = build/host

all: qnx

qnx: $(addprefix $(QDIR)/,$(PROGS))

$(QDIR)/sealrec: sealrec.c seal.c seal.h
	@mkdir -p $(QDIR)
	$(QCC) $(QFLAGS) -o $@ sealrec.c seal.c -lslog2
$(QDIR)/sealverify: sealverify.c seal.c seal.h
	@mkdir -p $(QDIR)
	$(QCC) $(QFLAGS) -o $@ sealverify.c seal.c
$(QDIR)/intruder: intruder.c
	@mkdir -p $(QDIR)
	$(QCC) $(QFLAGS) -o $@ intruder.c

host: $(addprefix $(HDIR)/,$(PROGS))

$(HDIR)/sealrec: sealrec.c seal.c seal.h
	@mkdir -p $(HDIR)
	$(CC) $(CFLAGS) -o $@ sealrec.c seal.c
$(HDIR)/sealverify: sealverify.c seal.c seal.h
	@mkdir -p $(HDIR)
	$(CC) $(CFLAGS) -o $@ sealverify.c seal.c
$(HDIR)/intruder: intruder.c
	@mkdir -p $(HDIR)
	$(CC) $(CFLAGS) -o $@ intruder.c

test: host
	sh ./test_host.sh

deploy: qnx
	ssh -p $(PORT) $(TARGET) 'mkdir -p seal'
	scp -P $(PORT) $(addprefix $(QDIR)/,$(PROGS)) seal-mount.sh $(TARGET):seal/

clean:
	rm -rf build

.PHONY: all qnx host test deploy clean

# Syntax-check the #ifdef __QNX__ branches on Linux using qnx-shim/ (our own
# minimal stand-in declarations, not QNX headers). Compiles, does not link.
shimcheck:
	$(CC) $(CFLAGS) -D__QNX__ -Iqnx-shim -fsyntax-only sealrec.c
	$(CC) $(CFLAGS) -D__QNX__ -Iqnx-shim -fsyntax-only seal.c sealverify.c intruder.c
	@echo "shimcheck: QNX code paths parse and type-check"

.PHONY: shimcheck
```

If `make` later says `missing separator`, your editor or browser turned the tabs into spaces. Fix it with `sed -i 's/^ \{4,8\}/\t/' Makefile`.

### Build and deploy

```bash
source ~/qnx800/qnxsdp-env.sh
make            # runs: qcc -Vgcc_ntox86_64 -O2 -Wall -o build/x86_64/sealrec sealrec.c seal.c -lslog2 ...
make deploy     # copies build/x86_64/* and seal-mount.sh to root@127.0.0.1:seal/ on port 10022
```

`make` runs `qcc -Vgcc_ntox86_64` for each program. For a Raspberry Pi 5 use `make ARCH=aarch64le`, which selects `-Vgcc_ntoaarch64le`. If you see `qcc: not found` or `make: qcc: No such file or directory`, run the `source` line again in this terminal.

### Run it

```bash
ssh -p 10022 root@127.0.0.1
# on the target:
seal/sealrec -n 20 /seal/rec
seal/sealverify /seal/rec
```

Expected output:

```
sealrec: pid <pid> store /seal/rec
recorder: policy=<policy> priority=<prio>
recovery: last-full=0 completed-pre=0 temps-removed=0
sealed 1
sealed 2
...
sealed 20
done: sealed-this-run=20 last=20 dir-fsync-fallbacks=0
sealverify: store /seal/rec
records: full=20 pre-only=0 absent=0 corrupt=0
checks: chain-breaks=0 holes=0 temp-files=0 foreign-files=0
head: seq 20 sha256 <16 hex digits>...
RESULT: PASS full=20 pre-only=0 absent=0 corrupt=0
```

The same lines are in the system log:

```bash
slog2info | grep sealrec | tail -3
```

### Prove the verifier catches tampering

Flip one byte in the middle of record 3 and verify again:

```bash
cp -R /seal/rec /tmp/tampered
echo X | dd of=/tmp/tampered/00000003.full bs=1 seek=60 count=1 conv=notrunc
seal/sealverify /tmp/tampered; echo "exit status $?"
rm -rf /tmp/tampered
```

Expected output:

```
sealverify: store /tmp/tampered
records: full=19 pre-only=0 absent=0 corrupt=1
checks: chain-breaks=1 holes=1 temp-files=0 foreign-files=0
head: seq 2 sha256 <16 hex digits>...
RESULT: FAIL full=19 pre-only=0 absent=0 corrupt=1
exit status 1
```

Record 3 is corrupt, so record 4 no longer links to a valid predecessor (one chain break), and the verified head falls back to record 2.

## Pull the plug: power-cut campaign
Duration: 10:00

Now the real test. `powercut.sh` runs on the host. In each round it:

1. boots the VM and mounts the evidence disk,
2. runs `sealverify -a ACKED` on what the previous cut left behind, where ACKED is the last `sealed N` line the host received before the cut,
3. starts `sealrec` (which first recovers the store), and
4. after a random wait, kills QEMU with `SIGKILL`. The guest OS gets no warning and no chance to flush anything, as if someone pulled the plug.

Save it as `powercut.sh` next to `run-qemu.sh`:

```sh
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
```

> aside positive
> Killing QEMU stops the guest instantly; whatever the guest had not yet handed to the virtual disk is lost, exactly as on real hardware. What QEMU *had* written stays in the host's page cache, so this tests the guest software (filesystem plus your commit protocol). On a Raspberry Pi 5, do the same test by pulling the power cable.

Leave the target shell (`exit`), stop the VM, then start the campaign from `~/sealrec` on the host. Each round is a full reboot, so the campaign takes a while; it prints one line per cut.

```bash
./stop-qemu.sh
chmod +x powercut.sh
ROUNDS=10 ./powercut.sh
```

Expected output (your counts of pre-only, absent and full at each cut will differ, since the cuts are random):

```
cut 1/10: acked=<n> -> RESULT: PASS full=<n> pre-only=1 absent=0 corrupt=0 (last record: pre-only)
cut 2/10: acked=<n> -> RESULT: PASS full=<n> pre-only=0 absent=1 corrupt=0 (last record: absent)
cut 3/10: acked=<n> -> RESULT: PASS full=<n> pre-only=0 absent=0 corrupt=0 (last record: full)
...
power cuts: 10  PASS: 10  FAIL: 0
state of the in-flight record at each cut: full=<a> pre-only=<b> absent=<c>
```

What to look for:

* **PASS on every cut.** No published record is ever corrupt, the chain is intact, and every record the host saw acknowledged is full.
* **All three in-flight states appear** across enough cuts. That shows the cuts really landed mid-write and the verifier recognised each case instead of guessing.
* After each reboot, the recorder's first line shows the recovery, for example `recovery: last-full=<n> completed-pre=1 temps-removed=1`.

> aside negative
> If you ever see `corrupt` or `chain-breaks` other than 0, don't hide it: that's a real finding. Check the mount options (`mount | grep seal`) and that the store is on the Power-Safe filesystem.

## Make the recorder real-time
Duration: 7:00

A recorder that seals evidence shouldn't be pushed aside by a busy UI or a log uploader. QNX gives you two simple tools: **CPU affinity** (runmask) and **priority**.

The relevant part of `sealrec.c`, which runs inside the recorder thread:

```c
static int pin_to_cpu(int cpu)
{
#ifdef __QNX__
    /* The runmask applies to the calling thread only: bit N = CPU N. */
    uint64_t mask = (uint64_t)1 << cpu;
    return ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)mask) == -1 ? -1 : 0;
#elif defined(__linux__)
    ...
}
...
    struct sched_param sp = { .sched_priority = o->prio };
    int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
```

* [`ThreadCtl()`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/threadctl.html) with `_NTO_TCTL_RUNMASK` sets the processor affinity of the **calling thread**; the data argument is the runmask itself, cast to `void *`. Use `_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT` if threads created later should inherit a mask.
* `pthread_setschedparam()` with `SCHED_FIFO` makes the thread run until it blocks or something of higher priority is ready. Priorities up to the unprivileged maximum (63 by default) need no special ability; above that, a process needs the **priority** ability. We use 40.
* You can set the same from the shell for a whole process: `on -C 1 -p 40f command` (see [on](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html)). Doing it in code keeps the recorder correct however it's started.

The power-cut campaign left the VM stopped. Start it again, mount the evidence disk and log in (from `~/sealrec` on the host):

```bash
./run-qemu.sh
ssh -p 10022 root@127.0.0.1 'sh seal/seal-mount.sh'
ssh -p 10022 root@127.0.0.1
```

Run the recorder in the background, pinned to CPU 1 at FIFO priority 40 (the VM has two CPUs), and look at it while it runs:

```bash
# on the target:
seal/sealrec -c 1 -p 40 /seal/rec > /tmp/rec.log &
sleep 1
head -3 /tmp/rec.log
pidin -p sealrec
kill %1
seal/sealverify /seal/rec | tail -1
```

Expected output:

```
sealrec: pid <pid> store /seal/rec
recorder: pinned to cpu 1
recorder: policy=FIFO priority=40
```

`pidin` lists two threads for `sealrec`: the main thread, waiting in `pthread_join()`, at its default priority, and the recorder thread at `40f` (priority 40, FIFO). The last line is `RESULT: PASS ...`: stopping the recorder at any moment is just a gentler power cut.

> aside positive
> This codelab deliberately reports no timings. If you want evidence that the recorder keeps up under load, count outcomes instead, for example how many records were sealed while a CPU hog ran at a lower priority, and whether any acknowledged record was ever missing.

## Lock it down with a security policy
Duration: 15:00

Root can do anything on a default system: kill the recorder, overwrite records, raise its own priority over the recorder. QNX **security policies** replace that blanket power with **types**: each process runs as a type, and the policy grants each type exactly the **abilities** it needs. Two abilities matter here:

* **signal**: send signals to a process with a different user ID ([Abilities reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities_reference.html)).
* **priority**: raise a priority above the unprivileged maximum.

The plan:

1. See the intruder succeed on the open system.
2. Run the recorder as user 99 with type `sealrec_t`, and the intruder (benignly) with type `intruder_t`, while the system generates a policy.
3. Check that the generated policy grants `intruder_t` nothing dangerous, rebuild the image with it, and switch to **restricted** mode.
4. Watch every attack fail.

### 1. Before: the intruder wins

```bash
# on the target:
mkdir -p /seal/bin && cp seal/sealrec seal/sealverify seal/intruder /seal/bin/
seal/sealrec /seal/rec > /tmp/rec.log &
sleep 2
REC=$(awk '/^sealrec: pid/{print $3}' /tmp/rec.log)
seal/intruder $REC /seal/rec
kill $REC
```

Expected output:

```
intruder: uid=0 target pid=<pid> store=/seal/rec
kill(recorder, 0) [permission check] ALLOWED
open(record, O_WRONLY)             ALLOWED
create file in store               ALLOWED
raise own priority to FIFO 100     ALLOWED
intruder: 4 of 4 attacks allowed
```

### 2. Train the policy on good behaviour only

Give the store to user 99, then run both programs with their types. [`on -T`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html) runs a command as a given type and `on -u` as a given user. The intruder runs with `-n`, so it starts but attempts nothing: the system records what a process *did*, and we don't want it to learn the attacks.

```bash
# on the target:
chown -R 99:99 /seal/rec && chmod 700 /seal/rec
on -u 99:99 -T sealrec_t /seal/bin/sealrec -c 1 -p 40 /seal/rec > /tmp/rec.log &
sleep 2
REC=$(awk '/^sealrec: pid/{print $3}' /tmp/rec.log)
pidin -f an_ | grep sealrec
on -T intruder_t /seal/bin/intruder -n $REC /seal/rec
on -u 100 -T intruder_t /seal/bin/intruder -n $REC /seal/rec
kill $REC
```

`pidin -f an_` shows each process with its security type; sealrec should show `sealrec_t`.

### 3. Fetch, check and install the policy

From the host, copy the generated policy off the target:

```bash
cd ~/seal-vm
echo "get /dev/secpolgenerate/policy policy.txt" | sftp -P 10022 root@127.0.0.1
grep -n -A15 'intruder_t' policy.txt
```

Read what the system generated for `intruder_t`. It must **not** contain `signal` or `priority`. If it does, an earlier run attacked during training: delete those lines. The docs warn not to apply generated policies blindly, and this is why. ([Secpol and policy options](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html), [Security policy language](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html).)

Rebuild the image with the policy compiled in and boot it. The rebuilt image has new ssh host keys, so tell ssh to forget the old ones (otherwise it refuses to connect with `REMOTE HOST IDENTIFICATION HAS CHANGED`):

```bash
cd ~/sealrec && ./stop-qemu.sh
cd ~/seal-vm
mkqnximage --type=qemu --arch=x86_64 --secpol=open --policy=policy.txt \
           --ssh-ident=$HOME/.ssh/id_ed25519.pub --build
ssh-keygen -R "[127.0.0.1]:10022"
cd ~/sealrec && ./run-qemu.sh
make deploy
ssh -p 10022 root@127.0.0.1 'sh seal/seal-mount.sh; mkdir -p /seal/bin; cp seal/sealrec seal/sealverify seal/intruder /seal/bin/'
```

Answer `yes` to the new host key. `make deploy` is needed again because the rebuild gives you a fresh system disk. The evidence disk is a separate file, so your records survive. Now switch from *generate* to *enforce* and check the config:

```bash
ssh -p 10022 root@127.0.0.1
# on the target:
echo "option restricted" >> /data/var/secpol/config
secpolgenerate -c /data/var/secpol/config -N
exit
```

`secpolgenerate -N` only checks the config. Because the system's own `secpolgenerate` is already running, a valid config ends with two harmless lines like `secpolgenerate: tracelog_monitor likely failed ...` and `secpolgenerate: failed to run trace_monitor`. Anything else is a config error to fix first.

The change takes effect at the next boot. On the host:

```bash
./stop-qemu.sh
./run-qemu.sh
ssh -p 10022 root@127.0.0.1 'sh seal/seal-mount.sh'
ssh -p 10022 root@127.0.0.1
```

### 4. After: the intruder loses

```bash
# on the target:
on -u 99:99 -T sealrec_t /seal/bin/sealrec -c 1 -p 40 /seal/rec > /tmp/rec.log &
sleep 2
REC=$(awk '/^sealrec: pid/{print $3}' /tmp/rec.log)
on -u 100 -T intruder_t /seal/bin/intruder -k $REC /seal/rec
```

Expected output, with the intruder as an untrusted user:

```
intruder: uid=100 target pid=<pid> store=/seal/rec
kill(recorder, SIGKILL)            DENIED (Operation not permitted)
open(record, O_WRONLY)             DENIED (Permission denied)
create file in store               DENIED (Permission denied)
raise own priority to FIFO 100     DENIED (Operation not permitted)
intruder: 0 of 4 attacks allowed
```

Now the interesting one, the same type running as **root**:

```bash
on -T intruder_t /seal/bin/intruder -k $REC /seal/rec
```

Expected: `kill(recorder, SIGKILL)` and `raise own priority to FIFO 100` are **DENIED (Operation not permitted)** even for root, because `intruder_t` has neither the *signal* nor the *priority* ability. On a system without a policy, root would have both.

> aside negative
> Abilities govern what a process may ask of the **process manager** (signals, priorities, spawning, memory). File access is decided by the filesystem from the user ID and permission bits. So the store stays safe from writes because the recorder is the only process running as user 99. Never give an untrusted process uid 0, policy or not.

Finally, confirm the recorder survived and the store is intact:

```bash
pidin -f an_ | grep sealrec
kill $REC
/seal/bin/sealverify /seal/rec | tail -1
cat /dev/secpolgenerate/errors
```

Expected: sealrec is still running as `sealrec_t` until you stop it, and the result is `RESULT: PASS ...` with `foreign-files=0`. The errors file lists the denied operations.

## Wrap-up and where to go next
Duration: 3:00

You built a recorder that:

* seals each event in **two phases** on the **Power-Safe filesystem** mounted with `sync=mandatory`, using temp file, `fsync()`, `rename()`, directory `fsync()`;
* **proves** its crash safety with a verifier that classifies the in-flight record as absent, pre-only or full, while every acknowledged record stays full, over a campaign of real power cuts;
* detects tampering with a **CRC and hash chain**;
* runs **pinned** to a CPU at a **real-time priority**;
* is protected by a **security policy** that denies even root the abilities to kill or out-prioritise it.

### Files

| File | Runs on | Purpose |
| --- | --- | --- |
| `seal.h`, `seal.c` | target | record format, CRC-32, SHA-256, durable write, scanner |
| `sealrec.c` | target | the recorder |
| `sealverify.c` | target | the verifier |
| `intruder.c` | target | the attacker |
| `seal-mount.sh` | target | mount the evidence disk with `sync=mandatory` |
| `Makefile` | host | `make`, `make deploy`, `make host test` |
| `run-qemu.sh`, `stop-qemu.sh`, `powercut.sh` | host | boot and stop the VM, run the power-cut campaign |

The portable parts also build with gcc on Linux (`make host`). That's handy for unit-testing the verifier, but killing a Linux *process* is not a power cut. The campaign against QNX is the real proof.

### Ideas to take further

* **Sign the head**: sign every Nth head hash with an Ed25519 key kept in a separate process, so even a full-tail rewrite is detected.
* **Make the recorder a resource manager**: clients write events to `/dev/sealrec`, and the policy decides which types may connect (`allow client_t sealrec_t:channel connect;`).
* **Drop privileges in code**: call [`procmgr_ability()`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/procmgr_ability.html) at startup to deny and lock everything the recorder no longer needs.
* **Count, don't time**: add a lower-priority CPU hog and count whether any acknowledged record is ever missing.

### Further reading

* [Power-Safe filesystem](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.user_guide/topic/fsystems_QNX6_filesystem.html) and [copy-on-write design](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/fsys_COW_filesystem.html)
* [Using security policies](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policies.html)
* [mkqnximage](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkqnximage.html)
* [slog2_register()](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/slog2_register.html)
