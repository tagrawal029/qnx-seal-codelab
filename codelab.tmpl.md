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
{{FILE:run-qemu.sh}}
```

Save this second script as `stop-qemu.sh`. Note that QNX's `shutdown` command **reboots** by default; the script asks the guest for `shutdown -b` (halt without reboot) and then ends QEMU. Use it whenever this codelab says *stop the VM*.

```sh
{{FILE:stop-qemu.sh}}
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
{{FILE:seal-mount.sh}}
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
{{FILE:seal.h}}
```

`seal.c` has the CRC-32, a compact SHA-256, the record encoder and decoder, the durable two-phase write and the store scanner. It's plain POSIX C. Look at `seal_write_durable()`: that's the four steps above. On some filesystems `fsync()` on a directory isn't supported. On the Power-Safe filesystem any `fsync()` commits a snapshot of the whole filesystem, including the rename, so `fsync()`ing the renamed file again is an equivalent fallback; the recorder counts how often it needed it.

```c
{{FILE:seal.c}}
```

### The recorder: sealrec.c

The recorder runs its work in a dedicated thread, so the next step can pin it to a CPU and raise its priority. It logs each sealed record to the system logger with `slog2f()` as well as to stdout.

```c
{{FILE:sealrec.c}}
```

### The verifier: sealverify.c

```c
{{FILE:sealverify.c}}
```

### The intruder and the Makefile

Add `intruder.c` now too; you'll use it in the last step.

```c
{{FILE:intruder.c}}
```

Save this as `Makefile` (recipe lines start with a **tab**):

```makefile
{{FILE:Makefile}}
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
{{FILE:powercut.sh}}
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
