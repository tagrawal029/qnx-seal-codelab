# VERIFY before publishing: crash-safe-records-qnx codelab

Status: **draft**. The C code builds and passes 19/19 host tests on Linux (`make test`, re-run 2026-12-14 after the review fixes; earlier runs also clean with clang 18 and ASan/UBSan). `make shimcheck` also type-checks the `#ifdef __QNX__` paths against minimal stand-in declarations. The codelab rendered with `claat` before this review (not re-rendered since), and the qnx/codelabs landing generator and its 41 tests accept it. **Nothing has been run on QNX yet.** Each item below must be run on a real QNX 8.0 x86_64 QEMU target (built with `mkqnximage`) and the codelab text fixed to match what you actually see. Report counts and PASS/FAIL only, never timings (licence 4.6(i)).

## What was verified against qnx.com/developers/docs/8.0 (no action needed)

- `fs-qnx6.so` `sync=mandatory|optional|none`: mandatory is the default and refuses a r/w mount if the drive can't synchronize; `none` is "suitable only for use with a UPS"; `snapshot=` defaults to 10 s.
- Power-Safe snapshots are taken on `fsync()` of any file, global `sync()`, `mount -ur`, and the periodic timer. After an unclean power failure the last stable snapshot is restored, with no log replay.
- `ThreadCtl(_NTO_TCTL_RUNMASK, (void*)(uintptr_t)mask)` from `<sys/neutrino.h>` sets the calling thread's affinity; returns -1/errno on error.
- `on -T type`, `on -u uid[:gid]`, `on -C cpu`, `on -R mask`, `on -p prio[policy]`; priorities 1-63 unprivileged, 64+ need PROCMGR_AID_PRIORITY.
- `pthread_setschedparam()` above the unprivileged max returns **EPERM** (documented; not silently capped), so the intruder's DENIED line is right.
- `shutdown` with no options **reboots**; `-b` halts. Fixed: the draft used plain `shutdown` before `./run-qemu.sh`, which would have left two QEMUs fighting over the same disks and port. All stops now go through `stop-qemu.sh`.
- `mkqnx6fs` prompts `All files on ... will be lost! Confirm filesystem re-format (y) or (n):` (now shown in the text).
- `secpolgenerate -c ... -N` on a valid config prints `tracelog_monitor likely failed` / `failed to run trace_monitor` (now explained in the text so readers don't think it failed).
- `pidin -p` accepts a process name; `pidin -f an_` = pid, path, security type (a transitioned type may show a `__run` suffix).
- QNX Everywhere's own QEMU command line uses `-drive file=output/disk-qemu.vmdk,if=ide` and `virtio-net-pci`, which `run-qemu.sh` matches (we swap bridge networking for user-mode + hostfwd).
- mkqnximage images: `root` can log in over ssh, password `root`.
- Abilities: **signal** = "Send signals to a process with a different real or effective user ID"; **priority** = above the unprivileged max (usually 63, procnto `-P`).
- `procmgr_ability()` signature, `<sys/procmgr.h>`, DENY/LOCK example.
- `mkqnximage --type=qemu --arch=x86_64 --ssh-ident= --build --secpol=open|secure|no --policy=`.
- The secpol training flow: `--secpol=open`, then `pidin -f an_`, `/dev/secpolgenerate/policy` copied off with sftp `get`, `mkqnximage --policy=policy.txt`, `option restricted` in `/data/var/secpol/config`, `secpolgenerate -c /data/var/secpol/config -N`, reboot. Denials appear in `/dev/secpolgenerate/errors`.
- Policy language: `type x_t;`, `allow a b:channel connect;`, `allow t self:ability {...}`.
- `open()` `O_DSYNC` is documented, and `EINVAL` is returned if the filesystem lacks `IOFUNC_PC_SYNC_IO` (the code falls back).
- `slog2_register()`/`slog2f()`, `<sys/slog2.h>`, `-lslog2`, the config struct field names (shim fixed: `max_retries` is `uint32_t`), and `slog2info`.
- The codelab format: the metadata block, `Duration: m:ss`, `aside positive|negative`, and the PR to `qnx/codelabs` under `markdown/<id>/<id>.md`.

## Must run on target, highest risk first

Legend: **[C]** the step breaks if wrong · **[O]** expected output to replace with the real text · **[M]** minor.

1. **[C] Security step, type creation.** Under `--secpol=open`, `on -T sealrec_t ...` / `on -T intruder_t ...` must work although no policy declares those types. The docs say types "are generated on the fly" but don't say `on -T` accepts an unknown type. If it fails, build first with a tiny `--policy` declaring `type sealrec_t; type intruder_t;` and update the step.
2. **[C] Security step, restricted mode.** After `option restricted` + reboot, sshd, `mount`, devb, `on -u`/`on -T` from the root shell, `kill $REC` and the slog2 connect must still work. Anything not exercised during training is denied; re-train if so. Check the generated `intruder_t` rules have no `signal`/`priority`, and paste a short real excerpt.
3. **[C][O] Security step, attack results.** uid 100 + `intruder_t`: expect 0 of 4. root + `intruder_t`: kill and priority DENIED; **record what the two file probes return** (text makes no claim). Confirm `kill(pid,0)` is checked like SIGKILL. Recorder survives; `/dev/secpolgenerate/errors` lists the denials (paste one line).
4. **[C] Rebuild.** `mkqnximage --secpol=open --policy=policy.txt --build` keeps generation on; check whether it resets `/data` (the text assumes yes and redeploys). Confirm host keys change (the text now runs `ssh-keygen -R`). Confirm `sftp get /dev/secpolgenerate/policy` works.
5. **[C] Evidence disk.** `-drive ...,if=ide,index=1,format=raw` appears as `/dev/hd1`; `mkqnx6fs` is in the image (fallback `scp $QNX_TARGET/x86_64/sbin/mkqnx6fs` is in the text); `mount -t qnx6 -o sync=mandatory` succeeds r/w on QEMU IDE with the default cache mode (if EROFS, record it; never fall back to `sync=none`). Replace the `mount | grep seal` line with the real one.
6. **[C] Boot path.** `mkqnximage --type=qemu --arch=x86_64 --secpol=open --ssh-ident=...pub --build` builds without running and produces `output/ifs.bin` + `output/disk-qemu.vmdk`; `--ssh-ident` takes the **public** key (docs only say "identity file"); with user-mode networking the guest gets DHCP and sshd answers on 10022. Test once **on WSL2** (with and without `/dev/kvm`).
7. **[C][O] Power-cut campaign.** `powercut.sh` (now starts and ends with `stop-qemu.sh`, 300 s boot timeout): `-daemonize -pidfile` works, SIGKILL cuts the guest, every reboot mounts cleanly, the system disk survives repeated hard kills. Run ≥10 (ideally 50) cuts; expect PASS on every cut and all three in-flight classes. Tune the 3-7 s random wait if one class never appears. Paste the two summary lines (counts only).
8. **[C] stop-qemu.sh.** `shutdown -b` over ssh halts the guest; QEMU then exits on SIGTERM. Check QEMU didn't leave a lock on the disks for the next `run-qemu.sh`.
9. **[C] Build.** `make` with qcc compiles all three programs with no warnings, links `-lslog2`.
10. **[C][O] Real-time.** `ThreadCtl(_NTO_TCTL_RUNMASK, 1<<1)` succeeds with `-smp 2`; output `pinned to cpu 1`, `policy=FIFO priority=40`; uid 99 may use FIFO 40. Paste real `pidin -p sealrec` lines.
11. **[C][O]** `dir-fsync-fallbacks=0` (fsync of an O_RDONLY directory fd on qnx6). If non-zero, still correct; update the text.
12. **[C][O] Tamper demo.** QNX `dd` supports `conv=notrunc`, `cp -R` exists. Host gives exactly the counts in the text.
13. **[M] Disk space.** `sealrec` without `-n` runs unthrottled; a reader who forgets to kill it could fill the 256 MB evidence disk. Check how many records fit; if it's small, raise the disk size or add a rate limit.
14. **[O]** `uname -a` line; `recorder: policy=... priority=...` default (expected `RR`/`10`); `slog2info | grep sealrec` format; `O_DSYNC` accepted or falling back.
15. **[M] Raspberry Pi 5 aside** is untested (`make ARCH=aarch64le`, `qnxuser` + `sudo`, USB stick device name). Test or trim to "untested".

## Before submitting the codelab
16. Fill in `authors:` (team member names), keep `published:` as the real first-publish date, and change `status: draft` to `published`.
17. `categories: Storage & Hardware, Security`. "Security" is a new label (it creates a new filter); maintainers may prefer an existing one.
18. Run `python3 build-codelab.py` after any change in `src/` so the inlined code matches. Render with `claat export -f html -o docs codelab.md` and click through.
19. The Devpost bonus needs a **codelab URL**. Open a PR to `qnx/codelabs` (`markdown/crash-safe-records-qnx/crash-safe-records-qnx.md`). If it won't be merged before the deadline, also publish the claat HTML on the team's GitHub Pages and submit that URL.
20. Scan every expected-output block one last time: **no timings, latencies or throughput**, and no QNX headers or binaries in the repo (`qnx-shim/` contains only our own minimal declarations, clearly labelled).
