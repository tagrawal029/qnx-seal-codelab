# Seal it before the power dies

A hands-on codelab for **QNX 8.0**: build a small event recorder that survives power cuts and resists tampering, then prove it by pulling the plug on a QEMU target.

**Read the codelab:** https://tagrawal029.github.io/qnx-seal-codelab/ (source: [`codelab.md`](codelab.md))

You will use:
- the Power-Safe (qnx6) filesystem mounted with `sync=mandatory`
- a two-phase commit (write, `fsync`, `rename`, `fsync` the directory) with a hash chain
- `ThreadCtl()` CPU pinning and a real-time priority for the recorder thread
- a custom QNX security policy type, so another process can't kill or reprioritise the recorder

Written for the QNX Global Hackathon 2026 (Best Codelab/Tutorial). It runs on QEMU x86_64 or a Raspberry Pi 5 with the free QNX Everywhere licence.

## Repo layout
| Path | What |
|---|---|
| `codelab.md` | The codelab in claat format (generated from `codelab.tmpl.md` by `build-codelab.py`, so the code in the text always matches `src/`) |
| `src/` | All the C code, the Makefile and the power-cut scripts |
| `VERIFY.md` | Checks still to run on a real QNX 8.0 target |
| `.github/workflows/pages.yml` | Renders the codelab with `claat` and publishes it to GitHub Pages on every push |

## Quick check on any Linux host
```bash
cd src && make test        # host build of the portable parts: 19 tests, all PASS
```
The QNX-only calls are behind `#ifdef __QNX__`; `make shimcheck` type-checks them against stand-in declarations. Build for QNX with `make` after `source ~/qnx800/qnxsdp-env.sh`.

## Status
Draft. The host tests pass. The on-target steps are being verified on QNX 8.0 in QEMU; see `VERIFY.md`.

## Licence and QNX licence notes
Code and text: 0BSD (see `LICENSE`). No QNX SDP headers or binaries are included. Following the QNX non-commercial licence, the codelab prints counts and PASS/FAIL only, never timings or benchmark numbers.
