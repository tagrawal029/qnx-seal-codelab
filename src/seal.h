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
