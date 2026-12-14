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
