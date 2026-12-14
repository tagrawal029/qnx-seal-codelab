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
