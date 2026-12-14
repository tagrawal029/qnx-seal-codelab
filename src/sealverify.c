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
