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
