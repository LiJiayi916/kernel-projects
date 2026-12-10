// SPDX-License-Identifier: GPL-2.0
/*
 * MemSnoop - eBPF Memory Analysis Engine
 * leak_test.c - Demonstrate userspace allocations (not kernel leak detection)
 *
 * Allocates several blocks without freeing them, then sleeps.
 * Usage: ./leak_test [sleep_sec]
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    int sleep_sec = argc > 1 ? atoi(argv[1]) : 30;

    printf("Userspace malloc demo: these allocations do not test kernel-object leak detection.\n");
    printf("leak_test: allocating 5 blocks without freeing...\n");

    void *p1 = malloc(128);
    void *p2 = malloc(512);
    void *p3 = malloc(1024);
    void *p4 = malloc(4096);
    void *p5 = malloc(16384);

    printf("  p1 = %p (128B)\n", p1);
    printf("  p2 = %p (512B)\n", p2);
    printf("  p3 = %p (1KB)\n", p3);
    printf("  p4 = %p (4KB)\n", p4);
    printf("  p5 = %p (16KB)\n", p5);
    printf("leak_test: sleeping %ds (not freeing)...\n", sleep_sec);

    sleep(sleep_sec);

    printf("leak_test: exiting (OS will reclaim)\n");
    return 0;
}
