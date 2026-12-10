// Exercise report accounting with controlled live objects and real BPF maps.
#include <assert.h>
#include <bpf/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <bpf/libbpf.h>
#include <unistd.h>
#include <time.h>
#include "../include/mem_common.h"
#include "../user/include/stats.h"
int main(void)
{
    int p = bpf_map_create(BPF_MAP_TYPE_HASH, "test_pids", sizeof(__u32), sizeof(struct pid_stats), 256, NULL);
    int a = bpf_map_create(BPF_MAP_TYPE_HASH, "test_alloc", sizeof(__u64), sizeof(struct alloc_info), 256, NULL);
    assert(p >= 0 && a >= 0);
    __u32 pid = 42; __u64 ptr = 0x1000;
    struct pid_stats stats = {.alloc_count = 4, .free_count = 1, .total_alloc_bytes = 400, .total_free_bytes = 100};
    struct alloc_info info = {.pid = 42, .size = 64, .stack_id = -1};
    assert(!bpf_map_update_elem(p, &pid, &stats, BPF_ANY));
    assert(!bpf_map_update_elem(a, &ptr, &info, BPF_ANY));
    assert(print_pid_stats_top(p, a, 10) == 1);
    __u64 orphan_ptr = 0x1001;
    struct alloc_info orphan = {.pid = 999999, .size = 512, .stack_id = -1};
    assert(!bpf_map_update_elem(a, &orphan_ptr, &orphan, BPF_ANY));
    puts("ORPHAN-TEST");
    assert(print_pid_stats_top(p, a, 1) == 1);
    puts("END-ORPHAN");
    assert(!bpf_map_delete_elem(a, &orphan_ptr));
    /* More than 128 groups: whichever key iteration order the kernel uses,
     * the maximum must be selected from the entire map. */
    for (__u32 i = 1; i <= 200; i++) {
        __u64 address = 0x2000 + i;
        struct pid_stats ps = {.alloc_count = 1};
        struct alloc_info live = {.pid = i + 1000, .size = i, .stack_id = i};
        assert(!bpf_map_update_elem(p, &live.pid, &ps, BPF_ANY));
        assert(!bpf_map_update_elem(a, &address, &live, BPF_ANY));
    }
    puts("TOP-PID");
    assert(print_pid_stats_top(p, a, 1) == 201);
    puts("TOP-STACK");
    assert(print_stack_top(-1, a, 1) == 0);
    puts("END-TOP");
    /* Isolated lifetimes: two old objects in one group, another PID,
     * a young object, and an old object below the size threshold. */
    int leaks = bpf_map_create(BPF_MAP_TYPE_HASH, "test_leaks", sizeof(__u64), sizeof(struct alloc_info), 16, NULL);
    assert(leaks >= 0);
    struct timespec now; assert(!clock_gettime(CLOCK_MONOTONIC, &now));
    __u64 now_ns = (__u64)now.tv_sec * 1000000000ULL + now.tv_nsec;
    struct alloc_info samples[] = {
        {.pid=7, .stack_id=3, .size=80, .timestamp_ns=now_ns - 4000000000ULL},
        {.pid=7, .stack_id=3, .size=120, .timestamp_ns=now_ns - 3000000000ULL},
        {.pid=8, .stack_id=3, .size=90, .timestamp_ns=now_ns - 3000000000ULL},
        {.pid=7, .stack_id=3, .size=500, .timestamp_ns=now_ns},
        {.pid=7, .stack_id=3, .size=10, .timestamp_ns=now_ns - 3000000000ULL},
    };
    for (unsigned i = 0; i < sizeof(samples)/sizeof(samples[0]); i++) {
        __u64 addr = i + 1;
        assert(!bpf_map_update_elem(leaks, &addr, &samples[i], BPF_ANY));
    }
    puts("LEAK-TEST");
    assert(print_leak_suspects(leaks, -1, 10, 2, 50) == 2);
    puts("END-LEAK");
    close(leaks);
    int page = bpf_map_create(BPF_MAP_TYPE_PERCPU_ARRAY, "test_page", sizeof(__u32), sizeof(__u64), PAGE_ORDERS, NULL);
    int fallback = bpf_map_create(BPF_MAP_TYPE_HASH, "test_fb", sizeof(struct fallback_key), sizeof(__u64), 32, NULL);
    assert(page >= 0 && fallback >= 0);
    int cpus = libbpf_num_possible_cpus();
    assert(cpus > 0);
    __u64 *counts = calloc(cpus, sizeof(*counts));
    assert(counts);
    __u32 order = 3; counts[0] = 5;
    assert(!bpf_map_update_elem(page, &order, counts, BPF_ANY));
    struct fallback_key fk = { .alloc_order = 3, .fallback_order = 4,
                               .alloc_type = 1, .fallback_type = 2, .stack_id = -1 };
    __u64 count = 2;
    assert(!bpf_map_update_elem(fallback, &fk, &count, BPF_ANY));
    print_page_stats(page, fallback, -1, 10, 3);
    counts[0] = 9; count = 5;
    assert(!bpf_map_update_elem(page, &order, counts, BPF_ANY));
    assert(!bpf_map_update_elem(fallback, &fk, &count, BPF_ANY));
    print_page_stats(page, fallback, -1, 10, 3);
    free(counts); close(page); close(fallback);
    close(p); close(a);
    return 0;
}
