// SPDX-License-Identifier: GPL-2.0
/*
 * MemSnoop - eBPF Memory Analysis Engine
 * Copyright (c) 2025 kkst
 *
 * user/stats.c - PID statistics, histogram, and stack trace display
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <inttypes.h>
#include <time.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "include/mem_user.h"
#include "include/stats.h"
#include "include/syms.h"

/* ─── PID TopN ─────────────────────────────────────────────────────────────── */

static int cmp_pid_key(const void *a, const void *b)
{
    const struct pid_entry *x = a, *y = b;
    return (x->pid > y->pid) - (x->pid < y->pid);
}

static int cmp_pid_entry(const void *a, const void *b)
{
    const struct pid_entry *ea = a;
    const struct pid_entry *eb = b;
    __u64 active_a = ea->active_bytes;
    __u64 active_b = eb->active_bytes;

    if (active_b > active_a) return 1;
    if (active_b < active_a) return -1;
    return 0;
}

int print_pid_stats_top(int pid_stats_fd, int alloc_fd, int top_n)
{
    struct pid_entry *entries = calloc(MAX_PID_ENTRIES, sizeof(*entries));
    if (!entries) return -1;
    int count = 0;
    __u32 key = 0, next_key;
    bool first = true;

    int scanned_pids = 0;
    while (scanned_pids++ < MAX_PID_ENTRIES && bpf_map_get_next_key(pid_stats_fd, first ? NULL : &key, &next_key) == 0) {
        if (count >= MAX_PID_ENTRIES)
            break;

        struct pid_stats ps;
        if (bpf_map_lookup_elem(pid_stats_fd, &next_key, &ps) == 0) {
            memset(&entries[count], 0, sizeof(entries[count]));
            entries[count].pid = next_key;
            entries[count].alloc_count = ps.alloc_count;
            entries[count].free_count = ps.free_count;
            entries[count].total_alloc_bytes = ps.total_alloc_bytes;
            entries[count].total_free_bytes = ps.total_free_bytes;
            memset(entries[count].comm, 0, TASK_COMM_LEN);
            count++;
        }
        key = next_key;
        first = false;
    }

    if (count) qsort(entries, count, sizeof(*entries), cmp_pid_key);

    /* Live objects come from the lifecycle table, not alloc minus free:
     * lost tracking and address reuse are not real free events. */
    __u64 ptr, next_ptr; bool first_ptr = true;
    unsigned scanned = 0;
    __u64 orphan_objects = 0, orphan_bytes = 0;
    while (scanned++ < MAX_ALLOC_ENTRIES &&
           !bpf_map_get_next_key(alloc_fd, first_ptr ? NULL : &ptr, &next_ptr)) {
        struct alloc_info info;
        first_ptr = false; ptr = next_ptr;
        if (bpf_map_lookup_elem(alloc_fd, &next_ptr, &info)) continue;
        struct pid_entry wanted = { .pid = info.pid };
        struct pid_entry *owner = bsearch(&wanted, entries, count, sizeof(*entries), cmp_pid_key);
        if (owner) { owner->active_bytes += info.size; owner->active_objects++; }
        else { orphan_objects++; orphan_bytes += info.size; }
    }
    if (!count) printf("  (no PID counters available)\n");
    if (orphan_objects)
        printf("  live objects without PID counters: %" PRIu64 " bytes=%" PRIu64 " (not ranked)\n",
               (uint64_t)orphan_objects, (uint64_t)orphan_bytes);
    qsort(entries, count, sizeof(entries[0]), cmp_pid_entry);

    int display = (count < top_n) ? count : top_n;

    printf("  %-8s  %-10s  %-10s  %-12s  %-12s  %-12s\n",
           "PID", "ALLOCS", "FREES", "ALLOC_BYTES", "FREE_BYTES", "LIVE_BYTES");

    for (int i = 0; i < display; i++) {
        char alloc_buf[16], free_buf[16], active_buf[16];
        __u64 active = entries[i].active_bytes;

        print_size_human(entries[i].total_alloc_bytes, alloc_buf, sizeof(alloc_buf));
        print_size_human(entries[i].total_free_bytes, free_buf, sizeof(free_buf));
        print_size_human(active, active_buf, sizeof(active_buf));

        printf("  %-8u  %-10" PRIu64 "  %-10" PRIu64 "  %-12s  %-12s  %-12s\n",
               entries[i].pid,
               (uint64_t)entries[i].alloc_count,
               (uint64_t)entries[i].free_count,
               alloc_buf, free_buf, active_buf);
        printf("            live objects: %" PRIu64 "\n", (uint64_t)entries[i].active_objects);
    }

    free(entries);
    return count;
}

/* ─── Histogram ────────────────────────────────────────────────────────────── */

int print_histogram(int hist_fd)
{
    __u64 total = 0;
    __u64 values[NUM_HIST_BUCKETS] = {0};

    int num_cpus = libbpf_num_possible_cpus();
    if (num_cpus < 0)
        return -1;

    for (__u32 i = 0; i < NUM_HIST_BUCKETS; i++) {
        __u64 percpu_vals[num_cpus];
        memset(percpu_vals, 0, sizeof(percpu_vals));

        if (bpf_map_lookup_elem(hist_fd, &i, percpu_vals) == 0) {
            for (int c = 0; c < num_cpus; c++)
                values[i] += percpu_vals[c];
        }
        total += values[i];
    }

    if (total == 0) {
        printf("  (no allocations recorded)\n");
        return 0;
    }

    __u64 max_val = 0;
    for (int i = 0; i < NUM_HIST_BUCKETS; i++) {
        if (values[i] > max_val)
            max_val = values[i];
    }

    printf("  %-12s  %-10s  %s\n", "SIZE_RANGE", "COUNT", "DISTRIBUTION");

    for (int i = 0; i < NUM_HIST_BUCKETS; i++) {
        int bar_len = 0;
        if (max_val > 0)
            bar_len = (int)(values[i] * 40 / max_val);

        char bar[41];
        memset(bar, '#', bar_len);
        bar[bar_len] = '\0';

        printf("  %-12s  %-10" PRIu64 "  |%s\n",
               hist_bucket_str(i), (uint64_t)values[i], bar);
    }

    printf("  Total allocations: %" PRIu64 "\n", (uint64_t)total);
    return 0;
}

/* ─── Stack TopN ───────────────────────────────────────────────────────────── */

static int cmp_stack_entry(const void *a, const void *b)
{
    const struct stack_entry *ea = a;
    const struct stack_entry *eb = b;

    if (eb->total_bytes > ea->total_bytes) return 1;
    if (eb->total_bytes < ea->total_bytes) return -1;
    return 0;
}

int print_stack_top(int stack_fd, int alloc_fd, int top_n)
{
    struct stack_entry *stacks = calloc(16384, sizeof(*stacks));
    if (!stacks) return -1;
    int stack_count = 0;

    __u64 key = 0, next_key;
    bool first = true;
    unsigned scanned = 0;
    while (scanned++ < MAX_ALLOC_ENTRIES && bpf_map_get_next_key(alloc_fd, first ? NULL : &key, &next_key) == 0) {
        first = false;
        struct alloc_info info;
        if (bpf_map_lookup_elem(alloc_fd, &next_key, &info) != 0) {
            key = next_key;
            continue;
        }

        if (info.stack_id < 0) {
            key = next_key;
            continue;
        }

        if ((__u32)info.stack_id < 16384) {
            struct stack_entry *entry = &stacks[info.stack_id];
            if (!entry->count) { entry->stack_id = info.stack_id; stack_count++; }
            entry->total_bytes += info.size;
            entry->count++;
        }

        key = next_key;
    }

    if (stack_count == 0) {
        printf("  (no stack data)\n");
        free(stacks);
        return 0;
    }

    qsort(stacks, 16384, sizeof(stacks[0]), cmp_stack_entry);

    int display = (stack_count < top_n) ? stack_count : top_n;

    for (int i = 0; i < display; i++) {
        char size_buf[16];
        print_size_human(stacks[i].total_bytes, size_buf, sizeof(size_buf));

        printf("  #%d  stack_id=%-6d  %s (%" PRIu64 " allocs)\n",
               i + 1, stacks[i].stack_id, size_buf, (uint64_t)stacks[i].count);

        __u64 stack_addrs[MAX_STACK_DEPTH];
        memset(stack_addrs, 0, sizeof(stack_addrs));

        __u32 sid = (__u32)stacks[i].stack_id;
        if (bpf_map_lookup_elem(stack_fd, &sid, stack_addrs) == 0) {
            for (int j = 0; j < MAX_STACK_DEPTH && stack_addrs[j]; j++) {
                struct sym_info si;
                if (sym_resolve((uint64_t)stack_addrs[j], &si)) {
                    uint64_t offset = (uint64_t)stack_addrs[j] - si.addr;
                    printf("       [%d] %s+0x%" PRIx64 " (0x%" PRIx64 ")\n",
                           j, si.name, offset, (uint64_t)stack_addrs[j]);
                } else {
                    printf("       [%d] 0x%" PRIx64 "\n",
                           j, (uint64_t)stack_addrs[j]);
                }
            }
        }
        printf("\n");
    }

    free(stacks);
    return 0;
}

/* ─── Leak suspects ────────────────────────────────────────────────────────── */

struct leak_entry {
    __u64 size, count, max_age;
    __u32 pid;
    __s32 stack_id;
};
static int cmp_leak_entry(const void *a, const void *b)
{
    const struct leak_entry *x = a, *y = b;
    return (x->size < y->size) - (x->size > y->size);
}
int print_leak_suspects(int alloc_fd, int stack_fd, int top_n,
                        int leak_after_sec, __u64 min_size)
{
    /* Open addressing keeps aggregation linear even with many live objects. */
    const unsigned slots = 131072;
    struct leak_entry *groups = calloc(slots, sizeof(*groups));
    if (!groups) return -1;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    __u64 now = (__u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
    __u64 key, next; bool first = true;
    unsigned scanned = 0;
    while (scanned++ < MAX_ALLOC_ENTRIES && !bpf_map_get_next_key(alloc_fd, first ? NULL : &key, &next)) {
        struct alloc_info info;
        first = false; key = next;
        if (bpf_map_lookup_elem(alloc_fd, &next, &info) || now < info.timestamp_ns) continue;
        __u64 age = (now - info.timestamp_ns) / 1000000000ULL;
        if (age < (__u64)leak_after_sec || info.size < min_size) continue;
        unsigned i = (info.pid * 2654435761u ^ (__u32)info.stack_id) & (slots - 1);
        while (groups[i].count && (groups[i].pid != info.pid || groups[i].stack_id != info.stack_id))
            i = (i + 1) & (slots - 1);
        groups[i].pid = info.pid; groups[i].stack_id = info.stack_id;
        groups[i].size += info.size; groups[i].count++;
        if (age > groups[i].max_age) groups[i].max_age = age;
    }
    qsort(groups, slots, sizeof(*groups), cmp_leak_entry);
    int shown = 0;
    for (int i = 0; i < top_n && i < (int)slots && groups[i].count; i++) {
        struct leak_entry *g = &groups[i];
        printf("  #%d pid=%u stack=%d objects=%" PRIu64 " bytes=%" PRIu64 " oldest=%" PRIu64 "s\n",
               i + 1, g->pid, g->stack_id, (uint64_t)g->count,
               (uint64_t)g->size, (uint64_t)g->max_age);
        if (g->stack_id >= 0) {
            __u64 addrs[MAX_STACK_DEPTH] = {0}; __u32 id = g->stack_id;
            if (!bpf_map_lookup_elem(stack_fd, &id, addrs))
                for (int j = 0; j < MAX_STACK_DEPTH && addrs[j]; j++) {
                    struct sym_info sym;
                    if (sym_resolve((uint64_t)addrs[j], &sym))
                        printf("       %s+0x%" PRIx64 "\n", sym.name, (uint64_t)addrs[j] - sym.addr);
                    else printf("       0x%" PRIx64 "\n", (uint64_t)addrs[j]);
                }
        }
        shown++;
    }
    if (!shown) printf("  (no suspected leaks)\n");
    free(groups);
    return shown;
}

/* ─── Drop stats ───────────────────────────────────────────────────────────── */

void print_drop_stats(int stats_fd)
{
    __u32 key;
    __u64 val;

    key = STATS_EVENTS_TOTAL;
    __u64 total_events = 0;
    if (bpf_map_lookup_elem(stats_fd, &key, &val) == 0)
        total_events = val;

    key = STATS_EVENTS_DROPPED;
    __u64 dropped = 0;
    if (bpf_map_lookup_elem(stats_fd, &key, &val) == 0)
        dropped = val;

    printf("  Events: total=%" PRIu64 "  dropped=%" PRIu64, (uint64_t)total_events, (uint64_t)dropped);

    if (total_events || dropped) {
        double drop_rate = (double)dropped / (double)(total_events + dropped) * 100.0;
        printf("  drop_rate=%.2f%%", drop_rate);
    }
    printf("\n");
    const char *names[] = {"allocation map failures", "PID map failures", "stack failures", "address reuses", "fallback map failures", "PID namespace lookup failures", "null allocation results"};
    for (key = STATS_ALLOC_FAILED; key < STATS_COUNT; key++) {
        val = 0;
        bpf_map_lookup_elem(stats_fd, &key, &val);
        printf("  %s: %" PRIu64 "\n", names[key - STATS_ALLOC_FAILED], (uint64_t)val);
    }
}

struct fallback_entry { struct fallback_key key; __u64 count; };
static int cmp_fallback(const void *a, const void *b)
{
    const struct fallback_entry *x = a, *y = b;
    return (x->count < y->count) - (x->count > y->count);
}
void print_page_stats(int page_fd, int fallback_fd, int stack_fd, int top, int high_order)
{
    int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0) return;
    __u64 *values = calloc(cpus, sizeof(*values));
    if (!values) return;
    static __u64 previous_pages[PAGE_ORDERS];
    static __u64 previous_fallbacks;
    static bool have_previous;
    __u64 page_total = 0, high_total = 0;
    printf("  page allocations by order (cumulative / interval):");
    for (__u32 i = 0; i < PAGE_ORDERS; i++) {
        __u64 total = 0;
        if (!bpf_map_lookup_elem(page_fd, &i, values))
            for (int c = 0; c < cpus; c++) total += values[c];
        page_total += total;
        if (i >= (__u32)high_order) high_total += total;
        if (total) printf(" %u:%" PRIu64 "/%" PRIu64, i, (uint64_t)total,
                          (uint64_t)(have_previous && total >= previous_pages[i] ? total - previous_pages[i] : 0));
        previous_pages[i] = total;
    }
    putchar('\n'); free(values);
    struct fallback_entry *rows = calloc(4096, sizeof(*rows));
    if (!rows) return;
    struct fallback_key key, next; int n = 0; bool first = true;
    unsigned scanned = 0;
    while (scanned++ < 4096 && !bpf_map_get_next_key(fallback_fd, first ? NULL : &key, &next)) {
        if (!bpf_map_lookup_elem(fallback_fd, &next, &rows[n].count)) rows[n++].key = next;
        key = next; first = false;
    }
    __u64 fallback_total = 0;
    for (int i = 0; i < n; i++) fallback_total += rows[i].count;
    printf("  page total=%" PRIu64 " high-order (>=%d)=%" PRIu64
           " fallback total=%" PRIu64, (uint64_t)page_total, high_order,
           (uint64_t)high_total, (uint64_t)fallback_total);
    if (have_previous && fallback_total >= previous_fallbacks)
        printf(" fallback interval=%" PRIu64, (uint64_t)(fallback_total - previous_fallbacks));
    else printf(" (first sample: interval unavailable)");
    putchar('\n');
    previous_fallbacks = fallback_total; have_previous = true;
    qsort(rows, n, sizeof(*rows), cmp_fallback);
    for (int i = 0; i < n && i < top; i++) {
        printf("  fallback count=%" PRIu64 " order=%d->%d migratetype=%d->%d stack=%d\n",
               (uint64_t)rows[i].count, rows[i].key.alloc_order, rows[i].key.fallback_order,
               rows[i].key.alloc_type, rows[i].key.fallback_type, rows[i].key.stack_id);
        if (stack_fd >= 0 && rows[i].key.stack_id >= 0) {
            __u64 addrs[MAX_STACK_DEPTH] = {0};
            __u32 id = rows[i].key.stack_id;
            if (!bpf_map_lookup_elem(stack_fd, &id, addrs))
                for (int j = 0; j < MAX_STACK_DEPTH && addrs[j]; j++) {
                    struct sym_info sym;
                    if (sym_resolve((uint64_t)addrs[j], &sym))
                        printf("       %s+0x%" PRIx64 "\n", sym.name, (uint64_t)addrs[j] - sym.addr);
                    else printf("       0x%" PRIx64 "\n", (uint64_t)addrs[j]);
                }
        }
    }
    free(rows);
}