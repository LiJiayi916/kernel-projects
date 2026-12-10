// SPDX-License-Identifier: GPL-2.0
/*
 * MemSnoop - eBPF Memory Analysis Engine
 * Copyright (c) 2025 kkst
 *
 * user/main.c - User-space event consumer, periodic reporting, and CLI
 */
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <stdbool.h>
#include <errno.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include "../output/mem.skel.h"
#include "include/mem_user.h"
#include "include/stats.h"
#include "include/syms.h"
#include "include/buddy.h"

static volatile sig_atomic_t exiting;

static void sig_handler(int sig)
{
    exiting = 1;
}

static struct cli_opts opts;
static bool page_attached, fallback_attached;

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct mem_event *e = data;

    if (data_sz < sizeof(*e))
        return 0;

    if (!opts.verbose)
        return 0;

    printf("%-7s  pid=%-6u  tid=%-6u  comm=%-16s  ptr=0x%-14" PRIx64
           "  size=%-8" PRIu64 "  stack_id=%-6d\n",
           event_type_str(e->type),
           e->pid,
           e->tid,
           e->comm,
           (uint64_t)e->ptr,
           (uint64_t)e->size,
           e->stack_id);
    return 0;
}

static void print_separator(void)
{
    printf("────────────────────────────────────────────────────────────────\n");
}

static void print_report(struct mem_bpf *skel)
{
    time_t now = time(NULL);
    struct tm *tm = localtime(&now);
    char timebuf[64];

    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", tm);

    printf("\n");
    print_separator();
    printf("  MemSnoop report  [%s]\n", timebuf);
    if (opts.target_pid)
        printf("  Filter: pid=%u\n", opts.target_pid);
    print_separator();

    printf("\n  [Top %d Processes by Active Memory]\n\n", opts.top_n);
    print_pid_stats_top(bpf_map__fd(skel->maps.pid_stats_map),
                        bpf_map__fd(skel->maps.alloc_table), opts.top_n);

    if (opts.show_hist) {
        printf("\n  [Allocation Size Histogram]\n\n");
        print_histogram(bpf_map__fd(skel->maps.hist_map));
    }

    if (opts.show_stack) {
        printf("\n  [Top %d Allocation Stacks (by active bytes)]\n\n", opts.top_n);
        print_stack_top(bpf_map__fd(skel->maps.stack_traces),
                        bpf_map__fd(skel->maps.alloc_table),
                        opts.top_n);
    }

    if (opts.leak_after_sec > 0) {
        printf("\n  [Suspected Leaks (age > %ds", opts.leak_after_sec);
        if (opts.min_size > 0) {
            char min_buf[16];
            print_size_human(opts.min_size, min_buf, sizeof(min_buf));
            printf(", size >= %s", min_buf);
        }
        printf(")]\n\n");
        print_leak_suspects(bpf_map__fd(skel->maps.alloc_table),
                            bpf_map__fd(skel->maps.stack_traces),
                            opts.top_n,
                            opts.leak_after_sec,
                            opts.min_size);
    }

    if (opts.show_page) {
        printf("\n  [Page allocation and fallback]\n");
        if (!page_attached) printf("  mm_page_alloc unavailable; page counts are not collected\n");
        if (!fallback_attached) printf("  mm_page_alloc_extfrag unavailable; fallback counts are not collected\n");
        print_page_stats(bpf_map__fd(skel->maps.page_orders), bpf_map__fd(skel->maps.fallbacks),
                         bpf_map__fd(skel->maps.stack_traces), opts.top_n, opts.buddy_order);
    }
    if (opts.show_buddy) {
        static struct buddy_snapshot previous;
        static bool have_previous;
        struct buddy_snapshot current;
        printf("\n  [Buddy allocator]\n");
        if (buddy_read(&current, "/proc/buddyinfo", "/proc/pagetypeinfo") == 0) {
            buddy_report(&current, have_previous ? &previous : NULL, opts.buddy_order);
            previous = current; have_previous = true;
        } else printf("  /proc/buddyinfo unavailable\n");
    }
    printf("\n  [Ring Buffer Stats]\n");
    print_drop_stats(bpf_map__fd(skel->maps.stats));

    print_separator();
    printf("\n");
}

static void json_string(FILE *f, const char *s)
{
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); }
        else if (c < 32 || c >= 127) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
    fputc('"', f);
}

static int write_json(struct mem_bpf *skel, const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return -1; }
    bool stack_used[16384] = {0};
    struct timespec monotonic;
    if (clock_gettime(CLOCK_MONOTONIC, &monotonic)) {
        perror("clock_gettime"); fclose(f); return -1;
    }
    __u64 snapshot_ns = (__u64)monotonic.tv_sec * 1000000000ULL + monotonic.tv_nsec;
    fprintf(f, "{\n  \"timestamp\": %lld,\n  \"snapshot_monotonic_ns\": %llu,\n  \"pid_filter\": %u,\n  \"allocations\": [",
            (long long)time(NULL), (unsigned long long)snapshot_ns, opts.target_pid);
    __u64 key, next; bool first = true, comma = false;
    int fd = bpf_map__fd(skel->maps.alloc_table);
    unsigned scanned = 0;
    while (scanned++ < MAX_ALLOC_ENTRIES && !bpf_map_get_next_key(fd, first ? NULL : &key, &next)) {
        struct alloc_info info; first = false; key = next;
        if (bpf_map_lookup_elem(fd, &next, &info)) continue;
        fprintf(f, "%s\n    {\"ptr\": \"0x%llx\", \"pid\": %u, \"bytes\": %llu, \"timestamp_ns\": %llu, \"stack_id\": %d}",
                comma ? "," : "", (unsigned long long)next, info.pid,
                (unsigned long long)info.size, (unsigned long long)info.timestamp_ns, info.stack_id);
        if (info.stack_id >= 0 && info.stack_id < 16384) stack_used[info.stack_id] = true;
        comma = true;
    }
    /* Read once: tracing continues while JSON is written. */
    __u64 health[STATS_COUNT] = {0};
    for (__u32 i = 0; i < STATS_COUNT; i++) {
        if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.stats), &i, &health[i])) {
            fprintf(stderr, "Failed to read health counter %u: %s\n", i, strerror(errno));
            fclose(f); return -1;
        }
    }
    fprintf(f, "\n  ],\n  \"health\": [");
    for (__u32 i = 0; i < STATS_COUNT; i++)
        fprintf(f, "%s%llu", i ? ", " : "", (unsigned long long)health[i]);
    static const char *health_names[STATS_COUNT] = {
        "events_submitted", "events_dropped", "allocation_map_failures",
        "pid_map_failures", "stack_failures", "address_reuses",
        "fallback_map_failures", "pid_namespace_failures", "null_allocations"
    };
    fprintf(f, "],\n  \"health_named\": {");
    for (__u32 i = 0; i < STATS_COUNT; i++) {
        fprintf(f, "%s\"%s\":%llu", i ? "," : "", health_names[i], (unsigned long long)health[i]);
    }
    fprintf(f, "},\n  \"processes\": [");
    __u32 pid_key, pid_next; bool pid_first = true, pid_comma = false;
    fd = bpf_map__fd(skel->maps.pid_stats_map);
    scanned = 0;
    while (scanned++ < MAX_PID_ENTRIES && !bpf_map_get_next_key(fd, pid_first ? NULL : &pid_key, &pid_next)) {
        struct pid_stats ps;
        pid_first = false; pid_key = pid_next;
        if (bpf_map_lookup_elem(fd, &pid_next, &ps)) continue;
        fprintf(f, "%s{\"pid\":%u,\"alloc_count\":%llu,\"free_count\":%llu,\"alloc_bytes\":%llu,\"free_bytes\":%llu}",
                pid_comma ? "," : "", pid_next, (unsigned long long)ps.alloc_count,
                (unsigned long long)ps.free_count, (unsigned long long)ps.total_alloc_bytes,
                (unsigned long long)ps.total_free_bytes);
        pid_comma = true;
    }
    fprintf(f, "],\n  \"buddy\": [");
    struct buddy_snapshot snap;
    if (!buddy_read(&snap, "/proc/buddyinfo", "/proc/pagetypeinfo")) {
        for (int i = 0; i < snap.zone_count; i++) {
            struct buddy_row *r = &snap.zones[i];
            fprintf(f, "%s{\"node\":%d,\"zone\":\"%s\",\"blocks\":[", i ? "," : "", r->node, r->zone);
            for (int j = 0; j < r->orders; j++) fprintf(f, "%s%llu", j ? "," : "", (unsigned long long)r->blocks[j]);
            uint64_t total, high;
            buddy_pages(r, opts.buddy_order, &total, &high);
            fprintf(f, "],\"order_threshold\":%d,\"free_pages\":%llu,\"high_pages\":%llu,\"fragmentation_proxy\":",
                    opts.buddy_order, (unsigned long long)total, (unsigned long long)high);
            if (total) fprintf(f, "%.9f", 1.0 - (double)high / total);
            else fprintf(f, "null");
            fprintf(f, "}");
        }
    }
    fprintf(f, "],\n  \"migratetypes\": [");
    for (int i = 0; i < snap.type_count; i++) {
        struct buddy_row *r = &snap.types[i];
        fprintf(f, "%s{\"node\":%d,\"zone\":\"%s\",\"type\":\"%s\",\"blocks\":[", i ? "," : "", r->node, r->zone, r->type);
        for (int j = 0; j < r->orders; j++) fprintf(f, "%s%llu", j ? "," : "", (unsigned long long)r->blocks[j]);
        fprintf(f, "],\"truncated\":[");
        for (int j = 0; j < r->orders; j++) fprintf(f, "%s%s", j ? "," : "", r->truncated[j] ? "true" : "false");
        fprintf(f, "]}");
    }
    fprintf(f, "],\n  \"collection\": {\"page_alloc\":%s,\"fallback\":%s,\"allocation_stacks\":%s,\"fallback_stacks\":%s,\"events\":%s},\n  \"page_orders\": [",
            page_attached ? "true" : "false", fallback_attached ? "true" : "false",
            (opts.show_stack || opts.leak_after_sec > 0) ? "true" : "false",
            fallback_attached ? "true" : "false", opts.verbose ? "true" : "false");
    int cpus = libbpf_num_possible_cpus();
    __u64 *percpu = cpus > 0 ? calloc(cpus, sizeof(*percpu)) : NULL;
    for (__u32 i = 0; i < PAGE_ORDERS; i++) {
        __u64 total = 0;
        if (percpu && !bpf_map_lookup_elem(bpf_map__fd(skel->maps.page_orders), &i, percpu))
            for (int c = 0; c < cpus; c++) total += percpu[c];
        fprintf(f, "%s%llu", i ? "," : "", (unsigned long long)total);
    }
    free(percpu);
    fprintf(f, "],\n  \"fallbacks\": [");
    struct fallback_key fk, fn; bool ff = true, fc = false;
    fd = bpf_map__fd(skel->maps.fallbacks);
    scanned = 0;
    while (scanned++ < 4096 && !bpf_map_get_next_key(fd, ff ? NULL : &fk, &fn)) {
        __u64 count = 0; ff = false; fk = fn;
        if (bpf_map_lookup_elem(fd, &fn, &count)) continue;
        fprintf(f, "%s{\"alloc_order\":%d,\"fallback_order\":%d,\"alloc_type\":%d,\"fallback_type\":%d,\"stack_id\":%d,\"count\":%llu}",
                fc ? "," : "", fn.alloc_order, fn.fallback_order, fn.alloc_type, fn.fallback_type, fn.stack_id, (unsigned long long)count);
        if (fn.stack_id >= 0 && fn.stack_id < 16384) stack_used[fn.stack_id] = true;
        fc = true;
    }
    fprintf(f, "],\n  \"stacks\": [");
    bool stack_comma = false;
    int stack_fd = bpf_map__fd(skel->maps.stack_traces);
    for (__u32 id = 0; id < 16384; id++) {
        if (!stack_used[id]) continue;
        __u64 addresses[MAX_STACK_DEPTH] = {0};
        if (bpf_map_lookup_elem(stack_fd, &id, addresses)) continue;
        fprintf(f, "%s{\"id\":%u,\"frames\":[", stack_comma ? "," : "", id);
        for (int j = 0; j < MAX_STACK_DEPTH && addresses[j]; j++) {
            struct sym_info sym;
            fprintf(f, "%s{\"address\":\"0x%llx\"", j ? "," : "", (unsigned long long)addresses[j]);
            if (sym_resolve((uint64_t)addresses[j], &sym)) {
                fprintf(f, ",\"symbol\":"); json_string(f, sym.name);
                fprintf(f, ",\"offset\":%llu", (unsigned long long)(addresses[j] - sym.addr));
            }
            fputc('}', f);
        }
        fprintf(f, "]}"); stack_comma = true;
    }
    fprintf(f, "]\n}\n");
    if (fclose(f)) { perror(path); return -1; }
    return 0;
}

int main(int argc, char **argv)
{
    struct mem_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err;

    int parsed = parse_opts(argc, argv, &opts);
    if (parsed) return parsed > 0 ? 0 : 1;

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    bool sym_degraded = false;
    if (sym_load(&sym_degraded) < 0) {
        fprintf(stderr, "Warning: could not load kernel symbols from /proc/kallsyms\n");
        fprintf(stderr, "         Stack traces will show raw addresses.\n");
    } else if (sym_degraded) {
        fprintf(stderr, "Warning: kptr_restrict=1 detected; all kallsyms addresses are zero.\n");
        fprintf(stderr, "         Stack traces will show raw addresses.\n");
        fprintf(stderr, "         Fix: echo 0 | sudo tee /proc/sys/kernel/kptr_restrict\n");
    }

    skel = mem_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }

    skel->rodata->emit_events = opts.verbose;
    skel->rodata->collect_alloc_stacks = opts.show_stack || opts.leak_after_sec > 0;
    skel->rodata->collect_fallback_stacks = opts.show_page;
    if (opts.target_pid) {
        struct stat ns;
        if (stat("/proc/self/ns/pid", &ns)) { perror("PID namespace"); err = -1; goto cleanup; }
        skel->rodata->pid_ns_dev = ns.st_dev;
        skel->rodata->pid_ns_ino = ns.st_ino;
    }
    /* Old tracepoint event classes use kmem_alloc/kmem_free type names. */
    struct btf *kernel_btf = btf__load_vmlinux_btf();
    err = libbpf_get_error(kernel_btf);
    if (err) { fprintf(stderr, "Cannot read kernel BTF: %d\n", err); goto cleanup; }
    bool modern_alloc = btf__find_by_name_kind(kernel_btf, "trace_event_raw_kmalloc", BTF_KIND_STRUCT) >= 0;
    bool modern_free = btf__find_by_name_kind(kernel_btf, "trace_event_raw_kfree", BTF_KIND_STRUCT) >= 0;
    bool legacy_alloc = btf__find_by_name_kind(kernel_btf, "trace_event_raw_kmem_alloc", BTF_KIND_STRUCT) >= 0;
    bool legacy_free = btf__find_by_name_kind(kernel_btf, "trace_event_raw_kmem_free", BTF_KIND_STRUCT) >= 0;
    bool modern_cache_alloc = btf__find_by_name_kind(kernel_btf, "trace_event_raw_kmem_cache_alloc", BTF_KIND_STRUCT) >= 0;
    bool modern_cache_free = btf__find_by_name_kind(kernel_btf, "trace_event_raw_kmem_cache_free", BTF_KIND_STRUCT) >= 0;
    bool legacy_node = btf__find_by_name_kind(kernel_btf, "trace_event_raw_kmem_alloc_node", BTF_KIND_STRUCT) >= 0;
    btf__free(kernel_btf);
    if ((!modern_alloc && !legacy_alloc) || (!modern_free && !legacy_free)) {
        fprintf(stderr, "Unsupported kmem tracepoint BTF layout\n"); err = -1; goto cleanup;
    }
    bpf_program__set_autoload(skel->progs.tracepoint_kmalloc, modern_alloc);
    bpf_program__set_autoload(skel->progs.tracepoint_kfree, modern_free);
    bpf_program__set_autoload(skel->progs.tracepoint_kmalloc_legacy, !modern_alloc && legacy_alloc);
    bpf_program__set_autoload(skel->progs.tracepoint_kfree_legacy, !modern_free && legacy_free);
    /* Optional tracepoints must be selected before loading the skeleton. */
    bool page_ok = access("/sys/kernel/tracing/events/kmem/mm_page_alloc/id", R_OK) == 0 ||
                   access("/sys/kernel/debug/tracing/events/kmem/mm_page_alloc/id", R_OK) == 0;
    bool fallback_ok = access("/sys/kernel/tracing/events/kmem/mm_page_alloc_extfrag/id", R_OK) == 0 ||
                       access("/sys/kernel/debug/tracing/events/kmem/mm_page_alloc_extfrag/id", R_OK) == 0;
    bool cache_ok = (access("/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id", R_OK) == 0 &&
                     access("/sys/kernel/tracing/events/kmem/kmem_cache_free/id", R_OK) == 0) ||
                    (access("/sys/kernel/debug/tracing/events/kmem/kmem_cache_alloc/id", R_OK) == 0 &&
                     access("/sys/kernel/debug/tracing/events/kmem/kmem_cache_free/id", R_OK) == 0);
    bool cache_layout = (modern_cache_alloc || legacy_alloc) && (modern_cache_free || legacy_free);
    bpf_program__set_autoload(skel->progs.tracepoint_cache_alloc, cache_ok && cache_layout && modern_cache_alloc);
    bpf_program__set_autoload(skel->progs.tracepoint_cache_free, cache_ok && cache_layout && modern_cache_free);
    bpf_program__set_autoload(skel->progs.tracepoint_cache_alloc_legacy, cache_ok && cache_layout && !modern_cache_alloc);
    bpf_program__set_autoload(skel->progs.tracepoint_cache_free_legacy, cache_ok && cache_layout && !modern_cache_free);
    if (cache_ok && !cache_layout) fprintf(stderr, "Warning: unsupported slab tracepoint BTF layout\n");
    bool kmalloc_node_ok = access("/sys/kernel/tracing/events/kmem/kmalloc_node/id", R_OK) == 0 ||
                           access("/sys/kernel/debug/tracing/events/kmem/kmalloc_node/id", R_OK) == 0;
    bool cache_node_ok = access("/sys/kernel/tracing/events/kmem/kmem_cache_alloc_node/id", R_OK) == 0 ||
                         access("/sys/kernel/debug/tracing/events/kmem/kmem_cache_alloc_node/id", R_OK) == 0;
    bpf_program__set_autoload(skel->progs.tracepoint_kmalloc_node_legacy, legacy_node && kmalloc_node_ok);
    bpf_program__set_autoload(skel->progs.tracepoint_cache_alloc_node_legacy, legacy_node && cache_node_ok);
    bpf_program__set_autoload(skel->progs.tracepoint_page_alloc, opts.show_page && page_ok);
    bpf_program__set_autoload(skel->progs.tracepoint_extfrag, opts.show_page && fallback_ok);
    if (!cache_ok) fprintf(stderr, "Warning: slab cache tracepoints unavailable\n");
    if (opts.show_page && (!page_ok || !fallback_ok))
        fprintf(stderr, "Warning: page tracepoints unavailable (page=%d fallback=%d)\n", page_ok, fallback_ok);
    err = mem_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load BPF programs: %d\n", err);
        goto cleanup;
    }

    /* Set PID filter if specified */
    if (opts.target_pid) {
        __u32 key = 0;
        __u32 pid = opts.target_pid;
        if (bpf_map_update_elem(bpf_map__fd(skel->maps.target_pid), &key, &pid, BPF_ANY)) {
            perror("set PID filter"); err = -1; goto cleanup;
        }
    }

    err = mem_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF programs: %d\n", err);
        goto cleanup;
    }

    page_attached = opts.show_page && page_ok;
    fallback_attached = opts.show_page && fallback_ok;

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event,
                          NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        err = -1;
        goto cleanup;
    }

    printf("MemSnoop v0.3 - eBPF Memory Analysis Engine (by kkst)\n");
    printf("Tracing kmalloc/kfree...\n");
    printf("  interval=%ds  top=%d  pid=%u  hist=%s  stack=%s  leak=%s\n",
           opts.interval_sec, opts.top_n, opts.target_pid,
           opts.show_hist ? "on" : "off",
           opts.show_stack ? "on" : "off",
           opts.leak_after_sec > 0 ? "on" : "off");
    printf("Press Ctrl-C to stop.\n");

    struct timespec start, last, current;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) {
        perror("clock_gettime"); err = -1; goto cleanup;
    }
    last = start;
    bool first_report = true;

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);
        if (err > 0) err = 0;
        if (err == -EINTR) {
            err = 0;
            break;
        }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }

        if (clock_gettime(CLOCK_MONOTONIC, &current)) {
            perror("clock_gettime"); err = -1; break;
        }
        double since_last = (double)(current.tv_sec - last.tv_sec) +
                            (double)(current.tv_nsec - last.tv_nsec) / 1e9;
        double elapsed = (double)(current.tv_sec - start.tv_sec) +
                         (double)(current.tv_nsec - start.tv_nsec) / 1e9;
        if (first_report || since_last >= opts.interval_sec) {
            print_report(skel);
            last = current;
            first_report = false;
        }

        if (opts.duration_sec > 0 && elapsed >= opts.duration_sec) {
            printf("\nDuration reached (%ds). Exiting.\n", opts.duration_sec);
            break;
        }
    }

    /* Stop producers before the final walk; maps remain alive until destroy. */
    mem_bpf__detach(skel);
    if (!err) {
        int drained = ring_buffer__consume(rb);
        if (drained < 0) {
            fprintf(stderr, "Error draining ring buffer: %d\n", drained);
            err = drained;
        }
    }

    /* Final report */
    if (!err || err == -EINTR) {
        printf("\n--- Final Report ---\n");
        print_report(skel);
    }

    if (opts.json_path && write_json(skel, opts.json_path)) err = -1;
cleanup:
    sym_cleanup();
    ring_buffer__free(rb);
    mem_bpf__destroy(skel);
    return err < 0 ? 1 : 0;
}
