// SPDX-License-Identifier: GPL-2.0
/*
 * MemSnoop - eBPF Memory Analysis Engine
 * Copyright (c) 2025 kkst
 *
 * bpf/mem.bpf.c - Kernel-side BPF programs for memory event tracing
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "../include/mem_common.h"

/* Linux 5.x tracepoints use these shared event-class type names; newer
 * kernels expose per-event types. CO-RE matches each independently. */
/* Keep compile-time types independent of the kernel used to generate
 * vmlinux.h. Flavors retain the target BTF name for CO-RE matching. */
struct trace_event_raw_kmalloc___modern {
    struct trace_entry ent; unsigned long call_site; const void *ptr;
    size_t bytes_req; size_t bytes_alloc;
} __attribute__((preserve_access_index));
struct trace_event_raw_kfree___modern {
    struct trace_entry ent; unsigned long call_site; const void *ptr;
} __attribute__((preserve_access_index));
struct trace_event_raw_kmem_cache_alloc___modern {
    struct trace_entry ent; unsigned long call_site; const void *ptr;
    size_t bytes_req; size_t bytes_alloc;
} __attribute__((preserve_access_index));
struct trace_event_raw_kmem_cache_free___modern {
    struct trace_entry ent; unsigned long call_site; const void *ptr;
} __attribute__((preserve_access_index));

struct trace_event_raw_kmem_alloc___legacy {
    struct trace_entry ent;
    unsigned long call_site;
    const void *ptr;
    size_t bytes_req;
    size_t bytes_alloc;
    unsigned long gfp_flags;
} __attribute__((preserve_access_index));
struct trace_event_raw_kmem_alloc_node___legacy {
    struct trace_entry ent;
    unsigned long call_site;
    const void *ptr;
    size_t bytes_req;
    size_t bytes_alloc;
} __attribute__((preserve_access_index));
struct trace_event_raw_kmem_free___legacy {
    struct trace_entry ent;
    unsigned long call_site;
    const void *ptr;
} __attribute__((preserve_access_index));

const volatile bool emit_events = false;
const volatile bool collect_alloc_stacks = false;
const volatile bool collect_fallback_stacks = false;
const volatile __u64 pid_ns_dev = 0, pid_ns_ino = 0;

/* ─── Maps ─────────────────────────────────────────────────────────────────── */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_SIZE);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, MAX_STACK_DEPTH * sizeof(__u64));
    __uint(max_entries, 16384);
} stack_traces SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PID_ENTRIES);
    __type(key, __u32);
    __type(value, struct pid_stats);
} pid_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ALLOC_ENTRIES);
    __type(key, __u64);
    __type(value, struct alloc_info);
} alloc_table SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, NUM_HIST_BUCKETS);
    __type(key, __u32);
    __type(value, __u64);
} hist_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} target_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STATS_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct fallback_key);
    __type(value, __u64);
} fallbacks SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, PAGE_ORDERS);
    __type(key, __u32);
    __type(value, __u64);
} page_orders SEC(".maps");

/* ─── Helpers ──────────────────────────────────────────────────────────────── */

static __always_inline __u32 size_to_bucket(__u64 size)
{
    if (size <= 64)         return 0;
    if (size <= 256)        return 1;
    if (size <= 1024)       return 2;
    if (size <= 4096)       return 3;
    if (size <= 16384)      return 4;
    if (size <= 65536)      return 5;
    if (size <= 262144)     return 6;
    return 7;
}

static __always_inline void update_stats(__u32 idx);

static __always_inline bool should_filter(void)
{
    __u32 key = 0;
    __u32 *target = bpf_map_lookup_elem(&target_pid, &key);

    if (target && *target != 0) {
        struct bpf_pidns_info ns = {};
        if (bpf_get_ns_current_pid_tgid(pid_ns_dev, pid_ns_ino, &ns, sizeof(ns))) {
            update_stats(STATS_PID_NS_FAILED);
            return true;
        }
        return ns.tgid != *target;
    }
    return false;
}

static __always_inline void update_stats(__u32 idx)
{
    __u32 key = idx;
    __u64 *val = bpf_map_lookup_elem(&stats, &key);

    if (val)
        __sync_fetch_and_add(val, 1);
}

/* ─── Alloc path ───────────────────────────────────────────────────────────── */

static __always_inline int trace_alloc(void *ctx, __u64 ptr,
                                       __u64 bytes_alloc, __u64 bytes_req)
{
    struct mem_event *e;
    __u64 pid_tgid;
    __u32 pid, tid;

    /* kmalloc(0) may return ZERO_SIZE_PTR (16), and failed allocations
     * have no object lifetime.  Neither may become an apparent leak. */
    if (ptr <= 16 || bytes_alloc == 0) {
        /* Failed allocations commonly report bytes_alloc=0.  Apply the
         * same PID filter as successful allocations to keep scope consistent. */
        if (!ptr && bytes_req && !should_filter()) update_stats(STATS_ALLOC_NULL);
        return 0;
    }

    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid >> 32;        /* userspace PID */
    tid = (__u32)pid_tgid;       /* kernel thread ID */

    /* A filtered allocation may reuse an address owned by the target. */
    struct alloc_info *old = bpf_map_lookup_elem(&alloc_table, &ptr);
    if (old) {
        bpf_map_delete_elem(&alloc_table, &ptr);
        update_stats(STATS_REUSED);
    }
    if (should_filter())
        return 0;

    /* Update per-PID stats */
    struct pid_stats *ps = bpf_map_lookup_elem(&pid_stats_map, &pid);
    if (ps) {
        __sync_fetch_and_add(&ps->alloc_count, 1);
        __sync_fetch_and_add(&ps->total_alloc_bytes, bytes_alloc);
    } else {
        struct pid_stats new_ps = {
            .alloc_count = 1,
            .free_count = 0,
            .total_alloc_bytes = bytes_alloc,
            .total_free_bytes = 0,
        };
        if (bpf_map_update_elem(&pid_stats_map, &pid, &new_ps, BPF_NOEXIST)) {
            ps = bpf_map_lookup_elem(&pid_stats_map, &pid);
            if (ps) {
                __sync_fetch_and_add(&ps->alloc_count, 1);
                __sync_fetch_and_add(&ps->total_alloc_bytes, bytes_alloc);
            } else update_stats(STATS_PID_FAILED);
        }
    }

    /* Update histogram */
    __u32 bucket = size_to_bucket(bytes_alloc);
    __u64 *hist_val = bpf_map_lookup_elem(&hist_map, &bucket);
    if (hist_val)
        __sync_fetch_and_add(hist_val, 1);

    /* Capture stack trace and record allocation */
    __s32 stack_id = -1;
    if (collect_alloc_stacks) {
        stack_id = bpf_get_stackid(ctx, &stack_traces, 0);
        if (stack_id < 0) update_stats(STATS_STACK_FAILED);
    }
    struct alloc_info info = {
        .size = bytes_alloc,
        .timestamp_ns = bpf_ktime_get_ns(),
        .pid = pid,
        .stack_id = stack_id,
    };
    if (bpf_map_update_elem(&alloc_table, &ptr, &info, BPF_ANY))
        update_stats(STATS_ALLOC_FAILED);

    /* Only stream events when requested. */
    if (!emit_events) return 0;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        update_stats(STATS_EVENTS_DROPPED);
        return 0;
    }

    e->pid = pid;
    e->tid = tid;
    e->size = bytes_alloc;
    e->ptr = ptr;
    e->type = EVENT_ALLOC;
    e->timestamp_ns = info.timestamp_ns;
    e->stack_id = stack_id;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    update_stats(STATS_EVENTS_TOTAL);
    return 0;
}

SEC("tracepoint/kmem/kmalloc")
int tracepoint_kmalloc(struct trace_event_raw_kmalloc___modern *ctx)
{
    return trace_alloc(ctx, (__u64)ctx->ptr, ctx->bytes_alloc, ctx->bytes_req);
}

/* ─── Free path ────────────────────────────────────────────────────────────── */

static __always_inline int trace_free(void *ctx, __u64 ptr)
{
    struct mem_event *e;
    __u64 pid_tgid;
    __u32 pid, tid;

    if (!ptr)
        return 0;

    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid >> 32;        /* userspace PID */
    tid = (__u32)pid_tgid;       /* kernel thread ID */

    /* Look up alloc_info to get size for stats update */
    struct alloc_info *info = bpf_map_lookup_elem(&alloc_table, &ptr);
    __u64 freed_size = 0;
    if (!info) return 0;
    freed_size = info->size;
    __u32 owner_pid = info->pid;

    /* Update per-PID stats */
    struct pid_stats *ps = bpf_map_lookup_elem(&pid_stats_map, &owner_pid);
    if (ps) {
        __sync_fetch_and_add(&ps->free_count, 1);
        __sync_fetch_and_add(&ps->total_free_bytes, freed_size);
    }

    /* Remove from alloc_table */
    bpf_map_delete_elem(&alloc_table, &ptr);

    /* Only stream events when requested. */
    if (!emit_events) return 0;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        update_stats(STATS_EVENTS_DROPPED);
        return 0;
    }

    e->pid = owner_pid;
    e->tid = tid;
    e->size = freed_size;
    e->ptr = ptr;
    e->type = EVENT_FREE;
    e->timestamp_ns = bpf_ktime_get_ns();
    e->stack_id = -1;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    update_stats(STATS_EVENTS_TOTAL);
    return 0;
}

SEC("tracepoint/kmem/kfree")
int tracepoint_kfree(struct trace_event_raw_kfree___modern *ctx)
{
    return trace_free(ctx, (__u64)ctx->ptr);
}

SEC("tracepoint/kmem/kmem_cache_alloc")
int tracepoint_cache_alloc(struct trace_event_raw_kmem_cache_alloc___modern *ctx)
{
    return trace_alloc(ctx, (__u64)ctx->ptr, ctx->bytes_alloc, ctx->bytes_req);
}
SEC("tracepoint/kmem/kmem_cache_free")
int tracepoint_cache_free(struct trace_event_raw_kmem_cache_free___modern *ctx)
{
    return trace_free(ctx, (__u64)ctx->ptr);
}
SEC("tracepoint/kmem/kmalloc")
int tracepoint_kmalloc_legacy(struct trace_event_raw_kmem_alloc___legacy *ctx)
{
    return trace_alloc(ctx, (__u64)ctx->ptr, ctx->bytes_alloc, ctx->bytes_req);
}
SEC("tracepoint/kmem/kfree")
int tracepoint_kfree_legacy(struct trace_event_raw_kmem_free___legacy *ctx)
{
    return trace_free(ctx, (__u64)ctx->ptr);
}
SEC("tracepoint/kmem/kmem_cache_alloc")
int tracepoint_cache_alloc_legacy(struct trace_event_raw_kmem_alloc___legacy *ctx)
{
    return trace_alloc(ctx, (__u64)ctx->ptr, ctx->bytes_alloc, ctx->bytes_req);
}
SEC("tracepoint/kmem/kmem_cache_free")
int tracepoint_cache_free_legacy(struct trace_event_raw_kmem_free___legacy *ctx)
{
    return trace_free(ctx, (__u64)ctx->ptr);
}
/* Before kmalloc_node was folded into kmalloc it had its own event class. */
SEC("tracepoint/kmem/kmalloc_node")
int tracepoint_kmalloc_node_legacy(struct trace_event_raw_kmem_alloc_node___legacy *ctx)
{
    return trace_alloc(ctx, (__u64)ctx->ptr, ctx->bytes_alloc, ctx->bytes_req);
}
SEC("tracepoint/kmem/kmem_cache_alloc_node")
int tracepoint_cache_alloc_node_legacy(struct trace_event_raw_kmem_alloc_node___legacy *ctx)
{
    return trace_alloc(ctx, (__u64)ctx->ptr, ctx->bytes_alloc, ctx->bytes_req);
}
SEC("tracepoint/kmem/mm_page_alloc")
int tracepoint_page_alloc(struct trace_event_raw_mm_page_alloc *ctx)
{
    __u32 order = ctx->order;
    if (order < PAGE_ORDERS) {
        __u64 *count = bpf_map_lookup_elem(&page_orders, &order);
        if (count) (*count)++;
    }
    return 0;
}
SEC("tracepoint/kmem/mm_page_alloc_extfrag")
int tracepoint_extfrag(struct trace_event_raw_mm_page_alloc_extfrag *ctx)
{
    struct fallback_key key = {
        .alloc_order = ctx->alloc_order, .fallback_order = ctx->fallback_order,
        .alloc_type = ctx->alloc_migratetype, .fallback_type = ctx->fallback_migratetype,
        .stack_id = -1,
    };
    if (collect_fallback_stacks) {
        key.stack_id = bpf_get_stackid(ctx, &stack_traces, 0);
        if (key.stack_id < 0) update_stats(STATS_STACK_FAILED);
    }
    __u64 *count = bpf_map_lookup_elem(&fallbacks, &key), one = 1;
    if (count) __sync_fetch_and_add(count, 1);
    else if (bpf_map_update_elem(&fallbacks, &key, &one, BPF_NOEXIST)) {
        count = bpf_map_lookup_elem(&fallbacks, &key);
        if (count) __sync_fetch_and_add(count, 1);
        else update_stats(STATS_FALLBACK_FAILED);
    }
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
