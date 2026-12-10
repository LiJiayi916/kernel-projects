/* SPDX-License-Identifier: GPL-2.0 */
/*
 * MemSnoop - eBPF Memory Analysis Engine
 * Copyright (c) 2025 kkst
 *
 * user/include/mem_user.h - User-space helper utilities and CLI parsing
 */
#ifndef __MEM_USER_H
#define __MEM_USER_H

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <inttypes.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include "../../include/mem_common.h"

#define DEFAULT_TOP_N      10
#define DEFAULT_INTERVAL   1
#define DEFAULT_DURATION   0

struct cli_opts {
    __u32 target_pid;
    int   top_n;
    int   interval_sec;
    int   duration_sec;
    bool  show_hist;
    bool  show_stack;
    bool  verbose;
    bool  show_buddy;
    bool  show_page;
    int   buddy_order;
    const char *json_path;
    int   leak_after_sec;
    __u64 min_size;
};

struct pid_entry {
    __u32 pid;
    char  comm[TASK_COMM_LEN];
    __u64 alloc_count;
    __u64 free_count;
    __u64 total_alloc_bytes;
    __u64 total_free_bytes;
    __u64 active_bytes;
    __u64 active_objects;
};

static const char *event_type_str(__u32 type)
{
    switch (type) {
    case EVENT_ALLOC: return "ALLOC";
    case EVENT_FREE:  return "FREE";
    default:          return "UNKNOWN";
    }
}

static const char *hist_bucket_str(int bucket)
{
    static const char *labels[] = {
        "0-64B",
        "64-256B",
        "256B-1KB",
        "1KB-4KB",
        "4KB-16KB",
        "16KB-64KB",
        "64KB-256KB",
        "256KB+",
    };

    if (bucket >= 0 && bucket < NUM_HIST_BUCKETS)
        return labels[bucket];
    return "UNKNOWN";
}

static void print_size_human(__u64 bytes, char *buf, size_t buf_sz)
{
    if (bytes >= 1024ULL * 1024 * 1024)
        snprintf(buf, buf_sz, "%.1fGB", (double)bytes / (1024.0 * 1024 * 1024));
    else if (bytes >= 1024 * 1024)
        snprintf(buf, buf_sz, "%.1fMB", (double)bytes / (1024.0 * 1024));
    else if (bytes >= 1024)
        snprintf(buf, buf_sz, "%.1fKB", (double)bytes / 1024.0);
    else
        snprintf(buf, buf_sz, "%" PRIu64 "B", (uint64_t)bytes);
}

static int parse_number(const char *text, unsigned long long max, unsigned long long *result)
{
    char *end;
    if (!*text || *text == '-' || *text == '+') return -1;
    errno = 0;
    unsigned long long n = strtoull(text, &end, 10);
    if (errno || *end || n > max) return -1;
    *result = n;
    return 0;
}

static int parse_size(const char *str, __u64 *result)
{
    char *end;
    if (!*str || *str == '-' || *str == '+') return -1;
    errno = 0;
    double value = strtod(str, &end);
    if (errno || end == str || !isfinite(value) || value < 0) return -1;
    double scale = 1;
    if (*end) {
        switch (*end++) {
        case 'G': case 'g': scale = 1024.0 * 1024 * 1024; break;
        case 'M': case 'm': scale = 1024.0 * 1024; break;
        case 'K': case 'k': scale = 1024.0; break;
        default: return -1;
        }
        if (*end) return -1;
    }
    value *= scale;
    if (!isfinite(value) || value >= 18446744073709551616.0) return -1;
    *result = (__u64)value;
    return 0;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
        "MemSnoop v0.3 - eBPF Memory Analysis Engine (by kkst)\n"
        "\n"
        "Usage: %s [OPTIONS]\n"
        "\n"
        "Options:\n"
        "  --pid <pid>        Trace only the specified process\n"
        "  --top <n>          Show top N processes (default: %d)\n"
        "  --interval <sec>   Refresh interval in seconds (default: %d)\n"
        "  --duration <sec>   Run for specified seconds then exit (0=forever)\n"
        "  --hist             Show allocation size histogram\n"
        "  --stack            Show top allocation stack traces\n"
        "  --leak-after <sec> Report allocations alive longer than <sec> seconds\n"
        "  --min-size <bytes> Only report allocations >= bytes (supports K/M/G)\n"
        "  --json <path>      Write final JSON snapshot\n"
        "  --page             Track page allocation and fallback\n"
        "  --buddy            Show buddy and migratetype snapshots\n"
        "  --order <n>        High-order threshold (default: 3)\n"
        "  --verbose          Print every event to stdout\n"
        "  --help             Show this help message\n",
        prog, DEFAULT_TOP_N, DEFAULT_INTERVAL);
}

static int parse_opts(int argc, char **argv, struct cli_opts *opts)
{
    memset(opts, 0, sizeof(*opts));
    opts->buddy_order = 3;
    opts->top_n = DEFAULT_TOP_N;
    opts->interval_sec = DEFAULT_INTERVAL;
    opts->duration_sec = DEFAULT_DURATION;

    unsigned long long value;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            if (parse_number(argv[++i], UINT_MAX, &value) || !value) goto invalid;
            opts->target_pid = (__u32)value;
        } else if (strcmp(argv[i], "--top") == 0 && i + 1 < argc) {
            if (parse_number(argv[++i], INT_MAX, &value) || !value) goto invalid;
            opts->top_n = (int)value;
        } else if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) {
            if (parse_number(argv[++i], INT_MAX, &value) || !value) goto invalid;
            opts->interval_sec = (int)value;
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            if (parse_number(argv[++i], INT_MAX, &value)) goto invalid;
            opts->duration_sec = (int)value;
        } else if (strcmp(argv[i], "--hist") == 0) {
            opts->show_hist = true;
        } else if (strcmp(argv[i], "--stack") == 0) {
            opts->show_stack = true;
        } else if (strcmp(argv[i], "--leak-after") == 0 && i + 1 < argc) {
            if (parse_number(argv[++i], INT_MAX, &value)) goto invalid;
            opts->leak_after_sec = (int)value;
        } else if (strcmp(argv[i], "--min-size") == 0 && i + 1 < argc) {
            if (parse_size(argv[++i], &opts->min_size)) goto invalid;
        } else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
            opts->json_path = argv[++i];
        } else if (strcmp(argv[i], "--page") == 0) {
            opts->show_page = true;
        } else if (strcmp(argv[i], "--buddy") == 0) {
            opts->show_buddy = true;
        } else if (strcmp(argv[i], "--order") == 0 && i + 1 < argc) {
            if (parse_number(argv[++i], 15, &value)) goto invalid;
            opts->buddy_order = (int)value;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            opts->verbose = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 1;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return -1;
        }
    }
    return 0;
invalid:
    fprintf(stderr, "Invalid numeric option value\n");
    return -1;
}

#endif /* __MEM_USER_H */
