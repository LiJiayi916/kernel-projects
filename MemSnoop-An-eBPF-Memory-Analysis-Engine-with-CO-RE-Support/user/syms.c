// SPDX-License-Identifier: GPL-2.0
/*
 * MemSnoop - eBPF Memory Analysis Engine
 * Copyright (c) 2025 kkst
 *
 * user/syms.c - Kernel symbol resolution via /proc/kallsyms
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include "include/syms.h"

#define INITIAL_CAPACITY 65536
#define NAME_BUF_INITIAL (1024 * 1024)  /* 1 MB */
#define MAX_NAME_LEN 256

struct sym_entry {
    uint64_t addr;
    size_t   name_offset;
};

static struct sym_entry *sym_table  = NULL;
static int               sym_count  = 0;
static int               sym_cap    = 0;
static char             *name_buf   = NULL;
static size_t            name_len   = 0;
static size_t            name_cap   = 0;
static bool              degraded   = false;

static int cmp_sym_addr(const void *a, const void *b)
{
    uint64_t addr_a = ((const struct sym_entry *)a)->addr;
    uint64_t addr_b = ((const struct sym_entry *)b)->addr;

    if (addr_a < addr_b) return -1;
    if (addr_a > addr_b) return 1;
    return 0;
}

static bool grow_sym_table(void)
{
    int new_cap = sym_cap ? sym_cap * 2 : INITIAL_CAPACITY;
    struct sym_entry *tmp = realloc(sym_table, new_cap * sizeof(*tmp));
    if (!tmp)
        return false;
    sym_table = tmp;
    sym_cap = new_cap;
    return true;
}

static bool grow_name_buf(size_t needed)
{
    if (needed <= name_cap)
        return true;

    size_t new_cap = name_cap ? name_cap * 2 : NAME_BUF_INITIAL;
    while (new_cap < needed)
        new_cap *= 2;

    char *tmp = realloc(name_buf, new_cap);
    if (!tmp)
        return false;
    name_buf = tmp;
    name_cap = new_cap;
    return true;
}

static bool add_symbol(uint64_t addr, const char *name)
{
    size_t nlen = strlen(name) + 1;

    if (sym_count >= sym_cap && !grow_sym_table())
        return false;

    if (!grow_name_buf(name_len + nlen))
        return false;

    sym_table[sym_count].addr = addr;
    sym_table[sym_count].name_offset = name_len;

    memcpy(name_buf + name_len, name, nlen);
    name_len += nlen;
    sym_count++;
    return true;
}

int sym_load(bool *out_degraded)
{
    FILE *fp;
    char line[512];
    uint64_t addr;
    char type;
    char name[MAX_NAME_LEN];

    degraded = false;
    *out_degraded = false;

    fp = fopen("/proc/kallsyms", "r");
    if (!fp) {
        perror("Warning: fopen /proc/kallsyms");
        return -1;
    }

    while (fgets(line, sizeof(line), fp)) {
        if (sscanf(line, "%" SCNx64 " %c %255s", &addr, &type, name) < 3)
            continue;

        /* Skip empty names and section symbols */
        if (name[0] == '\0' || name[0] == '$')
            continue;

        if (!add_symbol(addr, name)) {
            fprintf(stderr, "Warning: failed to allocate memory for symbol table\n");
            break;
        }
    }

    fclose(fp);

    if (sym_count == 0) {
        fprintf(stderr, "Warning: no symbols read from /proc/kallsyms\n");
        return -1;
    }

    /* Detect kptr_restrict=1: all addresses are zero */
    int zero_count = 0;
    for (int i = 0; i < sym_count; i++) {
        if (sym_table[i].addr == 0)
            zero_count++;
    }

    if (zero_count > sym_count / 2 && sym_count > 100) {
        degraded = true;
        *out_degraded = true;
    }

    /* Sort by address for binary search */
    qsort(sym_table, sym_count, sizeof(sym_table[0]), cmp_sym_addr);

    fprintf(stderr, "Loaded %d kernel symbols from /proc/kallsyms\n", sym_count);
    return 0;
}

bool sym_resolve(uint64_t addr, struct sym_info *out)
{
    if (!sym_table || sym_count == 0 || degraded)
        return false;

    if (addr < sym_table[0].addr)
        return false;

    /* Binary search: find the rightmost entry with addr <= target */
    int lo = 0, hi = sym_count - 1;
    int found = 0;

    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;

        if (sym_table[mid].addr <= addr) {
            found = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }

    out->name = name_buf + sym_table[found].name_offset;
    out->addr = sym_table[found].addr;
    return true;
}

void sym_cleanup(void)
{
    free(sym_table);
    sym_table = NULL;
    sym_count = 0;
    sym_cap = 0;

    free(name_buf);
    name_buf = NULL;
    name_len = 0;
    name_cap = 0;

    degraded = false;
}
