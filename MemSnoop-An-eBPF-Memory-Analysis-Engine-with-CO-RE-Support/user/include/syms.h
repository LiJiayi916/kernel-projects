/* SPDX-License-Identifier: GPL-2.0 */
/*
 * MemSnoop - eBPF Memory Analysis Engine
 * Copyright (c) 2025 kkst
 *
 * user/include/syms.h - Kernel symbol resolution interface
 */
#ifndef __SYMS_H
#define __SYMS_H

#include <stdint.h>
#include <stdbool.h>

struct sym_info {
    const char *name;   /* pointer into internal name buffer (do not free) */
    uint64_t   addr;    /* symbol start address */
};

/*
 * Load kernel symbols from /proc/kallsyms.
 * Returns 0 on success, -1 on error (permission denied, parse failure, etc.).
 * When kptr_restrict makes all addresses zero, returns 0 but sets
 * *degraded=true so the caller can print a warning.
 */
int sym_load(bool *degraded);

/*
 * Resolve a raw kernel address to the nearest preceding symbol.
 * Writes into `out` (name is a pointer into the internal buffer).
 * Returns true if a symbol was found, false otherwise.
 */
bool sym_resolve(uint64_t addr, struct sym_info *out);

/*
 * Free all resources from sym_load().
 */
void sym_cleanup(void);

#endif /* __SYMS_H */
