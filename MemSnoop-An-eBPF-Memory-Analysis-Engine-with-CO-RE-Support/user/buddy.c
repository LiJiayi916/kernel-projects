// SPDX-License-Identifier: GPL-2.0
#include "include/buddy.h"
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <ctype.h>

static int read_rows(const char *path, struct buddy_row *rows, int *count, int types)
{
    FILE *f = fopen(path, "r");
    char line[1024];
    if (!f) return -1;
    while (fgets(line, sizeof(line), f)) {
        struct buddy_row r = {0}; int n = 0;
        if (types) {
            if (sscanf(line, "Node %d, zone %31[^,], type %31s %n", &r.node, r.zone, r.type, &n) != 3 || !n) continue;
        } else {
            if (sscanf(line, "Node %d, zone %31s %n", &r.node, r.zone, &n) != 2 || !n) continue;
        }
        char *p = line + n, *end;
        while (r.orders < BUDDY_ORDERS) {
            while (isspace((unsigned char)*p)) p++;
            int truncated = (*p == '>');
            if (truncated) p++;
            if (!isdigit((unsigned char)*p)) break;
            r.truncated[r.orders] = truncated;
            r.blocks[r.orders++] = strtoull(p, &end, 10);
            p = end;
        }
        if (r.orders && *count < BUDDY_ROWS) rows[(*count)++] = r;
    }
    fclose(f);
    return 0;
}
int buddy_read(struct buddy_snapshot *s, const char *buddy, const char *pagetype)
{
    memset(s, 0, sizeof(*s));
    int rc = read_rows(buddy, s->zones, &s->zone_count, 0);
    read_rows(pagetype, s->types, &s->type_count, 1);
    return rc;
}
void buddy_pages(const struct buddy_row *r, int order, uint64_t *total, uint64_t *high)
{
    *total = *high = 0;
    for (int i = 0; i < r->orders; i++) {
        uint64_t p = r->blocks[i] << i;
        *total += p;
        if (i >= order) *high += p;
    }
}
void buddy_report(const struct buddy_snapshot *s, const struct buddy_snapshot *prev, int order)
{
    printf("  Free pages in blocks >= order %d / total; fragmentation proxy = 1 - ratio\n", order);
    for (int i = 0; i < s->zone_count; i++) {
        const struct buddy_row *r = &s->zones[i]; uint64_t total, high;
        buddy_pages(r, order, &total, &high);
        printf("  node=%d zone=%s high_pages=%" PRIu64 " free_pages=%" PRIu64, r->node, r->zone, high, total);
        if (total) printf(" proxy=%.3f", 1.0 - (double)high / total); else printf(" proxy=n/a");
        if (prev) for (int j = 0; j < prev->zone_count; j++) {
            const struct buddy_row *old = &prev->zones[j];
            if (old->node == r->node && !strcmp(old->zone, r->zone)) {
                uint64_t ot, oh; buddy_pages(old, order, &ot, &oh);
                printf(" high_delta=%+.0f", (double)high - (double)oh); break;
            }
        }
        printf(" blocks:");
        for (int j = 0; j < r->orders; j++) printf(" %d:%s%" PRIu64, j, r->truncated[j] ? ">" : "", r->blocks[j]);
        putchar('\n');
    }
    for (int i = 0; i < s->type_count; i++) {
        const struct buddy_row *r = &s->types[i];
        printf("  node=%d zone=%s type=%s blocks:", r->node, r->zone, r->type);
        for (int j = 0; j < r->orders; j++) printf(" %d:%s%" PRIu64, j, r->truncated[j] ? ">" : "", r->blocks[j]);
        putchar('\n');
    }
    if (!s->type_count) printf("  /proc/pagetypeinfo unavailable or empty\n");
    FILE *ext = fopen("/sys/kernel/debug/extfrag/extfrag_index", "r");
    if (ext) {
        char line[1024];
        printf("  kernel extfrag_index (per order; -1 means suitable free blocks exist):\n");
        while (fgets(line, sizeof(line), ext)) printf("    %s", line);
        fclose(ext);
    } else printf("  kernel extfrag_index unavailable (debugfs/config/permissions)\n");
}
