#ifndef MEM_BUDDY_H
#define MEM_BUDDY_H
#include <stdio.h>
#include <stdint.h>
#define BUDDY_ORDERS 16
#define BUDDY_ROWS 128
struct buddy_row { int node; char zone[32]; char type[32]; uint64_t blocks[BUDDY_ORDERS]; unsigned char truncated[BUDDY_ORDERS]; int orders; };
struct buddy_snapshot { struct buddy_row zones[BUDDY_ROWS], types[BUDDY_ROWS]; int zone_count, type_count; };
int buddy_read(struct buddy_snapshot *s, const char *buddy, const char *pagetype);
void buddy_pages(const struct buddy_row *row, int order, uint64_t *total, uint64_t *high);
void buddy_report(const struct buddy_snapshot *s, const struct buddy_snapshot *prev, int order);
#endif
