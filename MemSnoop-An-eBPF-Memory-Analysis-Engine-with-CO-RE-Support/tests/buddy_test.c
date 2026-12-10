#include "../user/include/buddy.h"
#include <assert.h>
#include <string.h>
int main(int argc, char **argv) {
    struct buddy_snapshot s;
    assert(argc == 3);
    assert(buddy_read(&s, argv[1], argv[2]) == 0);
    assert(s.zone_count == 1 && s.zones[0].node == 0);
    assert(!strcmp(s.zones[0].zone, "Normal"));
    assert(s.zones[0].orders == 4 && s.zones[0].blocks[3] == 4);
    assert(s.type_count == 1 && !strcmp(s.types[0].type, "Movable"));
    assert(s.types[0].blocks[1] == 100000 && s.types[0].truncated[1]);
    assert(s.types[0].orders == 4 && s.types[0].blocks[2] == 7);
    uint64_t total, high;
    buddy_pages(&s.zones[0], 2, &total, &high);
    assert(total == 49 && high == 44);
    buddy_pages(&s.zones[0], 0, &total, &high);
    assert(total == 49 && high == 49);
    buddy_report(&s, &s, 2);
    return 0;
}
