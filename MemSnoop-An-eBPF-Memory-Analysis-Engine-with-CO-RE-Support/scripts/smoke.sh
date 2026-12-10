#!/bin/sh
# Run on a Linux machine with root privileges and the build dependencies installed.
set -eu
make output/memsnoop
./output/memsnoop --help >/dev/null 2>&1
for args in '--pid nonsense' '--order nope' '--duration -1' '--min-size 1junk' '--min-size nan' '--top 999999999999999999999'; do
    if ./output/memsnoop $args >/dev/null 2>&1; then
        echo "Invalid CLI arguments accepted: $args" >&2
        exit 1
    fi
done
cc -Wall -Wextra -Werror tests/buddy_test.c user/buddy.c -o /tmp/memsnoop-buddy-test
/tmp/memsnoop-buddy-test tests/buddyinfo.txt tests/pagetypeinfo.txt
${CC:-cc} ${USER_CFLAGS:--Iinclude -Iuser} -Wno-unused-function tests/report_test.c user/stats.c user/syms.c ${USER_LDFLAGS:--lbpf -lelf -lz} -o /tmp/memsnoop-report-test
/tmp/memsnoop-report-test > /tmp/memsnoop-report-test.log
grep -q "64B" /tmp/memsnoop-report-test.log
grep -q "live objects: 1" /tmp/memsnoop-report-test.log
sed -n '/ORPHAN-TEST/,/END-ORPHAN/p' /tmp/memsnoop-report-test.log | grep -q 'live objects without PID counters: 1 bytes=512'
sed -n '/TOP-PID/,/TOP-STACK/p' /tmp/memsnoop-report-test.log | grep -q '1200.*200B'
sed -n '/TOP-STACK/,/END-TOP/p' /tmp/memsnoop-report-test.log | grep -q 'stack_id=200'
grep -q "3:9/4" /tmp/memsnoop-report-test.log
sed -n '/LEAK-TEST/,/END-LEAK/p' /tmp/memsnoop-report-test.log | grep -q 'pid=7 stack=3 objects=2 bytes=200'
sed -n '/LEAK-TEST/,/END-LEAK/p' /tmp/memsnoop-report-test.log | grep -q 'pid=8 stack=3 objects=1 bytes=90'
grep -q "fallback interval=3" /tmp/memsnoop-report-test.log
grep -q "order=3->4 migratetype=1->2" /tmp/memsnoop-report-test.log
./output/memsnoop --page --buddy --leak-after 1 --duration 2 --json /tmp/memsnoop-smoke.json >/tmp/memsnoop-smoke.log
python3 -m json.tool /tmp/memsnoop-smoke.json >/dev/null
python3 tests/cross_context.py
python3 -c 'import json; d=json.load(open("/tmp/memsnoop-smoke.json")); assert len(d["health"]) == 9; assert list(d["health_named"].values()) == d["health"]; assert isinstance(d["processes"], list); assert d["snapshot_monotonic_ns"] > 0; assert all(b["high_pages"] <= b["free_pages"] and (b["fragmentation_proxy"] is None if b["free_pages"] == 0 else abs(b["fragmentation_proxy"] - (1 - b["high_pages"] / b["free_pages"])) < 1e-8) for b in d["buddy"]); assert isinstance(d["stacks"], list); assert all("id" in s and "frames" in s for s in d["stacks"]); assert any(s["frames"] for s in d["stacks"]); assert isinstance(d["collection"]["page_alloc"], bool); assert isinstance(d["collection"]["fallback"], bool); assert all("alloc_count" in p and "free_count" in p for p in d["processes"])'
./output/memsnoop --duration 1 --json /tmp/memsnoop-no-page.json >/dev/null
./output/memsnoop --page --duration 1 --json /tmp/memsnoop-page-only.json >/dev/null
python3 -c 'import json; d=json.load(open("/tmp/memsnoop-page-only.json")); assert not d["collection"]["allocation_stacks"]; assert d["collection"]["fallback_stacks"] == d["collection"]["fallback"]; assert all(a["stack_id"] == -1 for a in d["allocations"])'
python3 -c 'import json; d=json.load(open("/tmp/memsnoop-no-page.json")); assert not d["collection"]["page_alloc"] and not d["collection"]["fallback"] and not d["collection"]["allocation_stacks"]'
echo "Smoke test complete: /tmp/memsnoop-smoke.log and /tmp/memsnoop-smoke.json"
