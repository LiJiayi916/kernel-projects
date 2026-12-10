#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# mem_guard.py
# 作用：监测 direct reclaim 是否耗时过长，并可在异常时调用 dumpctl.py/fmem 留证。
#
# 核心挂载点：
#   tracepoint:vmscan:mm_vmscan_direct_reclaim_begin
#   tracepoint:vmscan:mm_vmscan_direct_reclaim_end
#
# 用法：
#   sudo ./mem_guard.py
#   sudo ./mem_guard.py --lat-ms 50
#   sudo ./mem_guard.py -p 1234 --lat-ms 20
#   sudo ./mem_guard.py --dump-on-event --dumpctl ./dump/dumpctl.py
#
from __future__ import print_function
from bcc import BPF
import argparse
import ctypes
import os
import subprocess
import sys
import time

parser = argparse.ArgumentParser(description="mem_guard: detect slow direct reclaim events")
parser.add_argument("-p", "--pid", type=int, default=0, help="trace this PID only")
parser.add_argument("--lat-ms", type=float, default=50.0, help="direct reclaim latency threshold in ms")
parser.add_argument("--dump-on-event", action="store_true", help="trigger dumpctl.py when slow reclaim is detected")
parser.add_argument("--dumpctl", default="./dump/dumpctl.py", help="path to dumpctl.py")
parser.add_argument("--dump-cooldown", type=int, default=300, help="seconds between dump triggers")
args = parser.parse_args()

if os.geteuid() != 0:
    print("ERROR: run as root: sudo ./mem_guard.py", file=sys.stderr)
    sys.exit(1)

pid_filter = "return pid == %d;" % args.pid if args.pid else "return 1;"
lat_ns = int(args.lat_ms * 1000000)

bpf_text = r"""
#define TASK_COMM_LEN 16
#define LAT_NS __LAT_NS__

struct start_t {
    u64 ts;
    u32 order;
};

struct event_t {
    u64 ts;
    u32 pid;
    u64 delta_ns;
    u32 order;
    char comm[TASK_COMM_LEN];
};

BPF_HASH(start, u32, struct start_t);
BPF_PERF_OUTPUT(events);

static __always_inline int pid_allowed(u32 pid)
{
    __PID_FILTER__
}

TRACEPOINT_PROBE(vmscan, mm_vmscan_direct_reclaim_begin)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!pid_allowed(pid))
        return 0;

    struct start_t s = {};
    s.ts = bpf_ktime_get_ns();
    s.order = args->order;
    start.update(&pid, &s);
    return 0;
}

TRACEPOINT_PROBE(vmscan, mm_vmscan_direct_reclaim_end)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!pid_allowed(pid))
        return 0;

    struct start_t *sp = start.lookup(&pid);
    if (!sp)
        return 0;

    u64 delta = bpf_ktime_get_ns() - sp->ts;
    u32 order = sp->order;
    start.delete(&pid);

    if (delta < LAT_NS)
        return 0;

    struct event_t e = {};
    e.ts = bpf_ktime_get_ns();
    e.pid = pid;
    e.delta_ns = delta;
    e.order = order;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}
""".replace("__LAT_NS__", str(lat_ns)).replace("__PID_FILTER__", pid_filter)

try:
    b = BPF(text=bpf_text)
except Exception as e:
    print("ERROR: failed to load BPF program:", e, file=sys.stderr)
    print("Hint: this kernel may not expose vmscan direct reclaim tracepoints.", file=sys.stderr)
    sys.exit(2)

class Event(ctypes.Structure):
    _fields_ = [
        ("ts", ctypes.c_ulonglong),
        ("pid", ctypes.c_uint),
        ("delta_ns", ctypes.c_ulonglong),
        ("order", ctypes.c_uint),
        ("comm", ctypes.c_char * 16),
    ]

last_dump = 0

def trigger_dump(pid, comm, lat_ms, order):
    global last_dump
    if not args.dump_on_event:
        return
    now = time.time()
    if now - last_dump < args.dump_cooldown:
        return
    last_dump = now

    cmd = [
        sys.executable, args.dumpctl,
        "--reason", "mem_direct_reclaim_slow",
        "--pid", str(pid),
        "--comm", comm,
        "--latency-ms", "%.3f" % lat_ms,
    ]
    try:
        subprocess.Popen(cmd)
        print("  -> dumpctl triggered")
    except Exception as e:
        print("  -> dumpctl failed: %s" % e, file=sys.stderr)

def print_event(cpu, data, size):
    e = ctypes.cast(data, ctypes.POINTER(Event)).contents
    comm = e.comm.decode("utf-8", "replace").rstrip("\x00")
    lat_ms = e.delta_ns / 1000000.0
    print("MEM_DIRECT_RECLAIM pid=%-7d comm=%-16s lat=%8.3f ms order=%d" %
          (e.pid, comm, lat_ms, e.order))
    trigger_dump(e.pid, comm, lat_ms, e.order)

print("mem_guard: tracing slow direct reclaim, threshold=%.1f ms, pid=%s" %
      (args.lat_ms, args.pid or "ALL"))
b["events"].open_perf_buffer(print_event)

try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\nmem_guard: detach")
