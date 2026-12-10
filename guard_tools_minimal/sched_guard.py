#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# sched_guard.py
# 作用：监测进程长时间 off-CPU，即线程被切出 CPU 后很久才被调度回来。
#
# 核心挂载点：
#   tracepoint:sched:sched_switch
#
# 用法：
#   sudo ./sched_guard.py
#   sudo ./sched_guard.py --lat-ms 1000
#   sudo ./sched_guard.py -p 1234 --lat-ms 200
#   sudo ./sched_guard.py --comm python3 --lat-ms 200
#   sudo ./sched_guard.py --dump-on-event --dumpctl ./dump/dumpctl.py
#
from __future__ import print_function
from bcc import BPF
import argparse
import ctypes
import os
import subprocess
import sys
import time

parser = argparse.ArgumentParser(description="sched_guard: detect long off-CPU stalls")
parser.add_argument("-p", "--pid", type=int, default=0, help="trace this PID only")
parser.add_argument("--comm", default="", help="trace this process name only, e.g. python3")
parser.add_argument("--lat-ms", type=float, default=1000.0, help="off-CPU latency threshold in ms")
parser.add_argument("--dump-on-event", action="store_true", help="trigger dumpctl.py when long off-CPU is detected")
parser.add_argument("--dumpctl", default="./dump/dumpctl.py", help="path to dumpctl.py")
parser.add_argument("--dump-cooldown", type=int, default=300, help="seconds between dump triggers")
args = parser.parse_args()

if os.geteuid() != 0:
    print("ERROR: run as root: sudo ./sched_guard.py", file=sys.stderr)
    sys.exit(1)

pid_filter = "return pid == %d;" % args.pid if args.pid else "return 1;"
lat_ns = int(args.lat_ms * 1000000)
comm_filter = args.comm

bpf_text = r"""
#define TASK_COMM_LEN 16
#define LAT_NS __LAT_NS__

struct offcpu_t {
    u64 ts;
    long state;
    char comm[TASK_COMM_LEN];
};

struct event_t {
    u64 ts;
    u32 pid;
    u64 delta_ns;
    long state;
    char comm[TASK_COMM_LEN];
};

BPF_HASH(offcpu_start, u32, struct offcpu_t);
BPF_PERF_OUTPUT(events);

static __always_inline int pid_allowed(u32 pid)
{
    __PID_FILTER__
}

TRACEPOINT_PROBE(sched, sched_switch)
{
    u64 now = bpf_ktime_get_ns();

    u32 prev_pid = args->prev_pid;
    u32 next_pid = args->next_pid;

    if (prev_pid > 0 && pid_allowed(prev_pid)) {
        struct offcpu_t s = {};
        s.ts = now;
        s.state = args->prev_state;
        __builtin_memcpy(&s.comm, args->prev_comm, TASK_COMM_LEN);
        offcpu_start.update(&prev_pid, &s);
    }

    if (next_pid > 0 && pid_allowed(next_pid)) {
        struct offcpu_t *sp = offcpu_start.lookup(&next_pid);
        if (!sp)
            return 0;

        u64 delta = now - sp->ts;
        if (delta >= LAT_NS) {
            struct event_t e = {};
            e.ts = now;
            e.pid = next_pid;
            e.delta_ns = delta;
            e.state = sp->state;
            __builtin_memcpy(&e.comm, sp->comm, TASK_COMM_LEN);
            events.perf_submit(args, &e, sizeof(e));
        }
        offcpu_start.delete(&next_pid);
    }
    return 0;
}
""".replace("__LAT_NS__", str(lat_ns)).replace("__PID_FILTER__", pid_filter)

try:
    b = BPF(text=bpf_text)
except Exception as e:
    print("ERROR: failed to load BPF program:", e, file=sys.stderr)
    sys.exit(2)

class Event(ctypes.Structure):
    _fields_ = [
        ("ts", ctypes.c_ulonglong),
        ("pid", ctypes.c_uint),
        ("delta_ns", ctypes.c_ulonglong),
        ("state", ctypes.c_long),
        ("comm", ctypes.c_char * 16),
    ]

last_dump = 0

def trigger_dump(pid, comm, lat_ms, state):
    global last_dump
    if not args.dump_on_event:
        return
    now = time.time()
    if now - last_dump < args.dump_cooldown:
        return
    last_dump = now

    cmd = [
        sys.executable, args.dumpctl,
        "--reason", "sched_offcpu_stall",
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
    if comm_filter and comm != comm_filter:
        return

    lat_ms = e.delta_ns / 1000000.0
    print("SCHED_OFFCPU pid=%-7d comm=%-16s lat=%8.3f ms prev_state=%d" %
          (e.pid, comm, lat_ms, e.state))
    trigger_dump(e.pid, comm, lat_ms, e.state)

print("sched_guard: tracing long off-CPU, threshold=%.1f ms, pid=%s, comm=%s" %
      (args.lat_ms, args.pid or "ALL", args.comm or "ALL"))
b["events"].open_perf_buffer(print_event)

try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\nsched_guard: detach")
