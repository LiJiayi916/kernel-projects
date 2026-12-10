#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# fs_guard.py
# 作用：监测 VFS 写入和 fsync 是否耗时过长，并可在异常时调用 dumpctl.py/fmem 留证。
#
# 核心挂载点：
#   kprobe/kretprobe:vfs_write
#   kprobe/kretprobe:vfs_fsync_range
#
# 用法：
#   sudo ./fs_guard.py
#   sudo ./fs_guard.py --lat-ms 10
#   sudo ./fs_guard.py -p 1234 --lat-ms 5
#   sudo ./fs_guard.py --no-write       # 只看 fsync
#   sudo ./fs_guard.py --no-fsync       # 只看 write
#   sudo ./fs_guard.py --dump-on-event --dumpctl ./dump/dumpctl.py
#
from __future__ import print_function
from bcc import BPF
import argparse
import ctypes
import os
import subprocess
import sys
import time

parser = argparse.ArgumentParser(description="fs_guard: detect slow vfs_write/vfs_fsync_range")
parser.add_argument("-p", "--pid", type=int, default=0, help="trace this PID only")
parser.add_argument("--lat-ms", type=float, default=10.0, help="latency threshold in ms")
parser.add_argument("--no-write", action="store_true", help="disable vfs_write tracing")
parser.add_argument("--no-fsync", action="store_true", help="disable vfs_fsync_range tracing")
parser.add_argument("--dump-on-event", action="store_true", help="trigger dumpctl.py when slow fs op is detected")
parser.add_argument("--dumpctl", default="./dump/dumpctl.py", help="path to dumpctl.py")
parser.add_argument("--dump-cooldown", type=int, default=300, help="seconds between dump triggers")
args = parser.parse_args()

if os.geteuid() != 0:
    print("ERROR: run as root: sudo ./fs_guard.py", file=sys.stderr)
    sys.exit(1)

pid_filter = "return pid == %d;" % args.pid if args.pid else "return 1;"
lat_ns = int(args.lat_ms * 1000000)

bpf_text = r"""
#include <uapi/linux/ptrace.h>
#define TASK_COMM_LEN 16
#define LAT_NS __LAT_NS__

enum op_type {
    OP_WRITE = 1,
    OP_FSYNC = 2,
};

struct event_t {
    u64 ts;
    u32 pid;
    u32 op;
    u64 delta_ns;
    s64 ret;
    char comm[TASK_COMM_LEN];
};

BPF_HASH(write_start, u32, u64);
BPF_HASH(fsync_start, u32, u64);
BPF_PERF_OUTPUT(events);

static __always_inline int pid_allowed(u32 pid)
{
    __PID_FILTER__
}

static __always_inline void submit_event(void *ctx, u32 pid, u32 op, u64 delta, s64 ret)
{
    if (delta < LAT_NS)
        return;

    struct event_t e = {};
    e.ts = bpf_ktime_get_ns();
    e.pid = pid;
    e.op = op;
    e.delta_ns = delta;
    e.ret = ret;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    events.perf_submit(ctx, &e, sizeof(e));
}

int trace_write_entry(struct pt_regs *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!pid_allowed(pid))
        return 0;

    u64 ts = bpf_ktime_get_ns();
    write_start.update(&pid, &ts);
    return 0;
}

int trace_write_return(struct pt_regs *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!pid_allowed(pid))
        return 0;

    u64 *tsp = write_start.lookup(&pid);
    if (!tsp)
        return 0;

    u64 delta = bpf_ktime_get_ns() - *tsp;
    write_start.delete(&pid);
    submit_event(ctx, pid, OP_WRITE, delta, PT_REGS_RC(ctx));
    return 0;
}

int trace_fsync_entry(struct pt_regs *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!pid_allowed(pid))
        return 0;

    u64 ts = bpf_ktime_get_ns();
    fsync_start.update(&pid, &ts);
    return 0;
}

int trace_fsync_return(struct pt_regs *ctx)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!pid_allowed(pid))
        return 0;

    u64 *tsp = fsync_start.lookup(&pid);
    if (!tsp)
        return 0;

    u64 delta = bpf_ktime_get_ns() - *tsp;
    fsync_start.delete(&pid);
    submit_event(ctx, pid, OP_FSYNC, delta, PT_REGS_RC(ctx));
    return 0;
}
""".replace("__LAT_NS__", str(lat_ns)).replace("__PID_FILTER__", pid_filter)

try:
    b = BPF(text=bpf_text)
except Exception as e:
    print("ERROR: failed to load BPF program:", e, file=sys.stderr)
    sys.exit(2)

def has_kprobe(fn):
    try:
        return len(BPF.get_kprobe_functions(fn.encode())) > 0
    except Exception:
        return False

if not args.no_write:
    if has_kprobe("vfs_write"):
        b.attach_kprobe(event="vfs_write", fn_name="trace_write_entry")
        b.attach_kretprobe(event="vfs_write", fn_name="trace_write_return")
    else:
        print("WARN: vfs_write not found; write tracing disabled", file=sys.stderr)

if not args.no_fsync:
    if has_kprobe("vfs_fsync_range"):
        b.attach_kprobe(event="vfs_fsync_range", fn_name="trace_fsync_entry")
        b.attach_kretprobe(event="vfs_fsync_range", fn_name="trace_fsync_return")
    else:
        print("WARN: vfs_fsync_range not found; fsync tracing disabled", file=sys.stderr)

class Event(ctypes.Structure):
    _fields_ = [
        ("ts", ctypes.c_ulonglong),
        ("pid", ctypes.c_uint),
        ("op", ctypes.c_uint),
        ("delta_ns", ctypes.c_ulonglong),
        ("ret", ctypes.c_longlong),
        ("comm", ctypes.c_char * 16),
    ]

op_name = {
    1: "VFS_WRITE",
    2: "VFS_FSYNC",
}

last_dump = 0

def trigger_dump(reason, pid, comm, lat_ms):
    global last_dump
    if not args.dump_on_event:
        return
    now = time.time()
    if now - last_dump < args.dump_cooldown:
        return
    last_dump = now

    cmd = [
        sys.executable, args.dumpctl,
        "--reason", reason,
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
    opname = op_name.get(e.op, "UNKNOWN")
    print("%-10s pid=%-7d comm=%-16s lat=%8.3f ms ret=%d" %
          (opname, e.pid, comm, lat_ms, e.ret))
    reason = "fs_write_slow" if e.op == 1 else "fs_fsync_slow"
    trigger_dump(reason, e.pid, comm, lat_ms)

print("fs_guard: tracing slow VFS write/fsync, threshold=%.1f ms, pid=%s" %
      (args.lat_ms, args.pid or "ALL"))
b["events"].open_perf_buffer(print_event)

try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\nfs_guard: detach")
