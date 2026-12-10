#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# dumpctl.py
# 功能：
# 1. 收集异常发生时的系统现场信息；
# 2. 如果存在 /dev/fm，则通过 fme转储物理内存；
# 3. 和 fs_guard.py / mem_guard.py / sched_guard.py 联动使用。
#
# 手动使用：
#   sudo ./dumpctl.py --reason manual --no-dump
#   sudo ./dumpctl.py --reason manual
#   sudo ./dumpctl.py --reason manual --full
#
# guard 工具联动：
#   sudo ./fs_guard.py --lat-ms 100 --dump-on-event --dumpctl ./dumpctl.py
#   sudo ./mem_guard.py --lat-ms 100 --dump-on-event --dumpctl ./dumpctl.py
#   sudo ./sched_guard.py --comm python3 --lat-ms 1000 --dump-on-event --dumpctl ./dumpctl.py

from __future__ import print_function

import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys


def run_cmd(cmd, outfile, timeout=30):
    """
    执行命令并把 stdout/stderr 保存到 outfile。
    """
    with open(outfile, "w", encoding="utf-8", errors="replace") as f:
        f.write("$ " + " ".join(cmd) + "\n\n")
        f.flush()

        try:
            p = subprocess.run(
                cmd,
                stdout=f,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                text=True
            )
            f.write("\n\n[exit=%s]\n" % p.returncode)
        except Exception as e:
            f.write("\n\n[error] %s\n" % e)


def read_file(src, dst):
    """
    读取 /proc 等文件，保存到 dst。
    """
    with open(dst, "w", encoding="utf-8", errors="replace") as out:
        out.write("$ cat %s\n\n" % src)

        try:
            with open(src, "r", encoding="utf-8", errors="replace") as inp:
                out.write(inp.read())
        except Exception as e:
            out.write("[error] %s\n" % e)


def safe_reason(reason):
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in reason)


def try_load_fmem(args, case_dir):
    """
    如果 /dev/fmem 不存在，并且用户提供了 --fmem-ko，则尝试 insmod。
    """
    status_file = case_dir / "fmem_status.txt"

    if os.path.exists(args.fmem_device):
        with open(status_file, "a", encoding="utf-8") as f:
            f.write("%s exists.\n" % args.fmem_device)
        return

    if not args.fmem_ko:
        with open(status_file, "a", encoding="utf-8") as f:
            f.write("%s not found.\n" % args.fmem_device)
            f.write("No --fmem-ko provided, skip insmod.\n")
        return

    if not os.path.exists(args.fmem_ko):
        with open(status_file, "a", encoding="utf-8") as f:
            f.write("fmem module not found: %s\n" % args.fmem_ko)
        return

    with open(status_file, "a", encoding="utf-8") as f:
        f.write("$ insmod %s\n\n" % args.fmem_ko)
        f.flush()

        try:
            p = subprocess.run(
                ["insmod", args.fmem_ko],
                stdout=f,
                stderr=subprocess.STDOUT,
                timeout=20,
                text=True
            )
            f.write("\n[exit=%s]\n" % p.returncode)
        except Exception as e:
            f.write("\n[error] %s\n" % e)


def dump_fmem(args, case_dir):
    """
    通过 /dev/fmem 转储物理内存。
    默认只转储前 256MiB，防止磁盘被打满。
    """
    status_file = case_dir / "fmem_status.txt"

    if args.no_dump:
        with open(status_file, "a", encoding="utf-8") as f:
            f.write("--no-dump enabled, skip physical memory dump.\n")
        return

    try_load_fmem(args, case_dir)

    if not os.path.exists(args.fmem_device):
        with open(status_file, "a", encoding="utf-8") as f:
            f.write("%s still not found, skip memory dump.\n" % args.fmem_device)
        return

    dump_path = case_dir / "dump.raw"

    cmd = [
        "dd",
        "if=%s" % args.fmem_device,
        "of=%s" % dump_path,
        "bs=1M",
        "status=progress"
    ]

    if not args.full:
        cmd.append("count=%d" % args.max_mb)

    log_path = case_dir / "fmem_dd.log"

    with open(log_path, "w", encoding="utf-8", errors="replace") as f:
        f.write("$ " + " ".join(cmd) + "\n\n")
        f.flush()

        try:
            p = subprocess.run(
                cmd,
                stdout=f,
                stderr=subprocess.STDOUT,
                text=True
            )
            f.write("\n[exit=%s]\n" % p.returncode)
        except Exception as e:
            f.write("\n[error] %s\n" % e)


def main():
    parser = argparse.ArgumentParser(
        description="dumpctl: collect runtime context and optionally dump memory through fmem"
    )

    parser.add_argument("--reason", default="manual", help="why this dump is triggered")
    parser.add_argument("--pid", default="", help="related PID")
    parser.add_argument("--comm", default="", help="related process name")
    parser.add_argument("--latency-ms", default="", help="related latency in ms")

    parser.add_argument("--out-dir", default="./reports", help="output directory")
    parser.add_argument("--no-dump", action="store_true", help="collect context only, do not read /dev/fmem")
    parser.add_argument("--full", action="store_true", help="dump full readable memory from /dev/fmem")
    parser.add_argument("--max-mb", type=int, default=256, help="MiB to dump by default")

    parser.add_argument("--fmem-device", default="/dev/fmem", help="fmem device path")
    parser.add_argument("--fmem-ko", default="", help="optional path to fmem.ko")

    args = parser.parse_args()

    if os.geteuid() != 0:
        print("ERROR: dumpctl.py must run as root.", file=sys.stderr)
        print("Try: sudo ./dumpctl.py --reason manual --no-dump", file=sys.stderr)
        sys.exit(1)

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    reason = safe_reason(args.reason)

    case_name = "case_%s_%s" % (timestamp, reason)
    if args.pid:
        case_name += "_pid%s" % args.pid

    out_dir = Path(args.out_dir)
    case_dir = out_dir / case_name
    case_dir.mkdir(parents=True, exist_ok=True)

    trigger = {
        "time": timestamp,
        "reason": args.reason,
        "pid": args.pid,
        "comm": args.comm,
        "latency_ms": args.latency_ms,
        "no_dump": args.no_dump,
        "full_dump": args.full,
        "max_mb": args.max_mb,
        "fmem_device": args.fmem_device,
        "fmem_ko": args.fmem_ko,
    }

    with open(case_dir / "trigger.json", "w", encoding="utf-8") as f:
        json.dump(trigger, f, indent=2, ensure_ascii=False)

    # 基础系统信息
    run_cmd(["uname", "-a"], case_dir / "uname.txt")
    run_cmd(["date"], case_dir / "date.txt")
    run_cmd(["uptime"], case_dir / "uptime.txt")

    # 内核日志与进程状态
    run_cmd(["dmesg", "-T"], case_dir / "dmesg.txt", timeout=60)
    run_cmd(["ps", "-eo", "pid,ppid,stat,comm,wchan:32,args"], case_dir / "ps.txt")

    # 内存现场
    read_file("/proc/meminfo", case_dir / "meminfo.txt")
    read_file("/proc/buddyinfo", case_dir / "buddyinfo.txt")
    read_file("/proc/pagetypeinfo", case_dir / "pagetypeinfo.txt")
    read_file("/proc/slabinfo", case_dir / "slabinfo.txt")
    read_file("/proc/vmstat", case_dir / "vmstat.txt")
    read_file("/proc/zoneinfo", case_dir / "zoneinfo.txt")

    # 文件系统和块设备现场
    read_file("/proc/mounts", case_dir / "mounts.txt")
    run_cmd(["df", "-T", "-h"], case_dir / "df.txt")
    run_cmd(["lsblk", "-o", "NAME,MAJ:MIN,RM,SIZE,RO,TYPE,FSTYPE,MOUNTPOINTS"], case_dir / "lsblk.txt")

    # 中断与模块
    read_file("/proc/interrupts", case_dir / "interrupts.txt")
    run_cmd(["lsmod"], case_dir / "lsmod.txt")

    # 如果传入 PID，则额外收集这个进程的现场
    if args.pid:
        pid = args.pid
        proc_dir = Path("/proc") / pid

        read_file(str(proc_dir / "status"), case_dir / ("proc_%s_status.txt" % pid))
        read_file(str(proc_dir / "stack"), case_dir / ("proc_%s_stack.txt" % pid))
        read_file(str(proc_dir / "wchan"), case_dir / ("proc_%s_wchan.txt" % pid))
        read_file(str(proc_dir / "maps"), case_dir / ("proc_%s_maps.txt" % pid))

    # fmem 转储
    dump_fmem(args, case_dir)

    print("dumpctl: case saved to %s" % case_dir)
    print("dumpctl: trigger.json + system context collected.")
    if args.no_dump:
        print("dumpctl: memory dump skipped because --no-dump was used.")
    else:
        print("dumpctl: if /dev/fmem exists, dump.raw should be generated.")


if __name__ == "__main__":
    main()



