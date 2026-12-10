#!/usr/bin/env python3
"""Check that allocation ownership survives a free in another task context."""
import os, re, signal, subprocess, sys, tempfile, time
with tempfile.TemporaryDirectory() as tmp:
    workload = os.path.join(tmp, "cross-context")
    log_path = os.path.join(tmp, "trace.log")
    subprocess.run(["cc", "-O2", "tests/cross_context.c", "-o", workload], check=True)
    p = subprocess.Popen([workload], stdout=subprocess.PIPE, text=True)
    pid = int(p.stdout.readline())
    with open(log_path, "w+") as log:
        tracer = subprocess.Popen(["stdbuf", "-oL", "./output/memsnoop", "--pid", str(pid), "--verbose", "--duration", "8"], stdout=log)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                with open(log_path) as reader:
                    if "Press Ctrl-C to stop" in reader.read(): break
                if tracer.poll() is not None: raise RuntimeError("tracer exited before workload")
                time.sleep(.1)
            else: raise RuntimeError("tracer did not become ready")
            os.kill(pid, signal.SIGUSR1)
            child_line = p.stdout.readline().strip()
            if not child_line.startswith("child="): raise RuntimeError("missing child PID")
            child_pid = int(child_line.split("=", 1)[1])
            # NSpid in this procfs may hide ancestor PIDs. Child uses a unique comm
            # for this workload, and the PID filter selects its parent.
            if p.wait(timeout=6) != 0: raise RuntimeError("workload failed")
            tracer.send_signal(signal.SIGINT)
            if tracer.wait(timeout=5) != 0: raise RuntimeError("tracer failed")
            log.seek(0)
            lines = log.read().splitlines()
        finally:
            if p.poll() is None: p.kill(); p.wait()
            if tracer.poll() is None: tracer.kill(); tracer.wait()
    pattern = re.compile(r"^(ALLOC|FREE)\s+pid=(\d+)\s+tid=(\d+)\s+comm=(\S+)\s+ptr=0x([0-9a-f]+)")
    owned = set()
    matches = []
    for line in lines:
        m = pattern.search(line)
        if not m: continue
        kind, owner, tid, comm, ptr = m.groups()
        if kind == "ALLOC":
            # A new allocation invalidates any earlier lifetime at this address.
            owned = {entry for entry in owned if entry[1] != ptr}
            if comm == "cross-context": owned.add((owner, ptr))
        elif kind == "FREE":
            if (owner, ptr) in owned and owner != tid and comm == "memsnoop-child":
                matches.append((owner, tid, ptr))
            owned.discard((owner, ptr))
    final = "\n".join(lines).rsplit("--- Final Report ---", 1)
    if len(final) != 2:
        raise RuntimeError("missing final report")
    events = re.search(r"Events: total=(\d+)\s+dropped=(\d+)", final[1])
    if not events or int(events.group(2)):
        raise RuntimeError("event stream lost data or health report is missing")
    if not matches:
        print("No cross-context matched release was observed", file=sys.stderr)
        print("\n".join(lines), file=sys.stderr)
        sys.exit(1)
    print(f"PASS: {len(matches)} matched releases; parent PID={pid}, child PID={child_pid}, example BPF owner/TID/address={matches[0]}")
