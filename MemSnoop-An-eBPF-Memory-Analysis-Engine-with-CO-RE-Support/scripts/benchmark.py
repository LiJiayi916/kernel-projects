#!/usr/bin/env python3
"""Compare a pipe allocation workload with and without an active tracer."""
import argparse
import os
import signal
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument('--iterations', type=int, default=30000)
parser.add_argument('--runs', type=int, default=3)
parser.add_argument('--output', default='benchmark-results.txt')
parser.add_argument('--stack', action='store_true', help='enable allocation stack capture')
parser.add_argument('--page', action='store_true', help='enable page and fallback tracking')
args = parser.parse_args()
if args.iterations < 1 or args.runs < 1:
    parser.error('iterations and runs must be positive')

def workload():
    start = time.perf_counter()
    for _ in range(args.iterations):
        r, w = os.pipe()
        os.close(r)
        os.close(w)
    return time.perf_counter() - start

def run_with_tracer(log_path):
    with open(log_path, 'w') as log:
        cmd = ['stdbuf', '-oL', './output/memsnoop', '--interval', '60']
        if args.stack: cmd.append('--stack')
        if args.page: cmd.append('--page')
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                with open(log_path) as reader:
                    if 'Press Ctrl-C to stop' in reader.read():
                        break
                if proc.poll() is not None:
                    raise RuntimeError('tracer exited before readiness')
                time.sleep(0.1)
            else:
                raise RuntimeError('tracer readiness timeout')
            elapsed = workload()
            if proc.poll() is not None:
                raise RuntimeError('tracer exited during workload')
            proc.send_signal(signal.SIGINT)
            if proc.wait(timeout=15):
                raise RuntimeError('tracer failed')
            return elapsed
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

lines = [f'kernel={os.uname().release} architecture={os.uname().machine}',
         f'workload=pipe/open-close iterations={args.iterations} runs={args.runs}',
         f'tracer=default stack={args.stack} page={args.page} verbose=False']
with tempfile.TemporaryDirectory() as tmp:
    for i in range(args.runs):
        baseline = workload()
        log_path = os.path.join(tmp, f'tracer-{i}.log')
        try:
            traced = run_with_tracer(log_path)
        except Exception:
            with open(log_path) as f:
                print(f.read())
            raise
        lines.append(f'run={i+1} baseline_s={baseline:.6f} traced_s={traced:.6f} delta_pct={(traced / baseline - 1) * 100:.2f}')
        with open(log_path) as f:
            content = f.read()
        final = content.rsplit('--- Final Report ---', 1)[-1]
        for line in final.splitlines():
            if 'map failures:' in line or 'stack failures:' in line or 'address reuses:' in line:
                lines.append(f'  {line.strip()}')
    print('\n'.join(lines))
    with open(args.output, 'w') as out:
        out.write('\n'.join(lines) + '\n')
