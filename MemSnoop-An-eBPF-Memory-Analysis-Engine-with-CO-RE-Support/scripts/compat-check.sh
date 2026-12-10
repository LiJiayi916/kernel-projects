#!/bin/sh
# Record environment and exercise the actual BPF loader on each target kernel.
set -u
out=${1:-memsnoop-compat.txt}
{
  echo "MemSnoop compatibility check"
  date -u '+UTC: %Y-%m-%dT%H:%M:%SZ'
  printf 'Kernel: '; uname -a
  printf 'Architecture: '; uname -m
  printf 'BTF: '; if test -r /sys/kernel/btf/vmlinux; then echo available; else echo unavailable; fi
  printf 'clang: '; clang --version 2>/dev/null | head -1
  printf 'bpftool: '; "${BPFTOOL:-bpftool}" version 2>/dev/null | head -1
  printf 'libbpf: '; pkg-config --modversion libbpf 2>/dev/null || echo unavailable
  for event in kmalloc kfree kmem_cache_alloc kmem_cache_free kmalloc_node kmem_cache_alloc_node mm_page_alloc mm_page_alloc_extfrag; do
    if test -r "/sys/kernel/tracing/events/kmem/$event/id" || test -r "/sys/kernel/debug/tracing/events/kmem/$event/id"; then
      echo "tracepoint $event: available"
    else echo "tracepoint $event: unavailable"; fi
  done
  echo '--- BTF kmem event types ---'
  if test -r /sys/kernel/btf/vmlinux; then
    "${BPFTOOL:-bpftool}" btf dump file /sys/kernel/btf/vmlinux format raw 2>&1 | \
      grep -E "STRUCT 'trace_event_raw_(kmalloc|kfree|kmem_alloc|kmem_free|kmem_cache_alloc|kmem_cache_free)'" || :
  fi
  echo '--- build and smoke test ---'
} > "$out"
if sh scripts/smoke.sh >> "$out" 2>&1; then
  echo 'smoke: PASS' >> "$out"
else
  echo 'smoke: FAIL' >> "$out"
  printf 'Compatibility check failed; details: %s\n' "$out" >&2
  exit 1
fi
printf 'Compatibility results: %s\n' "$out"
