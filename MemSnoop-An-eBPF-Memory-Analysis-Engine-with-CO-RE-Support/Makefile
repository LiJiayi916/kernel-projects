# MemSnoop - eBPF Memory Analysis Engine (by kkst)
CLANG      ?= clang
LLC        ?= llc
BPFTOOL    ?= bpftool
CC         ?= gcc

ARCH       := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
BPF_CFLAGS := -g -O2 -target bpf -D__BPF__ -D__TARGET_ARCH_$(ARCH) \
              -I. -I./include -I/usr/include/bpf
USER_CFLAGS := -g -Wall -Wextra -Wno-unused-parameter \
               -I./include -I. -I./user
USER_LDFLAGS := -lbpf -lelf -lz -lpthread

OUTPUT     := output
BPF_SRC    := bpf/mem.bpf.c
BPF_OBJ    := $(OUTPUT)/mem.bpf.o
SKEL_H     := $(OUTPUT)/mem.skel.h
USER_SRCS  := user/main.c user/stats.c user/syms.c user/buddy.c
USER_BIN   := $(OUTPUT)/memsnoop
LEAK_TEST  := $(OUTPUT)/leak_test

.PHONY: all clean vmlinux FORCE

all: $(USER_BIN) $(LEAK_TEST)

$(OUTPUT):
	mkdir -p $(OUTPUT)

vmlinux: vmlinux.h

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

$(BPF_OBJ): $(BPF_SRC) vmlinux.h include/mem_common.h FORCE | $(OUTPUT)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(SKEL_H): $(BPF_OBJ) FORCE
	$(BPFTOOL) gen skeleton $< > $@

$(USER_BIN): $(USER_SRCS) $(SKEL_H) user/include/mem_user.h user/include/stats.h user/include/syms.h | $(OUTPUT)
	$(CC) $(USER_CFLAGS) -o $@ $(USER_SRCS) $(USER_LDFLAGS)

$(LEAK_TEST): scripts/leak_test.c | $(OUTPUT)
	$(CC) -g -o $@ $<

clean:
	rm -f $(OUTPUT)/mem.skel.h $(OUTPUT)/mem.bpf.o $(OUTPUT)/memsnoop $(OUTPUT)/leak_test
