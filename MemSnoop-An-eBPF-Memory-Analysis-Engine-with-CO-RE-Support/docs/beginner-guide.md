# 小白入门：一步步看懂 MemSnoop

这份文档假设你会基本的 C 语言和 Linux 命令，但第一次接触 eBPF 或内核内存监测。目标是先知道程序解决什么问题，再能顺着一条对象的分配、释放和报告路径找到代码。第一次不要尝试把所有内核细节背下来。

## 第 0 步：先建立几个概念

| 名词 | 在本项目中的含义 |
| --- | --- |
| 用户态 / 内核态 | 用户态程序负责加载与报告；内核态 eBPF 程序在事件发生时采集数据 |
| Tracepoint | 内核提供的事件观测点；例如 `kmalloc` 事件携带指针和分配大小 |
| BPF Map | 内核和用户态共享的键值数据结构；本项目用它保存对象、计数和调用栈 |
| Ring Buffer | 内核向用户态传递事件的缓冲区；本项目仅在 `--verbose` 逐条输出时使用 |
| libbpf / skeleton | libbpf 负责加载和挂载 BPF；skeleton 是由 BPF 对象生成的 C 接口 |
| BTF / CO-RE | BTF 描述内核类型；CO-RE 在加载时根据目标内核调整可重定位字段 |
| Buddy / order | 伙伴系统管理空闲物理页；order 为 `i` 的块包含 `2^i` 个基本页 |
| Slab / kmalloc | 内核中用于对象分配的机制；本项目观察相关分配与释放事件 |
| Fallback | 页分配中从其他迁移类型等可用列表取得块的事件；不等于分配失败 |
| 调用栈 | 发生事件时经过的一组函数地址，可帮助定位分配路径 |

看完只需回答：**一个地址何时被分配、何时被释放，为什么必须保存分配者？** 因为释放可能发生在不同的任务上下文中。

## 第 1 步：先运行，再读代码

在有 BTF 和相关依赖的 Linux 环境中，进入项目根目录：

```sh
ls /sys/kernel/btf/vmlinux
make
./output/memsnoop --help
sudo ./output/memsnoop --buddy --page --interval 2 --duration 10 --json report.json
```

完整依赖和 Ubuntu 工具链注意事项见[使用说明](user-guide.md)。观察终端中 PID、Buddy、页分配、健康统计几个区域；`report.json` 是退出时的快照。没有 fallback 时显示空结果是可能的，不要为了学习而人为制造内存压力。

这一阶段先记住：**内核负责产生事件和维护 Map；用户态负责定期读取并展示。** 不需要现在解释每个数字。

## 第 2 步：看全局图和目录

先看[系统架构图](architecture.md)，再看以下文件：

```text
include/mem_common.h    内核态和用户态共用的数据结构
bpf/mem.bpf.c           探针和 BPF Map
user/main.c             参数、加载、轮询、报告入口与 JSON
user/buddy.c            伙伴系统文件解析和指标
user/stats.c            PID、栈、疑似泄漏与页分配报告
user/syms.c             /proc/kallsyms 符号解析
Makefile                编译、生成 skeleton、链接
```

`vmlinux.h` 和 `output/mem.skel.h` 内容很大，前者是内核类型头，后者是生成代码。第一遍理解它们的作用即可，不要逐行阅读。

完成标志：能在图上指出“分配事件 → BPF Map → 用户态报告”这三站。

## 第 3 步：从共享结构开始

打开 `include/mem_common.h`，按这个顺序看：

1. `alloc_info`：一个存活对象记录了什么？大小、分配时间、PID、栈 ID。
2. `pid_stats`：哪些是累计计数？分配与匹配释放次数、字节数。
3. `mem_event`：逐条事件需要哪些字段？何时才会被传输？
4. `fallback_key`：哪些字段一起定义一个 fallback 聚合组？
5. `STATS_*`：哪些情况会降低采集结果的完整性？

练习：假设地址 `0x1000` 分配了 128 字节，画出 `alloc_table` 的 key 和 value。这个地址后来由另一个任务释放时，应该去哪里找原 PID？

## 第 4 步：跟踪一次分配和释放

打开 `bpf/mem.bpf.c`，先只读 Map 定义、`tracepoint_kmalloc()`、`trace_alloc()`、`tracepoint_kfree()` 和 `trace_free()`：

1. `tracepoint_kmalloc()` 从事件上下文取出指针和大小，交给 `trace_alloc()`。
2. `trace_alloc()` 处理无效地址、地址复用和 PID 筛选；更新 PID 统计、直方图；按需采栈，然后写入生命周期表。
3. `trace_free()` 用地址查表，取出原分配者及大小，更新匹配释放计数并删掉对象记录。
4. 若开启 `--verbose`，再通过 Ring Buffer 向用户态提交事件。

画一条时间线：PID A 分配地址 P → Map 保存 A → PID B 释放 P → 用 P 找到 A → 删除记录。然后回答：为什么不能在释放时先按 B 过滤？地址复用计数是否一定意味着泄漏？

源码中有新旧 tracepoint 的多个入口；它们最后都调用同一套 `trace_alloc()` / `trace_free()`。第一遍先理解公共逻辑，后面再看兼容选择。

## 第 5 步：理解用户态如何启动 BPF

打开 `user/main.c` 的 `main()`，找到以下动作：

1. `parse_opts()` 读取参数；`sym_load()` 读取内核符号。
2. `mem_bpf__open()` 打开 skeleton，设置是否采栈、是否传输逐条事件及 PID 命名空间信息。
3. 根据内核 BTF 类型和 tracepoint 是否可用选择程序，再 `mem_bpf__load()`、设置 PID 过滤、`mem_bpf__attach()`。
4. `ring_buffer__poll()` 循环消费事件并定期调用 `print_report()`。
5. 结束时卸载探针、排空事件，再输出最终报告和可选 JSON。

练习：把 `--page` 加到命令中，找到它分别影响了哪几个 BPF 程序和采栈开关。然后找到 `handle_event()`，确认为什么默认没有逐条事件输出。

## 第 6 步：理解 Buddy 报告

先直接看原始数据，再看解析代码：

```sh
cat /proc/buddyinfo
head -n 30 /proc/pagetypeinfo
```

在 `user/buddy.c` 找到 `buddy_read()`、`buddy_pages()`、`buddy_report()`。对照一行数据，区分 Node、Zone、Order 与 migratetype。假设各阶空闲块数为 `1 2 3 4`：

- 总页数是 `1×1 + 2×2 + 3×4 + 4×8 = 49`。
- 阈值为 order 2 时，高阶页数是 `3×4 + 4×8 = 44`。
- 项目自定义代理指标是 `1 - 44/49 ≈ 0.102`。

练习：把阈值改为 3，自己算高阶页数。再回答：为什么这个指标与内核 `extfrag_index` 不能混为一谈？为什么空闲页很多也不能只凭总量判断高阶分配一定成功？

## 第 7 步：理解 Fallback 和疑似泄漏

先看 `bpf/mem.bpf.c` 的 `tracepoint_page_alloc()` 和 `tracepoint_extfrag()`，再看 `user/stats.c` 的 `print_page_stats()`：前者计各 order 页分配，后者以申请阶、回退阶、两种迁移类型和栈为 key 聚合。用户态同时展示累计值与相邻窗口增量。

再看 `print_leak_suspects()`：用当前单调时钟减分配时间，筛选满足年龄和大小条件的对象，再按 PID 与栈 ID 汇总。`user/syms.c` 的 `sym_load()` / `sym_resolve()` 将栈地址关联到 kallsyms 中最近的符号。

练习：两个同 PID、同栈的对象分别为 80 和 120 字节且都超过阈值，报告会汇总为 2 个对象、200 字节。为什么正常缓存也可能出现在这里？为什么应称为“疑似”？

## 第 8 步：读懂一次报告和面试表达

先看 PID 的分配、匹配释放、存活对象，再看健康计数；启用 Buddy 时看高阶页和相邻变化，启用 `--page` 时看 order 分布和 fallback。启用 `--leak-after` 后，把长寿命热点与调用栈结合分析。

可以用四句话介绍项目：

1. 系统长期运行时，关注高阶连续页和异常增长的内核对象。
2. BPF 用地址配对分配与释放，保存原分配者，支持跨任务释放。
3. 用户态结合 Buddy、fallback 和调用栈聚合，输出碎片变化与疑似泄漏线索。
4. 按需采栈和传输事件，并报告 Map / 事件失败；长寿命与 fallback 都不能单独证明故障。

再读[项目介绍](project-introduction.md)、[面试笔记](interview-notes.md)和[代码阅读指南](code-walkthrough.md)。如果能不看文档画出 Map 数据流，并解释一次分配、一次释放和一次报告，已经掌握主线。
