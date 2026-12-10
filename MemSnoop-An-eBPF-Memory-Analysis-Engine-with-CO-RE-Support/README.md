# MemSnoop：Linux 内核内存碎片化与疑似泄漏分析

基于 libbpf、eBPF、BTF/CO-RE 的内核内存观测工具。追踪 kmalloc/kfree 和可用的 kmem_cache 事件，按分配时的 PID 记录对象；释放可以发生在其他任务或中断上下文。结合伙伴系统快照、页分配 fallback 和调用栈观察长期存活对象。

## 文档导航

- [系统架构图与数据流](docs/architecture.md)：整体分层、Map 和事件路径。
- [使用说明](docs/user-guide.md)：环境、命令、报告字段和常见问题。
- [项目介绍](docs/project-introduction.md)：背景、技术方案、面试介绍及能力边界。
- [小白入门](docs/beginner-guide.md)：从基础概念、运行到逐步阅读源码。
- [代码阅读指南](docs/code-walkthrough.md)与[面试笔记](docs/interview-notes.md)：按模块深入理解与准备追问。

## 构建与运行

需要 Linux、内核 BTF（`/sys/kernel/btf/vmlinux`）、tracefs、clang（BPF 后端）、bpftool、libbpf、libelf、zlib 和 make。程序需要足够的 BPF、perf 和内核符号访问权限，示例使用 root。Ubuntu 可安装 `clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev make`。

```sh
make
sudo ./output/memsnoop --buddy --page --stack --leak-after 30 --interval 5 --duration 60 --json report.json
sudo ./output/memsnoop --pid 1234 --leak-after 10 --verbose
sudo sh scripts/smoke.sh
sudo python3 tests/cross_context.py
sudo sh scripts/compat-check.sh compat-results.txt
sudo python3 scripts/benchmark.py --runs 3 --iterations 30000 --output benchmark-results.txt
```

`--buddy` 读取 buddyinfo、pagetypeinfo 和可用时的 debugfs extfrag_index；`--order N` 指定 Buddy 和页分配统计的高阶阈值（默认 3）。`--page` 开启 mm_page_alloc 和 mm_page_alloc_extfrag；事件不存在时显示警告并跳过。`--top N`、`--hist`、`--stack`、`--min-size` 控制报告。`--verbose` 才逐条发送 Ring Buffer 事件；`--stack` 或 `--leak-after` 启用对象分配栈采集；`--page` 为 Fallback 事件采栈，不会开启每次对象分配的栈采集。未采栈时栈 ID 为 -1。`--json` 写入最终快照，包括存活对象、进程分配/释放计数、具名健康计数、伙伴系统高阶页与碎片代理指标、迁移类型、页分配、fallback 和引用的调用栈地址及可解析符号。对象的 `timestamp_ns` 与 `snapshot_monotonic_ns` 同属单调时钟，可相减得到采样时对象存活时间（并发快照可能有少量新对象晚于该时间）。JSON 的 `collection` 标记各采集路径是否启用，不能将未采集时的零值视为观测结果。JSON 中 health 数组顺序是已发送事件、丢弃事件、对象 map 失败、PID map 失败、栈失败、地址复用、fallback map 失败、PID 命名空间查找失败、非零大小的分配返回空指针（受 PID 筛选影响）。

构建产物和 `output/mem.skel.h` 由本地生成，不随仓库分发；首次运行前必须执行 `make`。`vmlinux.h` 已随仓库提供；如需针对当前内核重新生成，先删除它再执行 `make vmlinux`。重新生成 `vmlinux.h` 后请避免误提交该文件。

## 读懂数据

* Buddy 碎片代理指标是 `1 - (order >= N 的空闲页数 / 总空闲页数)`，空闲页为零时显示 n/a；它不是内核 extfrag_index，也不能单独证明分配会失败。相邻报告显示高阶空闲页差值，不包含 per-CPU 页缓存。`pagetypeinfo` 中 `>100000` 保留为下界，JSON 的 `truncated` 数组标记相应阶。
* Fallback 显示申请 order、取用 order、两种 migratetype 及其内核调用栈；这些热点值是累计值；报告同时显示相邻采样区间内的各阶页分配数和 fallback 总数。结合多次快照和系统负载判断趋势，不能仅凭一次 fallback 判定碎片化。
* 疑似泄漏按分配 PID 和调用栈聚合达到存活时间及对象大小门槛的对象，报告数量、字节和最长存活时间。长寿命缓存也可能符合条件，必须结合业务和持续趋势判断；只覆盖启动后被追踪到的对象。
* `--pid` 使用运行工具所在 PID 命名空间中的进程号筛选分配端，释放按保存的分配者归属；报告中的 PID 为内核初始 PID 命名空间编号，可能与输入不同；页分配和 Buddy 信息是全系统数据。栈符号来自 `/proc/kallsyms`，受权限及地址隐藏影响。
* 对象表容量 65536；表满、丢事件、栈失败及地址复用会影响结果，见健康计数。周期报告的并发快照不是原子快照；最终报告会先卸载探针并排空事件，再遍历 BPF Map（procfs 数据仍随系统变化）；同一地址重用可能意味着漏掉释放或多个 tracepoint 报告同一对象。PID map 满时，缺失计数器的存活对象会单独报告总数和字节数，不参与 PID 排名。PID 报告的释放次数仅统计匹配到追踪对象的释放；存活对象数和字节数从对象表快照计算，未匹配的释放和追踪失败的分配不计入存活。
* `output/leak_test` 仅演示用户态 malloc，不能用作内核泄漏验证。不追踪 vmalloc、用户态 malloc 或工具启动前的对象；页分配不是逐页生命周期追踪。程序支持新式 `trace_event_raw_kmalloc/kfree` 和旧式 `trace_event_raw_kmem_alloc/kmem_free` BTF 类型；旧内核存在独立的 `kmalloc_node` 和 `kmem_cache_alloc_node` 时也会追踪；不同内核的 tracepoint 字段和权限配置仍可能不同，CO-RE 不能保证所有内核都兼容。

## 验证范围

`scripts/smoke.sh` 验证解析样例、加载及 JSON 语法；`scripts/benchmark.py` 重复比较 pipe 创建/关闭负载在默认追踪下与未追踪时的耗时，添加 `--stack` 测量对象调用栈成本，添加 `--page` 测量页追踪成本；脚本等待追踪器就绪并记录健康计数；结果受机器与系统负载影响，需要在目标设备上多次测量。跨内核验证可在每台目标机器运行 `scripts/compat-check.sh`，该脚本记录内核、架构、工具链、tracepoint、构建结果和真实跨上下文释放测试。已在 WSL2 x86_64 Linux 6.18 和 QEMU Ubuntu 22.04 x86_64 Linux 5.15.0-198 上运行完整冒烟测试及跨任务释放测试；后者使用 clang 14、libbpf 1.4.7 和 Linux 5.15 系列 bpftool。Ubuntu 默认 libbpf 0.5 过旧，且 bpftool 包装器可能要求与运行内核匹配的 linux-tools，可通过 `BPFTOOL` 指定实际工具路径。尚未在 ARM64 实际运行或实测触发 fallback。
